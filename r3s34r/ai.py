"""AI triage layer — the part that turns output into findings.

Supports free tiers (Groq, Gemini, Mistral, OpenRouter, Cerebras, Together),
paid (OpenAI, Anthropic) and local (Ollama). Standard library only (urllib).
Failover across providers, parallel multi-model mode, and self-healing model
discovery when a provider retires a model.

Boundary: the model only ever sees r3s34r's structured recon summary (hosts,
findings, tech, endpoints — no raw secret values). It advises; you verify and
report.
"""
from __future__ import annotations

import json
import os
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import config

# kind: "openai" (OpenAI-compatible), "gemini", or "anthropic"
REGISTRY = {
    "groq": ("openai", "https://api.groq.com/openai/v1", "openai/gpt-oss-20b"),
    "gemini": ("gemini", "https://generativelanguage.googleapis.com", "gemini-3.8-flash"),
    "mistral": ("openai", "https://api.mistral.ai/v1", "mistral-small-latest"),
    "openrouter": ("openai", "https://openrouter.ai/api/v1", "meta-llama/llama-3.3-70b-instruct"),
    "cerebras": ("openai", "https://api.cerebras.ai/v1", "llama-3.3-70b"),
    "together": ("openai", "https://api.together.xyz/v1", "meta-llama/Llama-3.3-70B-Instruct-Turbo-Free"),
    "openai": ("openai", "https://api.openai.com/v1", "gpt-4o-mini"),
    "anthropic": ("anthropic", "https://api.anthropic.com/v1", "claude-haiku-5-5"),
    "ollama": ("openai", "http://localhost:11434/v1", "llama3.1"),
}

SYSTEM_PROMPT = (
    "You are a senior bug bounty triage assistant for an authorized researcher. "
    "You receive STRUCTURED, UNVERIFIED reconnaissance output. Help prioritize and plan MANUAL verification. "
    "Rules: treat everything as unverified leads (say 'candidate'/'worth checking'); suggest manual steps within "
    "program rules; do NOT provide mass-exploitation payloads or automated attack scripts; never invent findings; "
    "flag anything out-of-scope or third-party; remind the user that programs reject automated/AI-only reports so "
    "they must reproduce and write up findings themselves. Be concise. Output Markdown."
)

_MODEL_CACHE: dict[str, str] = {}


class Provider:
    def __init__(self, name, kind, base, model, key):
        self.name, self.kind, self.base, self.model, self.key = name, kind, base, model, key

    def __repr__(self):
        return f"<Provider {self.name} {self.model}>"


def detect(cfg: dict, only: str = "", model: str = "") -> list[Provider]:
    order = cfg.get("ai", {}).get("order") or config.DEFAULT_ORDER
    overrides = cfg.get("ai", {}).get("model_overrides", {}) or {}
    enable_ollama = cfg.get("ai", {}).get("enable_ollama", False)
    if only and only != "auto":
        if only not in REGISTRY:
            raise SystemExit(f"unknown provider '{only}'")
        order = [only]
    out = []
    for name in order:
        if name not in REGISTRY:
            continue
        kind, base, default_model = REGISTRY[name]
        if name == "ollama":
            if not (enable_ollama or only == "ollama" or os.environ.get("OLLAMA_HOST")):
                continue
            if os.environ.get("OLLAMA_HOST"):
                base = os.environ["OLLAMA_HOST"].rstrip("/") + "/v1"
            key = ""
        else:
            key = config.api_key(cfg, name)
            if not key:
                continue
        m = model or overrides.get(name) or default_model
        out.append(Provider(name, kind, base, m, key))
    return out


def _http(url, data=None, headers=None, method="GET", timeout=90):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed hosts)
        return resp.status, resp.read()


def _complete_once(p: Provider, system, user, timeout=90):
    if p.kind == "gemini":
        body = json.dumps({
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "systemInstruction": {"parts": [{"text": system}]},
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 2048},
        }).encode()
        url = f"{p.base.rstrip('/')}/v1beta/models/{p.model}:generateContent"
        status, raw = _http(url, body, {"Content-Type": "application/json", "x-goog-api-key": p.key}, "POST", timeout)
        data = json.loads(raw)
        cands = data.get("candidates") or []
        if not cands:
            raise RuntimeError(data.get("error", {}).get("message", "empty"))
        return "".join(part.get("text", "") for part in cands[0]["content"]["parts"]).strip()
    if p.kind == "anthropic":
        body = json.dumps({
            "model": p.model, "max_tokens": 2048, "temperature": 0.2,
            "system": system, "messages": [{"role": "user", "content": user}],
        }).encode()
        headers = {"Content-Type": "application/json", "x-api-key": p.key, "anthropic-version": "2023-06-01"}
        status, raw = _http(f"{p.base.rstrip('/')}/messages", body, headers, "POST", timeout)
        data = json.loads(raw)
        blocks = data.get("content") or []
        return "".join(b.get("text", "") for b in blocks if b.get("type") == "text").strip()
    # openai-compatible
    body = json.dumps({
        "model": p.model, "temperature": 0.2, "stream": False,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
    }).encode()
    headers = {"Content-Type": "application/json"}
    if p.key:
        headers["Authorization"] = "Bearer " + p.key
    if p.name == "openrouter":
        headers["X-Title"] = "r3s34r"
    status, raw = _http(f"{p.base.rstrip('/')}/chat/completions", body, headers, "POST", timeout)
    data = json.loads(raw)
    ch = data.get("choices") or []
    if not ch:
        raise RuntimeError(data.get("error", {}).get("message", "empty"))
    return ch[0]["message"]["content"].strip()


def _discover_model(p: Provider):
    try:
        if p.kind == "gemini":
            status, raw = _http(f"{p.base.rstrip('/')}/v1beta/models", headers={"x-goog-api-key": p.key}, timeout=20)
            models = json.loads(raw).get("models", [])
            flash = [m["name"].split("/")[-1] for m in models
                     if "generateContent" in m.get("supportedGenerationMethods", [])
                     and "flash" in m["name"] and "lite" not in m["name"]]
            return flash[0] if flash else ""
        if p.kind == "anthropic":
            return ""  # anthropic model list is auth-gated differently; rely on override
        headers = {"Authorization": "Bearer " + p.key} if p.key else {}
        status, raw = _http(f"{p.base.rstrip('/')}/models", headers=headers, timeout=20)
        ids = [m["id"] for m in json.loads(raw).get("data", [])]
        return _pick_chat_model(ids)
    except Exception:
        return ""


def _pick_chat_model(ids):
    skip = ("whisper", "embed", "guard", "tts", "moderation", "rerank", "ocr", "vision", "-vl", "audio", "image")
    prefer = ("gpt-oss-20b", "gpt-oss", "instant", "small", "mini", "nemo", "llama", "qwen", "gemma")
    cand = [i for i in ids if not any(s in i.lower() for s in skip)]
    if not cand:
        return ""
    for pref in prefer:
        for i in cand:
            if pref in i.lower():
                return i
    return sorted(cand)[0]


def complete(p: Provider, system, user, timeout=90):
    """One provider; retries once with a discovered model if the model 404s."""
    if p.name in _MODEL_CACHE:
        p.model = _MODEL_CACHE[p.name]
    try:
        return _complete_once(p, system, user, timeout), p.model
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode()[:300]
        except Exception:
            pass
        if e.code in (400, 403, 404) and any(k in detail.lower() for k in ("model", "tier", "not available", "does not exist", "no longer")):
            alt = _discover_model(p)
            if alt and alt != p.model:
                p.model = alt
                text = _complete_once(p, system, user, timeout)
                _MODEL_CACHE[p.name] = alt
                return text, alt
        raise RuntimeError(f"HTTP {e.code}: {detail}") from None


def triage(providers: list[Provider], system: str, user: str, mode: str = "failover"):
    """Return (results, warnings). mode: failover | all | team-split handled by caller."""
    results, warnings = [], []
    if mode == "all":
        with ThreadPoolExecutor(max_workers=min(len(providers), 6) or 1) as ex:
            futs = {ex.submit(complete, p, system, user): p for p in providers}
            for fut in as_completed(futs):
                p = futs[fut]
                try:
                    text, model = fut.result()
                    results.append({"provider": p.name, "model": model, "text": text, "label": ""})
                except Exception as e:
                    warnings.append(f"{p.name}: {e}")
        results.sort(key=lambda r: r["provider"])
        return results, warnings
    # failover
    for p in providers:
        try:
            text, model = complete(p, system, user)
            return [{"provider": p.name, "model": model, "text": text, "label": ""}], warnings
        except Exception as e:
            warnings.append(f"{p.name}: {e}")
    return [], warnings


def team(providers: list[Provider], system: str, jobs: list[tuple[str, str]]):
    """Run (label, user_prompt) jobs across providers in parallel (round-robin)."""
    if not providers:
        return [], ["no providers"]
    results, warnings = [], []
    with ThreadPoolExecutor(max_workers=min(len(jobs), 6) or 1) as ex:
        futs = {}
        for i, (label, prompt) in enumerate(jobs):
            p = providers[i % len(providers)]
            futs[ex.submit(complete, p, system, prompt)] = (label, p)
        for fut in as_completed(futs):
            label, p = futs[fut]
            try:
                text, model = fut.result()
                results.append({"provider": p.name, "model": model, "text": text, "label": label})
            except Exception as e:
                warnings.append(f"{label} ({p.name}): {e}")
    order = {"triage": 0, "plan": 1, "report": 2}
    results.sort(key=lambda r: order.get(r["label"], 9))
    return results, warnings
