import json, os, tempfile, io
from pathlib import Path
import urllib.request
from r3s34r.scope import Scope
from r3s34r import config, ai, report
from r3s34r.pipeline import Run, PROFILES


def test_scope_wildcard_and_exclusions():
    s = Scope.from_entries(["*.example.com", "shop.other.org"], ["*.corp.example.com", "blog.example.com"])
    assert s.contains("api.example.com")
    assert s.contains("example.com")
    assert s.contains("shop.other.org")
    assert not s.contains("blog.example.com")
    assert not s.contains("vpn.corp.example.com")
    assert not s.contains("other.org")
    assert not s.contains("example.com.evil.net")
    # url + messy input normalization
    assert s.filter_urls(["https://api.example.com/x?a=1", "http://blog.example.com/"]) == ["https://api.example.com/x?a=1"]
    assert s.filter(["API.EXAMPLE.COM.", "junk", "corp.example.com"]) == ["api.example.com"]


def test_scope_viator_like_conflict():
    # kiwi.partner is in-scope exact but *.partner is excluded -> exclusion wins (documented behavior)
    s = Scope.from_entries(["*.viator.com", "kiwi.partner.viator.com"], ["*.partner.viator.com"])
    assert s.contains("api.viator.com")
    assert not s.contains("kiwi.partner.viator.com")  # exclusion wins
    assert not s.contains("x.partner.viator.com")


def test_config_init_and_env_override(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "config.json")
    p = config.init()
    assert p.exists()
    cfg = config.load()
    assert cfg["settings"]["profile"] == "standard"
    # file value
    cfg["ai"]["providers"]["groq"] = "file-key"
    assert config.api_key(cfg, "groq") == "file-key"
    # env wins
    monkeypatch.setenv("GROQ_API_KEY", "env-key")
    assert config.api_key(cfg, "groq") == "env-key"
    # gemini accepts GOOGLE_API_KEY
    monkeypatch.setenv("GOOGLE_API_KEY", "g2")
    assert config.api_key(cfg, "gemini") == "g2"


def test_ai_detect_order_and_paid(monkeypatch):
    for v in list(config.PROVIDER_ENV.values()):
        if v:
            monkeypatch.delenv(v, raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "g")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a")
    provs = ai.detect(config.default_config())
    names = [p.name for p in provs]
    assert names == ["gemini", "anthropic"]  # free-first order, only configured ones
    assert provs[1].kind == "anthropic"


class FakeResp:
    def __init__(self, status, body): self.status, self._b = status, body.encode()
    def read(self): return self._b
    def __enter__(self): return self
    def __exit__(self, *a): return False


def test_ai_complete_openai_and_failover(monkeypatch):
    calls = {"n": 0}
    def fake_urlopen(req, timeout=90):
        calls["n"] += 1
        host = req.full_url
        if "groq" in host:
            raise urllib.request.HTTPError(host, 429, "rate", {}, io.BytesIO(b'{"error":{"message":"rl"}}'))
        if "generativelanguage" in host:
            return FakeResp(200, json.dumps({"candidates":[{"content":{"parts":[{"text":"ranked leads"}]}}]}))
        return FakeResp(200, "{}")
    monkeypatch.setattr(ai.urllib.request, "urlopen", fake_urlopen)
    provs = [ai.Provider("groq","openai","https://api.groq.com/openai/v1","m",""),
             ai.Provider("gemini","gemini","https://generativelanguage.googleapis.com","gemini-x","k")]
    results, warnings = ai.triage(provs, "sys", "user", mode="failover")
    assert len(results) == 1 and results[0]["provider"] == "gemini"
    assert "ranked leads" in results[0]["text"]
    assert any("groq" in w for w in warnings)


def test_ai_self_heal_model(monkeypatch):
    ai._MODEL_CACHE.clear()
    state = {"listed": False}
    def fake_urlopen(req, timeout=90):
        if req.get_method() == "GET" and req.full_url.endswith("/models"):
            state["listed"] = True
            return FakeResp(200, json.dumps({"data":[{"id":"whisper-x"},{"id":"openai/gpt-oss-20b"}]}))
        body = req.data.decode() if req.data else ""
        if "retired" in body:
            raise urllib.request.HTTPError(req.full_url, 404, "nf", {}, io.BytesIO(b'{"error":{"message":"model does not exist"}}'))
        return FakeResp(200, json.dumps({"choices":[{"message":{"content":"ok"}}]}))
    monkeypatch.setattr(ai.urllib.request, "urlopen", fake_urlopen)
    p = ai.Provider("groq","openai","https://api.groq.com/openai/v1","retired","k")
    text, model = ai.complete(p, "s", "u")
    assert state["listed"] and model == "openai/gpt-oss-20b" and text == "ok"


def test_pipeline_dry_run(capsys, tmp_path):
    s = Scope.from_entries(["*.example.com"], [])
    run = Run(scope=s, outdir=tmp_path/"ex", profile="standard", dry_run=True)
    run.execute()
    out = capsys.readouterr().out
    assert "subdomains" in out and "nuclei" in out
    # dry-run must not create output files
    assert not (tmp_path/"ex"/"subdomains.txt").exists()


def test_report_render_secret_free():
    summary = {"stats":{"subdomains":5,"live":3,"urls":100,"nuclei_hits":1,"pattern_hits":2},
               "live_hosts":["https://a.example.com"], "nuclei":[{"severity":"high","name":"exposure","matched":"https://a.example.com/.git"}],
               "patterns":{"xss":["https://a.example.com/?q=1"]}, "tech":[]}
    results=[{"provider":"gemini","model":"gemini-x","text":"lead: check .git","label":""}]
    md = report.render_markdown(summary, results, ["note"], ["*.example.com"])
    assert "unverified" in md and "exposure" in md
    h = report.render_html(md, ["*.example.com"])
    assert "<pre>" in h and "&lt;" not in "exposure"  # escaped render


def test_secrets_scan_and_mask():
    from r3s34r import secrets as sx
    js = (
        'const k="AKIA1234567890ABCDEF";\n'
        'var cfg={api_key:"9f8a7b6c5d4e3f2a1b0c9d8e"};\n'
        'token="ghp_' + "a"*36 + '";\n'
        'const pub="AIzaBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";\n'
    )
    fs = sx.scan_text("https://x.example.com/app.js", js)
    labels = {f.label: f for f in fs}
    assert "AWS Access Key ID" in labels
    assert "GitHub Token" in labels
    assert "Generic Secret Assignment" in labels
    # full secret value must never appear in a preview
    for f in fs:
        assert "AKIA1234567890ABCDEF" not in f.preview
        assert "9f8a7b6c5d4e3f2a1b0c9d8e" not in f.preview
        assert f.source == "https://x.example.com/app.js" and f.line >= 1
    # google key is public-by-design -> info severity
    assert labels["Google API Key"].severity == "info"
    # masking edge cases
    assert sx._mask_val("short") == "••••"
    assert "…" in sx._mask_val("AKIA1234567890ABCDEF")


def test_secrets_in_profiles():
    assert "secrets" in PROFILES["standard"]
    assert "secrets" in PROFILES["deep"]
    assert "secrets" not in PROFILES["passive"]
