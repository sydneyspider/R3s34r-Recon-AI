"""Consolidate a run's raw outputs into a findings summary and an AI triage.

This is the 'produce findings, not output' layer: it collects what the tools
emitted, builds a compact secret-free summary, and asks the AI to prioritize
and plan manual verification.
"""
from __future__ import annotations

import html
import json
from pathlib import Path

from . import ai


def collect(outdir: Path) -> dict:
    """Gather a compact, structured summary from a run directory."""
    def lines(name):
        p = outdir / name
        return [l for l in p.read_text().splitlines() if l.strip()] if p.exists() else []

    def jsonl(name):
        out = []
        p = outdir / name
        if p.exists():
            for line in p.read_text().splitlines():
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
        return out

    hosts = lines("subdomains.txt")
    live = lines("live.txt")
    urls = lines("urls.txt")
    nuclei = jsonl("nuclei.jsonl")
    probe = jsonl("httpx.jsonl")
    secret_lines = lines("secrets.txt")

    patterns = {}
    for pat in ("xss", "ssrf", "redirect", "sqli", "idor", "lfi", "rce", "ssti"):
        got = lines(f"gf-{pat}.txt")
        if got:
            patterns[pat] = got[:40]

    nuclei_summary = []
    for n in nuclei:
        info = n.get("info", {})
        nuclei_summary.append({
            "severity": info.get("severity", "unknown"),
            "name": info.get("name") or n.get("template-id", ""),
            "matched": n.get("matched-at") or n.get("host", ""),
        })
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": 0}
    nuclei_summary.sort(key=lambda x: sev_rank.get(x["severity"], 0), reverse=True)

    tech = []
    for p in probe[:200]:
        t = p.get("tech") or p.get("technologies")
        if t:
            tech.append({"url": p.get("url"), "status": p.get("status_code"),
                         "title": p.get("title"), "tech": t})

    return {
        "stats": {
            "subdomains": len(hosts), "live": len(live), "urls": len(urls),
            "nuclei_hits": len(nuclei), "pattern_hits": sum(len(v) for v in patterns.values()),
            "secret_indicators": len(secret_lines),
        },
        "secrets": secret_lines[:80],
        "live_hosts": live[:150],
        "nuclei": nuclei_summary[:80],
        "patterns": patterns,
        "tech": tech[:60],
    }


def ai_payload(task: str, summary: dict, scope_desc: list[str]) -> str:
    instruction = {
        "triage": ("Triage these recon results. Give: (1) a 2-3 sentence attack-surface overview, "
                   "(2) a ranked shortlist of the most promising leads with one line each on why and what "
                   "to check manually, (3) likely false positives, (4) a short 'do this next' list."),
        "plan": ("Produce a focused MANUAL testing plan grouped by issue type. For each group: which hosts/URLs "
                 "first, what a human checks (not payloads), how to confirm scope. Rank by impact."),
        "report": ("For the single most promising lead, draft a responsible-disclosure report skeleton "
                   "(Title, Summary, Affected asset, Steps to reproduce as a checklist to fill in after manual "
                   "verification, Impact, Remediation). Note the user must verify before submitting."),
    }.get(task, "Triage these recon results concisely.")
    blob = json.dumps({"scope": scope_desc, **summary}, indent=1)[:48000]
    return f"{instruction}\n\nRecon data (JSON):\n```json\n{blob}\n```"


def run_ai(providers, task, summary, scope_desc, mode="failover"):
    if not providers:
        return [], ["no AI providers configured"]
    if task == "all":
        jobs = [(t, ai_payload(t, summary, scope_desc)) for t in ("triage", "plan", "report")]
        return ai.team(providers, ai.SYSTEM_PROMPT, jobs)
    return ai.triage(providers, ai.SYSTEM_PROMPT, ai_payload(task, summary, scope_desc), mode=mode)


def render_markdown(summary: dict, results: list, warnings: list, scope_desc: list[str]) -> str:
    s = summary["stats"]
    out = ["# r3s34r report\n",
           f"**Scope:** {', '.join(scope_desc)}\n",
           f"- Subdomains: {s['subdomains']} | Live: {s['live']} | URLs: {s['urls']} "
           f"| nuclei hits: {s['nuclei_hits']} | secrets: {s.get('secret_indicators',0)} | pattern leads: {s['pattern_hits']}\n",
           "> Everything below is an **unverified lead**. Verify manually, in scope, before reporting.\n"]
    if summary.get("secrets"):
        out.append("## secret indicators (masked — values never stored)\n")
        for line in summary["secrets"][:40]:
            out.append(f"- {line}")
        out.append("")
    if summary["nuclei"]:
        out.append("## nuclei template hits\n")
        for n in summary["nuclei"][:30]:
            out.append(f"- **[{n['severity']}]** {n['name']} — `{n['matched']}`")
        out.append("")
    if results:
        out.append("## AI triage\n")
        for r in results:
            head = f"{r['provider']} ({r['model']})"
            if r.get("label"):
                head = f"{r['label'].title()} — {head}"
            out.append(f"### {head}\n\n{r['text']}\n")
    if warnings:
        out.append("## Notes\n")
        out.extend(f"- {w}" for w in warnings)
    return "\n".join(out)


def render_html(md_text: str, scope_desc: list[str]) -> str:
    body = html.escape(md_text)
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<title>r3s34r — {html.escape(', '.join(scope_desc))}</title>"
        "<style>body{background:#0b0f14;color:#d6e2ee;font:14px/1.6 ui-monospace,monospace;"
        "max-width:980px;margin:0 auto;padding:32px}h1,h2,h3{color:#38d6e8}"
        "pre{white-space:pre-wrap;word-break:break-word}</style></head>"
        f"<body><pre>{body}</pre></body></html>"
    )


def write_all(outdir: Path, summary, results, warnings, scope_desc):
    outdir.mkdir(parents=True, exist_ok=True)
    md = render_markdown(summary, results, warnings, scope_desc)
    (outdir / "report.md").write_text(md)
    (outdir / "report.html").write_text(render_html(md, scope_desc))
    if results:
        (outdir / "ai-triage.md").write_text(md)
    return outdir / "report.html"
