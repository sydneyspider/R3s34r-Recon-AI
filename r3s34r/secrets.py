"""Built-in secrets / sensitive-data scanner.

Fetches in-scope JavaScript and text responses (rate-limited, scope-checked) and
greps them for high-signal secret patterns. Like FunnelRecon, it NEVER stores or
prints the full secret value — only a masked preview plus the source URL and
line, which is what a report needs. Standard library only.
"""
from __future__ import annotations

import re
import time
import urllib.request
import urllib.error
from dataclasses import dataclass

# (label, severity, compiled regex). Curated for signal over coverage.
PATTERNS = [
    ("AWS Access Key ID", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS Secret Access Key", "high", re.compile(r"(?i)aws.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]")),
    ("Google API Key", "medium", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Google OAuth Client", "low", re.compile(r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com")),
    ("Slack Token", "high", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
    ("Slack Webhook", "high", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+")),
    ("GitHub Token", "high", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("GitLab Token", "high", re.compile(r"\bglpat-[0-9A-Za-z\-_]{20,}\b")),
    ("Stripe Live Key", "high", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("Stripe Restricted Key", "high", re.compile(r"\brk_live_[0-9a-zA-Z]{24,}\b")),
    ("SendGrid Key", "high", re.compile(r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b")),
    ("Twilio SID", "medium", re.compile(r"\bAC[0-9a-fA-F]{32}\b")),
    ("Mailgun Key", "high", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b")),
    ("npm Token", "high", re.compile(r"\bnpm_[0-9A-Za-z]{36}\b")),
    ("JWT", "low", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("Private Key Block", "high", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("Generic Secret Assignment", "medium", re.compile(
        r"(?i)(?:api[_-]?key|secret|token|passwd|password|client[_-]?secret|auth[_-]?token)"
        r"['\"]?\s*[:=]\s*['\"][^'\"\s]{8,64}['\"]")),
    ("Authorization Header Value", "medium", re.compile(r"(?i)authorization['\"]?\s*[:=]\s*['\"](?:bearer |basic )?[A-Za-z0-9._\-+/=]{16,}['\"]")),
]

# These public-by-design values are reported at info level only (or skipped).
LOW_VALUE = {"Google API Key", "Google OAuth Client", "JWT"}


@dataclass
class Finding:
    label: str
    severity: str
    source: str
    line: int
    preview: str


def mask(value: str) -> str:
    """Return a safe, short excerpt — never the full secret."""
    if "PRIVATE KEY" in value:
        return "-----BEGIN PRIVATE KEY----- (not shown)"
    # for assignments, show the key name but mask the quoted value
    m = re.search(r"['\"]([^'\"]{8,})['\"]", value)
    if m and ("=" in value or ":" in value):
        head = value[:value.index(m.group(0))]
        return (head + "'" + _mask_val(m.group(1)) + "'").strip()
    return _mask_val(value)


def _mask_val(v: str) -> str:
    v = v.strip()
    n = len(v)
    if n <= 6:
        return "••••"
    if n <= 12:
        return v[:2] + "…" + v[-2:]
    return v[:4] + "…" + v[-4:]


def scan_text(source: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    seen = set()
    starts = [m.start() for m in re.finditer(r"\n", text)]
    def line_of(pos: int) -> int:
        lo, hi = 0, len(starts)
        while lo < hi:
            mid = (lo + hi) // 2
            if starts[mid] < pos:
                lo = mid + 1
            else:
                hi = mid
        return lo + 1
    for label, sev, rx in PATTERNS:
        for m in rx.finditer(text):
            val = m.group(0)
            key = (label, val)
            if key in seen:
                continue
            seen.add(key)
            s = "info" if label in LOW_VALUE else sev
            out.append(Finding(label, s, source, line_of(m.start()), mask(val)))
            if len(out) > 200:
                return out
    return out


def _fetch(url: str, ua: str, timeout: int = 15, cap: int = 3_000_000) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            return r.read(cap).decode("utf-8", "replace")
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ConnectionError, ValueError):
        return ""


def pick_targets(urls: list[str], live: list[str], limit: int) -> list[str]:
    """JS files first (richest), then a few live roots for inline secrets."""
    js = [u for u in urls if ".js" in u.lower()]
    others = [u for u in urls if u not in js]
    picked = js[:limit]
    for u in live:
        if len(picked) >= limit:
            break
        if u not in picked:
            picked.append(u)
    for u in others:
        if len(picked) >= limit:
            break
        picked.append(u)
    return picked


def run(urls: list[str], live: list[str], ua: str, rps: int, limit: int,
        scope_ok, progress=None) -> list[Finding]:
    """Scan up to `limit` in-scope targets. scope_ok(url)->bool gates each fetch."""
    delay = 1.0 / max(rps, 1)
    findings: list[Finding] = []
    targets = [u for u in pick_targets(urls, live, limit) if scope_ok(u)]
    for i, url in enumerate(targets):
        if progress and i % 10 == 0:
            progress(f"secrets: scanned {i}/{len(targets)} responses, {len(findings)} indicators")
        body = _fetch(url, ua)
        if body:
            findings.extend(scan_text(url, body))
        time.sleep(delay)
    return findings


def to_lines(findings: list[Finding]) -> list[str]:
    return [f"[{f.severity}] {f.label} | {f.source}:{f.line} | preview {f.preview}" for f in findings]
