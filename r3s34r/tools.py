"""External tool registry.

r3s34r does not reimplement recon tools — it orchestrates the ones you already
installed. Each entry knows its binary name (for availability checks) and how
to build its command for a phase. Missing tools are skipped with a warning, so
the pipeline degrades gracefully instead of failing.
"""
from __future__ import annotations

import shutil

# Binaries r3s34r can drive, grouped by the phase that uses them.
BINARIES = {
    "subfinder", "assetfinder", "funnelrecon",         # subdomains
    "dnsx", "httpx",                                   # resolve / probe
    "gau", "waybackurls", "katana",                    # url collection
    "gf", "uro", "qsreplace", "anew",                  # url processing
    "nuclei",                                          # vuln templates
    "ffuf", "dirsearch",                               # content discovery
    "arjun",                                           # param discovery
    "gowitness",                                       # screenshots
}


def available() -> dict[str, bool]:
    return {b: shutil.which(b) is not None for b in sorted(BINARIES)}


def have(binary: str) -> bool:
    return shutil.which(binary) is not None


def missing(required: list[str]) -> list[str]:
    return [b for b in required if not have(b)]


# ---- command builders (return argv lists; the pipeline adds I/O redirection) ----

def subfinder_cmd(root: str) -> list[str]:
    return ["subfinder", "-silent", "-all", "-d", root]


def assetfinder_cmd(root: str) -> list[str]:
    return ["assetfinder", "--subs-only", root]


def dnsx_cmd(threads: int) -> list[str]:
    # reads hostnames on stdin, prints those that resolve
    return ["dnsx", "-silent", "-a", "-resp-only", "-t", str(min(threads, 100))]


def httpx_cmd(rps: int, threads: int, ua: str) -> list[str]:
    return [
        "httpx", "-silent", "-no-color",
        "-status-code", "-title", "-tech-detect", "-web-server", "-ip",
        "-json",
        "-rate-limit", str(rps), "-threads", str(min(threads, 50)),
        "-H", f"User-Agent: {ua}",
    ]


def gau_cmd(host: str) -> list[str]:
    return ["gau", "--threads", "5", "--subs", host]


def waybackurls_cmd() -> list[str]:
    return ["waybackurls"]  # reads host on stdin


def katana_cmd(rps: int, depth: int, ua: str) -> list[str]:
    return [
        "katana", "-silent", "-jc", "-kf", "robotstxt,sitemapxml",
        "-d", str(depth), "-rl", str(rps), "-H", f"User-Agent: {ua}",
    ]


def nuclei_cmd(rps: int, extra_severity: str = "low,medium,high,critical") -> list[str]:
    # Templates only; low rate; no interactsh brute. Severity-gated to cut noise.
    return [
        "nuclei", "-silent", "-no-color", "-jsonl",
        "-rate-limit", str(rps), "-severity", extra_severity,
        "-exclude-tags", "dos,intrusive,fuzz",
    ]


def gf_cmd(pattern: str) -> list[str]:
    return ["gf", pattern]


def arjun_cmd(url: str, rps: int, outfile: str) -> list[str]:
    return ["arjun", "-u", url, "--rate-limit", str(rps), "-oJ", outfile]


def gowitness_cmd(infile: str, outdir: str) -> list[str]:
    # gowitness CLI has varied across versions; this targets the file-scan form.
    return ["gowitness", "scan", "file", "-f", infile, "--screenshot-path", outdir]
