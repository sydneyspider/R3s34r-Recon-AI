"""The orchestration engine.

Phases run in order; each writes into the target's workdir and scope-filters
its output before the next phase uses it. Phases are resumable (a .done marker
skips completed work) and support --dry-run (print the commands, run nothing).

Profiles:
  passive  : subdomains + probe + URL collection (no active scanning)
  standard : passive + katana crawl + gf pattern extraction + nuclei
  deep     : standard + funnelrecon + arjun param discovery + screenshots

Nothing here exploits anything. nuclei runs non-intrusive templates only
(dos/intrusive/fuzz excluded), rate-limited. Scope and rate limits are enforced
on every external call.
"""
from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import secrets as secrets_mod
from . import tools
from .scope import Scope

PROFILES = {
    "passive":  ["subdomains", "probe", "urls"],
    "standard": ["subdomains", "probe", "urls", "secrets", "patterns", "nuclei"],
    "deep":     ["subdomains", "probe", "urls", "secrets", "patterns", "nuclei", "funnelrecon", "params", "screenshots"],
}


@dataclass
class Run:
    scope: Scope
    outdir: Path
    rps: int = 5
    threads: int = 20
    depth: int = 2
    profile: str = "standard"
    user_agent: str = "r3s34r"
    identify_header: str = ""
    dry_run: bool = False
    resume: bool = False
    verbose: bool = False
    log: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

    # ---- helpers ----
    def _say(self, msg: str):
        line = f"[r3s34r] {msg}"
        self.log.append(line)
        print(line, flush=True)

    def _done_marker(self, phase: str) -> Path:
        return self.outdir / f".{phase}.done"

    def _should_skip(self, phase: str) -> bool:
        return self.resume and self._done_marker(phase).exists()

    def _mark_done(self, phase: str):
        if not self.dry_run:
            self._done_marker(phase).write_text(time.strftime("%Y-%m-%dT%H:%M:%SZ"))

    def _sh(self, argv, stdin_file=None, stdout_file=None, timeout=1800):
        """Run one external command (or print it in dry-run)."""
        shown = " ".join(argv)
        if stdin_file:
            shown = f"{shown}  < {stdin_file}"
        if stdout_file:
            shown = f"{shown}  > {stdout_file}"
        if self.dry_run:
            print("   $ " + shown)
            return 0, ""
        if self.verbose:
            print("   $ " + shown, flush=True)
        else:
            print(f"   … running {argv[0]}", flush=True)
        fin = open(stdin_file) if stdin_file else None
        fout = open(stdout_file, "w") if stdout_file else subprocess.PIPE
        try:
            proc = subprocess.run(argv, stdin=fin, stdout=fout if stdout_file else subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=timeout, text=True)
            out = "" if stdout_file else (proc.stdout or "")
            if proc.returncode != 0 and proc.stderr:
                self.warnings.append(f"{argv[0]}: {proc.stderr.strip()[:160]}")
            return proc.returncode, out
        except FileNotFoundError:
            self.warnings.append(f"{argv[0]}: not installed, skipped")
            return 127, ""
        except subprocess.TimeoutExpired:
            self.warnings.append(f"{argv[0]}: timed out")
            return 124, ""
        finally:
            if fin:
                fin.close()
            if stdout_file and not self.dry_run:
                fout.close()

    def _read_lines(self, path: Path) -> list[str]:
        if self.dry_run or not path.exists():
            return []
        return [l.strip() for l in path.read_text().splitlines() if l.strip()]

    def _write(self, path: Path, lines):
        if self.dry_run:
            return
        path.write_text("\n".join(lines) + ("\n" if lines else ""))

    # ---- phases ----
    def phase_subdomains(self):
        out = self.outdir / "subdomains.txt"
        raw: set[str] = set()
        for root in self.scope.roots():
            if tools.have("subfinder"):
                _, _ = self._sh(tools.subfinder_cmd(root), stdout_file=str(self.outdir / f".sf_{root}.txt"))
                raw.update(self._read_lines(self.outdir / f".sf_{root}.txt"))
            if tools.have("assetfinder"):
                _, text = self._sh(tools.assetfinder_cmd(root))
                raw.update(text.splitlines())
            # seed roots themselves
            raw.add(root)
        in_scope = self.scope.filter(raw if raw else self.scope.roots())
        self._write(out, in_scope)
        self._say(f"subdomains: {len(in_scope)} in-scope hosts -> {out.name}")
        return out

    def phase_probe(self):
        subs = self.outdir / "subdomains.txt"
        live_json = self.outdir / "httpx.jsonl"
        live_txt = self.outdir / "live.txt"
        if tools.have("httpx"):
            self._sh(tools.httpx_cmd(self.rps, self.threads, self.user_agent),
                     stdin_file=str(subs), stdout_file=str(live_json))
            urls = []
            for line in self._read_lines(live_json):
                try:
                    obj = json.loads(line)
                    u = obj.get("url") or obj.get("input")
                    if u and self.scope.contains(u):
                        urls.append(u)
                except json.JSONDecodeError:
                    continue
            self._write(live_txt, sorted(set(urls)))
            self._say(f"probe: {len(urls)} live in-scope URLs -> {live_txt.name}")
        else:
            self.warnings.append("httpx missing: probe skipped")
        return live_txt

    def phase_urls(self):
        hosts = self._read_lines(self.outdir / "subdomains.txt") or self.scope.roots()
        allu = self.outdir / "urls.txt"
        collected: set[str] = set()
        for host in hosts[:300]:
            if tools.have("gau"):
                _, text = self._sh(tools.gau_cmd(host))
                collected.update(text.splitlines())
            elif tools.have("waybackurls"):
                tmp = self.outdir / ".wb_in.txt"
                self._write(tmp, [host])
                _, text = self._sh(tools.waybackurls_cmd(), stdin_file=str(tmp))
                collected.update(text.splitlines())
        in_scope = self.scope.filter_urls(collected)
        # optional dedupe with uro
        self._write(allu, in_scope)
        if tools.have("uro") and not self.dry_run and in_scope:
            self._sh(["uro", "-i", str(allu), "-o", str(allu)])
        self._say(f"urls: {len(in_scope)} in-scope URLs -> {allu.name}")
        return allu

    def phase_patterns(self):
        urls = self.outdir / "urls.txt"
        if not tools.have("gf"):
            self.warnings.append("gf missing: pattern extraction skipped")
            return
        found = {}
        for pat in ("xss", "ssrf", "redirect", "sqli", "idor", "lfi", "rce", "ssti"):
            of = self.outdir / f"gf-{pat}.txt"
            self._sh(tools.gf_cmd(pat), stdin_file=str(urls), stdout_file=str(of))
            n = len(self._read_lines(of))
            if n:
                found[pat] = n
        self._say(f"patterns: " + (", ".join(f"{k}={v}" for k, v in found.items()) or "none"))

    def phase_nuclei(self):
        live = self.outdir / "live.txt"
        out = self.outdir / "nuclei.jsonl"
        if not tools.have("nuclei"):
            self.warnings.append("nuclei missing: scan skipped")
            return out
        self._sh(tools.nuclei_cmd(self.rps), stdin_file=str(live), stdout_file=str(out))
        self._say(f"nuclei: {len(self._read_lines(out))} template hits -> {out.name}")
        return out

    def phase_funnelrecon(self):
        if not tools.have("funnelrecon"):
            self.warnings.append("funnelrecon missing: deep JS/secret/takeover analysis skipped")
            return
        scope_file = self.outdir / ".fr_scope.txt"
        self._write(scope_file, self.scope.describe())
        argv = ["funnelrecon", "-l", str(scope_file), "-authorized",
                "-profile", "standard", "-rps", str(self.rps),
                "-outdir", str(self.outdir / "funnelrecon")]
        if self.identify_header:
            argv += ["-H", self.identify_header]
        self._sh(argv)
        self._say("funnelrecon: JS/secret/takeover analysis complete")

    def phase_params(self):
        xss = self.outdir / "gf-xss.txt"
        targets = self._read_lines(xss)[:20]
        if not tools.have("arjun") or not targets:
            if not tools.have("arjun"):
                self.warnings.append("arjun missing: param discovery skipped")
            return
        for i, url in enumerate(targets):
            self._sh(tools.arjun_cmd(url, self.rps, str(self.outdir / f"arjun-{i}.json")))
        self._say(f"params: arjun ran on {len(targets)} candidate URLs")

    def phase_screenshots(self):
        live = self.outdir / "live.txt"
        if not tools.have("gowitness") or not self._read_lines(live):
            if not tools.have("gowitness"):
                self.warnings.append("gowitness missing: screenshots skipped")
            return
        self._sh(tools.gowitness_cmd(str(live), str(self.outdir / "screenshots")))
        self._say("screenshots: captured live hosts")

    def phase_secrets(self):
        urls = self._read_lines(self.outdir / "urls.txt")
        live = self._read_lines(self.outdir / "live.txt")
        out = self.outdir / "secrets.txt"
        if self.dry_run:
            print(f"   … built-in secret scan over up to 250 in-scope JS/responses (masked)")
            return out
        if not urls and not live:
            self._say("secrets: no URLs to scan yet")
            return out
        findings = secrets_mod.run(
            urls, live, self.user_agent, self.rps, limit=250,
            scope_ok=self.scope.contains, progress=self._say,
        )
        self._write(out, secrets_mod.to_lines(findings))
        highs = sum(1 for f in findings if f.severity == "high")
        self._say(f"secrets: {len(findings)} indicators ({highs} high) -> {out.name} (values masked)")
        return out

    PHASE_FN = {
        "subdomains": phase_subdomains, "probe": phase_probe, "urls": phase_urls,
        "secrets": phase_secrets, "patterns": phase_patterns, "nuclei": phase_nuclei, "funnelrecon": phase_funnelrecon,
        "params": phase_params, "screenshots": phase_screenshots,
    }

    def execute(self) -> None:
        self.outdir.mkdir(parents=True, exist_ok=True)
        phases = PROFILES.get(self.profile, PROFILES["standard"])
        self._say(f"profile '{self.profile}': {len(phases)} phases on {', '.join(self.scope.describe())}")
        for phase in phases:
            if self._should_skip(phase):
                self._say(f"skip {phase} (already done; --resume)")
                continue
            self._say(f"==> {phase}")
            self.PHASE_FN[phase](self)
            self._mark_done(phase)
