"""Scope enforcement — the safety core of r3s34r.

A target host is in scope only if it matches an in-scope entry AND does not
match any out-of-scope entry. Exclusions always win. Every hostname produced
by any tool is filtered through here before the next stage uses it, so an
out-of-scope asset can never be probed, crawled, scanned or fuzzed.

Entry syntax (one per line in a scope/exclusion file; '#' comments ignored):
    example.com        exact host
    *.example.com      example.com and every subdomain
    .example.com       same as *.example.com
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable


class Scope:
    def __init__(self, exact: set[str], wild: set[str], excl_exact: set[str], excl_wild: set[str]):
        self.exact = exact
        self.wild = wild
        self.excl_exact = excl_exact
        self.excl_wild = excl_wild

    @staticmethod
    def _norm(host: str) -> str:
        host = host.strip().lower().rstrip(".")
        # strip scheme / path / port if a URL slipped in
        if "://" in host:
            host = host.split("://", 1)[1]
        host = host.split("/", 1)[0].split(":", 1)[0]
        return host

    @classmethod
    def parse_entry(cls, line: str) -> tuple[str, bool]:
        line = line.strip()
        if " " in line:
            line = line.split()[0]
        wild = False
        if line.startswith("*."):
            line, wild = line[2:], True
        elif line.startswith("."):
            line, wild = line[1:], True
        return cls._norm(line), wild

    @classmethod
    def from_entries(cls, in_entries: Iterable[str], out_entries: Iterable[str]) -> "Scope":
        exact, wild, ex_e, ex_w = set(), set(), set(), set()
        for e in in_entries:
            if not e.strip() or e.strip().startswith("#"):
                continue
            host, w = cls.parse_entry(e)
            (wild if w else exact).add(host)
        for e in out_entries:
            if not e.strip() or e.strip().startswith("#"):
                continue
            host, w = cls.parse_entry(e)
            (ex_w if w else ex_e).add(host)
        if not exact and not wild:
            raise ValueError("empty scope")
        return cls(exact, wild, ex_e, ex_w)

    @classmethod
    def from_files(cls, scope_file: str, exclude_file: str | None = None) -> "Scope":
        in_lines = Path(scope_file).read_text().splitlines()
        out_lines = Path(exclude_file).read_text().splitlines() if exclude_file else []
        return cls.from_entries(in_lines, out_lines)

    @classmethod
    def from_domain(cls, domain: str, exclude_file: str | None = None) -> "Scope":
        out_lines = Path(exclude_file).read_text().splitlines() if exclude_file else []
        return cls.from_entries(["*." + cls._norm(domain)], out_lines)

    def _matches(self, host: str, exact: set[str], wild: set[str]) -> bool:
        if host in exact:
            return True
        for root in wild:
            if host == root or host.endswith("." + root):
                return True
        return False

    def excluded(self, host: str) -> bool:
        host = self._norm(host)
        return self._matches(host, self.excl_exact, self.excl_wild)

    def contains(self, host: str) -> bool:
        host = self._norm(host)
        if not host or self.excluded(host):
            return False
        return self._matches(host, self.exact, self.wild)

    def filter(self, hosts: Iterable[str]) -> list[str]:
        seen, out = set(), []
        for h in hosts:
            n = self._norm(h)
            if n and n not in seen and self.contains(n):
                seen.add(n)
                out.append(n)
        return sorted(out)

    def filter_urls(self, urls: Iterable[str]) -> list[str]:
        out, seen = [], set()
        for u in urls:
            host = self._norm(u)
            if host and self.contains(host) and u not in seen:
                seen.add(u)
                out.append(u)
        return out

    def roots(self) -> list[str]:
        """Roots to seed subdomain enumeration (wildcards + exact)."""
        return sorted(self.wild | self.exact)

    def describe(self) -> list[str]:
        return sorted(list(self.exact) + ["*." + w for w in self.wild])
