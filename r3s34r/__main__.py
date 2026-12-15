"""r3s34r — AI-driven bug bounty recon orchestrator.

Chains your installed recon tools (subfinder, httpx, katana, gau, gf, nuclei,
arjun, funnelrecon...) into a scope-safe, rate-limited pipeline, then uses free
or paid LLMs to triage the output into a ranked, explained findings list.

Authorized testing only. The AI advises; you verify and report.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import ai, config, report, tools
from .pipeline import PROFILES, Run
from .scope import Scope

BANNER = r"""
  ____ _____ ____  _____ _  _   ____
 |  _ \___ / ___|___ /| || | | |  _ \
 | |_) ||_ \___ \ |_ \| || |_| | |_) |   r3s34r
 |  _ < __) |__) |__) |__   _| |  _ <    AI-driven recon
 |_| \_\____/____/____/   |_| |_| \_\    authorized use only
"""


def _build_scope(args) -> Scope:
    if args.domain:
        return Scope.from_domain(args.domain, args.exclude)
    if args.list:
        return Scope.from_files(args.list, args.exclude)
    raise SystemExit("provide -d <domain> or -l <scope-file>")


def cmd_init(args):
    path = config.init(force=args.force)
    print(f"Config ready at {path}")
    print("Add your AI keys there (or export GROQ_API_KEY / GEMINI_API_KEY / ... in your shell).")
    print("Free tiers: groq, gemini, mistral, openrouter, cerebras, together. Paid: openai, anthropic.")


def cmd_doctor(args):
    print(BANNER)
    avail = tools.available()
    print("External tools:")
    for name, ok in avail.items():
        print(f"  {'✓' if ok else '✗'} {name}")
    missing = [n for n, ok in avail.items() if not ok]
    if missing:
        print(f"\n{len(missing)} missing — the pipeline will skip phases that need them.")
    cfg = config.load()
    provs = ai.detect(cfg)
    print("\nAI providers configured: " + (", ".join(p.name for p in provs) or "none (run 'r3s34r init')"))


def cmd_ai_check(args):
    cfg = config.load()
    provs = ai.detect(cfg, only=args.provider or "", model=args.model or "")
    if not provs:
        print("No AI providers configured. Run 'r3s34r init' and add a key, or export GROQ_API_KEY.")
        return
    print(f"Checking {len(provs)} provider(s)...")
    ok = 0
    for p in provs:
        try:
            text, model = ai.complete(p, "connectivity test", "Reply with exactly: OK", timeout=30)
            ok += 1
            print(f"  ✓ {p.name} [{model}] -> {text.strip()[:40]}")
        except Exception as e:
            print(f"  ✗ {p.name} -> {str(e)[:150]}")
    print(f"{ok}/{len(provs)} working.")


def cmd_run(args):
    cfg = config.load()
    scope = _build_scope(args)
    outdir = config.workdir(cfg) / (args.domain or Path(args.list).stem)
    run = Run(
        scope=scope, outdir=outdir,
        rps=args.rps or config.setting(cfg, "rps"),
        threads=args.threads or config.setting(cfg, "threads"),
        depth=args.depth,
        profile=args.profile or config.setting(cfg, "profile"),
        user_agent=config.setting(cfg, "user_agent"),
        identify_header=args.header or config.setting(cfg, "identify_header") or "",
        dry_run=args.dry_run, resume=args.resume, verbose=args.verbose,
    )
    if not args.dry_run and not args.yes:
        print(BANNER)
        print(f"Target scope: {', '.join(scope.describe())}")
        print(f"Profile: {run.profile} | rps: {run.rps} | out: {outdir}")
        if input("Confirm you are AUTHORIZED to test this scope [y/N]: ").strip().lower() != "y":
            raise SystemExit("aborted")
    else:
        print(BANNER)

    run.execute()

    if args.dry_run:
        print("\n[dry-run] no commands were executed.")
        return

    # AI triage
    summary = report.collect(outdir)
    results, warnings = [], list(run.warnings)
    if not args.no_ai:
        provs = ai.detect(cfg, only=args.ai_provider or "", model=args.ai_model or "")
        if provs:
            run._say(f"AI triage with {', '.join(p.name for p in provs)} ({args.ai_task})")
            r, w = report.run_ai(provs, args.ai_task, summary, scope.describe(),
                                 mode="all" if args.ai_all else "failover")
            results, warnings = r, warnings + w
        else:
            warnings.append("AI skipped: no provider key (run 'r3s34r init')")
    page = report.write_all(outdir, summary, results, warnings, scope.describe())
    run._say(f"report: {page}")
    print(f"\nDone. Open {page}  |  findings: {outdir/'report.md'}")


def cmd_chat(args):
    cfg = config.load()
    provs = ai.detect(cfg, only=args.provider or "", model=args.model or "")
    if not provs:
        print("No AI providers configured. Run 'r3s34r init'.")
        return
    context = ""
    if args.context:
        data = Path(args.context).read_text()[:48000]
        context = "Recon data for reference (unverified leads):\n" + data
    history = [("system", ai.SYSTEM_PROMPT)]
    if context:
        history.append(("user", context))
        history.append(("assistant", "Loaded. Ask me about these recon results."))
        print(f"Loaded context from {args.context}")
    print(f"r3s34r chat — providers: {', '.join(p.name for p in provs)}  (/exit to quit)")
    while True:
        try:
            msg = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if msg in ("/exit", "/quit"):
            return
        if not msg:
            continue
        # single-shot with context prepended (keeps it simple + within free limits)
        user = (context + "\n\n" if context else "") + msg
        res, warn = ai.triage(provs, ai.SYSTEM_PROMPT, user, mode="failover")
        if res:
            print(f"{res[0]['provider']}> {res[0]['text']}\n")
        else:
            print("  (all providers failed: " + "; ".join(warn) + ")")


def build_parser():
    p = argparse.ArgumentParser(prog="r3s34r", description="AI-driven bug bounty recon orchestrator (authorized use only)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("init", help="create the config file (AI keys + settings)")
    sp.add_argument("--force", action="store_true", help="overwrite an existing config")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("doctor", help="show installed tools and configured AI providers")
    sp.set_defaults(func=cmd_doctor)

    sp = sub.add_parser("ai-check", help="ping each configured AI provider")
    sp.add_argument("--provider", default="")
    sp.add_argument("--model", default="")
    sp.set_defaults(func=cmd_ai_check)

    sp = sub.add_parser("chat", help="interactive AI chat (optionally with -c report.json)")
    sp.add_argument("-c", "--context", default="")
    sp.add_argument("--provider", default="")
    sp.add_argument("--model", default="")
    sp.set_defaults(func=cmd_chat)

    sp = sub.add_parser("run", help="run the recon pipeline on a scope")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("-d", "--domain", help="authorized root domain (covers subdomains)")
    g.add_argument("-l", "--list", help="scope file (exact hosts and *.wildcards)")
    sp.add_argument("-x", "--exclude", help="out-of-scope file (always enforced)")
    sp.add_argument("-p", "--profile", choices=list(PROFILES), help="passive | standard | deep")
    sp.add_argument("--rps", type=int, help="global request rate (default from config)")
    sp.add_argument("--threads", type=int, help="concurrency (default from config)")
    sp.add_argument("--depth", type=int, default=2, help="crawl depth for katana")
    sp.add_argument("-H", "--header", help="identification header, e.g. 'X-Bug-Bounty: handle'")
    sp.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")
    sp.add_argument("--resume", action="store_true", help="skip phases already completed")
    sp.add_argument("-v", "--verbose", action="store_true", help="print each command as it runs")
    sp.add_argument("-y", "--yes", action="store_true", help="skip the authorization prompt")
    sp.add_argument("--no-ai", action="store_true", help="skip AI triage")
    sp.add_argument("--ai-provider", default="", help="force one provider (default: auto/failover)")
    sp.add_argument("--ai-model", default="")
    sp.add_argument("--ai-all", action="store_true", help="every provider triages in parallel")
    sp.add_argument("--ai-task", default="triage", choices=["triage", "plan", "report", "all"])
    sp.set_defaults(func=cmd_run)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except KeyboardInterrupt:
        print("\ninterrupted")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
