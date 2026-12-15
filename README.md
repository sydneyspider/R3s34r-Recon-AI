# r3s34r — AI-driven bug bounty recon orchestrator

`r3s34r` ("research recon") chains the recon tools you already have into one
scope-safe, rate-limited pipeline, then uses **free or paid LLMs** to triage the
raw output into a **ranked, explained findings list** — so you spend your time
verifying leads, not reading 50,000 lines of tool output.

> The 2026 lesson from reconFTW / BBOT / Osmedeus: recon speed was never the
> bottleneck — **decision-making** was. r3s34r automates the decision layer.

**Authorized testing only.** The AI analyzes and plans; *you* verify and report.
It never exploits anything and never submits anything.

## What it chains

`subfinder` + `assetfinder` → `dnsx`/`httpx` → `gau`/`waybackurls`/`katana` →
`gf` pattern extraction → `nuclei` (non-intrusive templates) → `funnelrecon`
(JS/secrets/takeover) → `arjun` (params) → `gowitness`. Missing tools are
skipped with a warning — it degrades gracefully.

Every hostname produced by any tool is filtered through your **scope + exclusions**
before the next stage touches it, and a global rate limit is passed to every tool.

## Install (WSL / Linux)

```bash
pipx install ./r3s34r          # from this folder
# or:  pip install --user ./r3s34r
r3s34r doctor                  # shows which tools + AI keys are present
```

Needs Python 3.9+. The recon tools themselves are the ones you installed
separately (subfinder, httpx, nuclei, katana, gau, gf, arjun, funnelrecon, ...).

## Set up AI keys

```bash
r3s34r init        # writes ~/.config/r3s34r/config.json
```

Put keys in that file **or** just export them in your shell (env wins):

```bash
export GROQ_API_KEY=...        # free
export GEMINI_API_KEY=...      # free
export MISTRAL_API_KEY=...     # free
# paid, optional:
export OPENAI_API_KEY=...
export ANTHROPIC_API_KEY=...
```

Check them:

```bash
r3s34r ai-check
```

Free tiers: groq, gemini, mistral, openrouter, cerebras, together.
Paid: openai, anthropic. Local: ollama (`--provider ollama`, no key).
Model names auto-recover if a provider retires one.

## Run

```bash
# Gentle first pass on a single domain
r3s34r run -d target.com -p passive --rps 2

# Full scope file + out-of-scope, standard profile, AI triage
r3s34r run -l scope.txt -x oos.txt -p standard -H 'X-Bug-Bounty: handle'

# Deep: adds funnelrecon, param discovery, screenshots; team-mode AI
r3s34r run -d target.com -p deep --ai-task all

# See exactly what it would run, without running anything
r3s34r run -d target.com -p deep --dry-run

# Resume a scan that stopped
r3s34r run -d target.com -p deep --resume
```

Output lands in `~/r3s34r/<target>/`: `subdomains.txt`, `live.txt`, `urls.txt`,
`gf-*.txt`, `nuclei.jsonl`, and the payoff — **`report.html`**, `report.md`,
`ai-triage.md`.

### Profiles

| Profile | Phases |
| --- | --- |
| `passive`  | subdomains → probe → URL collection (no active scanning) |
| `standard` | passive + katana crawl + gf patterns + nuclei |
| `deep`     | standard + funnelrecon + arjun params + screenshots |

### AI triage options

```
--ai-task triage|plan|report|all   what the AI produces (all = team mode)
--ai-all                           every provider triages in parallel
--ai-provider groq                 force one provider
--no-ai                            skip the AI layer
```

## Chat about the results

```bash
r3s34r chat -c ~/r3s34r/target.com/report.md
```

## Safety

- Scope and exclusions are enforced on every host, at every stage.
- `nuclei` runs with `dos,intrusive,fuzz` excluded and a rate limit.
- Nothing is exploited or submitted; findings are unverified leads to confirm by hand.
- `run` asks you to confirm authorization (skip with `-y` for automation).
