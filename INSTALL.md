# Installing r3s34r

`r3s34r` is a Python tool (3.9+). It orchestrates recon tools you install
separately and triages their output with AI. These steps are for
**WSL / Ubuntu / Kali / Debian**.

---

## 1. Requirements

- **Python 3.9+** (`python3 --version`)
- **pipx** (clean, isolated install)

```bash
sudo apt update
sudo apt install -y python3 python3-pip pipx unzip git
pipx ensurepath
source ~/.bashrc
```

## 2. Install r3s34r

**From the zip** (what you have):

```bash
cd ~
unzip -o ~/r3s34r.zip         # creates ~/r3s34r
cd r3s34r
pipx install .
```

> On WSL, if the zip is in Windows Downloads:
> `ZIP=$(ls -t /mnt/c/Users/*/Downloads/r3s34r*.zip | head -1); unzip -o "$ZIP" -d ~/`

If `r3s34r` isn't found afterward:

```bash
pipx ensurepath && source ~/.bashrc
```

Verify:

```bash
r3s34r --help
r3s34r doctor      # shows which recon tools + AI keys are present
```

## 3. Install the recon tools it drives

r3s34r does not reimplement tools — it chains the ones below. Install the ones
you want (missing ones are just skipped):

```bash
# system deps
sudo apt install -y build-essential libpcap-dev jq

# Go tools (needs Go 1.23+, see FunnelRecon INSTALL.md step 2 for Go)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/ffuf/ffuf/v2@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/tomnomnom/qsreplace@latest
go install -v github.com/tomnomnom/anew@latest
go install -v github.com/tomnomnom/gf@latest
go install -v github.com/sensepost/gowitness@latest

# Python tools
pipx install arjun
pipx install dirsearch
pipx install uro

# gf patterns (needed by the 'patterns' phase)
git clone --depth 1 https://github.com/1ndianl33t/Gf-Patterns ~/.gf

# nuclei templates
nuclei -update-templates
```

FunnelRecon is optional but recommended — the `deep` profile uses it for
JS/secret/takeover analysis. Install it (see its INSTALL.md) so `funnelrecon`
is on your PATH.

Re-run `r3s34r doctor` to see everything light up ✓.

## 4. Set up AI keys (optional but it's the point)

```bash
r3s34r init        # writes ~/.config/r3s34r/config.json
```

Put keys in that file **or** export them (env wins):

```bash
export GROQ_API_KEY=...        # free
export GEMINI_API_KEY=...      # free
export OPENROUTER_API_KEY=...  # free models
# paid, optional: OPENAI_API_KEY, ANTHROPIC_API_KEY
```

Check them:

```bash
r3s34r ai-check
```

Free tiers: groq, gemini, mistral, openrouter, cerebras, together.
Paid: openai, anthropic. Local: ollama (no key). Model names auto-recover.

## 5. Run it

```bash
# See exactly what it would run, without running anything:
r3s34r run -d target.com -p standard --dry-run

# Real run, no AI, verbose progress:
r3s34r run -d target.com -p standard --no-ai -y -v

# Full scope file + out-of-scope + AI triage:
r3s34r run -l scope.txt -x oos.txt -p deep -H 'X-Bug-Bounty: handle' --ai-task all
```

Output lands in `~/r3s34r/<target>/`: `subdomains.txt`, `live.txt`, `urls.txt`,
`secrets.txt` (masked), `gf-*.txt`, `nuclei.jsonl`, and `report.html` /
`report.md` / `ai-triage.md`.

Profiles: `passive` (no active scanning), `standard` (+ crawl, secrets, gf,
nuclei), `deep` (+ FunnelRecon, params, screenshots).

---

## Updating

```bash
unzip -o ~/r3s34r.zip -d ~/
cd ~/r3s34r && pipx install --force .
```

---

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `r3s34r: command not found` | `pipx ensurepath && source ~/.bashrc` |
| `pipx install .` fails to build | `sudo apt install -y python3-pip`; ensure Python 3.9+. |
| Already installed | `pipx install --force .` |
| `doctor` shows tools as ✗ | Those tools aren't installed/on PATH — install them (step 3) or they're skipped. |
| AI provider ✗ 403/429 | 403 = provider blocked the request (often temporary/regional); 429 = free quota used up (resets). Use another provider or `--ai-provider openrouter`. |
| Nothing seems to happen on a phase | A tool is running; add `-v` to see each command, or it's a slow step (subfinder/httpx). |

---

**Authorized testing only.** r3s34r enforces your scope and exclusions at every
stage, rate-limits every tool, and never exploits or submits anything. The AI
advises; you verify and report. See `README.md` for full usage.
