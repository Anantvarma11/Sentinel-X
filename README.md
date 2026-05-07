# Sentinel-X

**Source:** [github.com/Anantvarma11/Sentinel-X](https://github.com/Anantvarma11/Sentinel-X)

Local-first blend of **real security tools** (**nmap-style probes**, **ClamAV** `clamscan`/`clamdscan`, optional **YARA**) plus **multi-agent AI** (**AEGIS**, **ARGUS**, **NETRA**, **VIRUS**, **RISKOS**, **STRYX** over **LangGraph**). Pick **Claude**, **GPT**, or **DeepSeek** — one completion layer. Tool output is attached as structured JSON so the models can explain risks in **plain language** for people new to cybersecurity (when an LLM is configured).

**Important:** Optional “network context” is **public egress metadata** (your machine’s public IP → geo/ASN via external APIs). It does **not** scan your LAN or neighbor devices.

**Host posture (real local signals):** On the machine running the CLI or HTTP server, Sentinel-X can attach a **read-only psutil snapshot** (memory/disk/load, connection-status counts, sample listening ports). That is **honest telemetry**, not a CVE sweep or malware scan — deeper inspection belongs to EDR, vuln scanners, or tools you integrate yourself.

**Probe scan (inventory + optional offensive tooling):** When enabled (default), **`analyze`** attaches **`probe_scan`**: interfaces, **listening** sockets, **localhost** TCP connect sweep, optional **`SENTINEL_PROBE_TCP_TARGETS`**, optional **`nmap`** (`SENTINEL_NMAP_PROFILE` = `fast` | `service` | `vuln`). Optional **ClamAV** uses **`clamdscan`** when available (**auto**) or **`clamscan`**. Optional **YARA** requires **`pip install 'sentinel-x[security]'`** plus OS **libyara**, then **`SENTINEL_YARA_*`**. All of this is **evidence for the AI** — shown in Markdown **before** the narrative — not a full enterprise SOC substitute.

**Honest limits:** Remote checks need **your** authorized targets and tooling. **ClamAV/YARA** only cover **paths and rules you configure** — not silent whole-disk EDR.

**Session memory:** Use the same **`--session mycase`** on repeated **`analyze`** / **`chat`** calls (or `session_id` in JSON) so prior queries, risk labels, actions, and short excerpts are **recalled from SQLite** into the next prompt (requires **`SENTINEL_DB_ENABLED=true`**).

**Streaming:** **`sentinel-x chat "…" --stream`** prints tokens as they arrive (vendor streaming APIs).

**TUI:** **`sentinel-x tui`** opens a **Textual** full-screen app: arrow-key sidebar, **History** with live preview and full-report modal, **Sessions**, **Analyze**, **Doctor**, **Paths**, and **`h`** for a help overlay.

## Requirements

- Python **3.11+**
- **Supported environments:** **Windows**, **macOS**, and **Linux** (and other Unix-like systems Python supports). Paths use **`platformdirs`** (config + SQLite under your user profile). Local telemetry uses **`psutil`**; some OS builds restrict socket/process visibility unless you grant the terminal elevated rights or privacy exceptions — disable **`SENTINEL_HOST_SCAN_ENABLED`** / **`SENTINEL_PROBE_SCAN_ENABLED`** or use **`--no-local-scan`** / **`include_local_host_scan: false`** if enumeration fails.
- **Optional:** an API key from **Anthropic**, **OpenAI**, or **DeepSeek** for full LangGraph + chat. Without a key, **`sentinel-x analyze`** still runs using **offline heuristics** when `SENTINEL_HEURISTIC_FALLBACK` is left at its default (`true`).

## Install (users)

From PyPI (after you publish):

```bash
pip install sentinel-x
pip install 'sentinel-x[security]'   # optional YARA rules engine (needs OS libyara)
```

From this repository:

```bash
cd Sentinel-X
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install .
pip install '.[security]'   # optional: YARA (requires libyara on the OS, e.g. brew install yara)
```

Optional HTTP API:

```bash
pip install 'sentinel-x[web]'
```

## Configure (recommended)

Interactive wizard (saved under your OS config directory, e.g. `~/.config/sentinel-x/config.json` on Linux):

```bash
sentinel-x configure          # provider → API key → analyst + chat models
sentinel-x configure show     # active setup (key masked)
sentinel-x configure path     # show config file path
```

If **`analyze`** fails with **HTTP 402 / insufficient balance** from your vendor, that is an account billing issue on the provider side. With **`SENTINEL_FALLBACK_ON_VENDOR_ERROR=true`** (default), Sentinel-X **still completes analyze** using offline heuristics and sets **`mode`** to **`offline_fallback`** so you keep local probe context plus a structured triage narrative.

Or use environment variables (override file when `SENTINEL_API_KEY` is set):

```bash
export SENTINEL_PROVIDER=deepseek   # anthropic | openai | deepseek
export SENTINEL_API_KEY=...
export SENTINEL_MODEL=deepseek-reasoner
export SENTINEL_CHAT_MODEL=deepseek-chat
```

Legacy `.env` keys `DEEPSEEK_*` still work if you do not use the wizard.

Copy `.env.example` to `.env` for flags such as `PUBLIC_IP_LOOKUP_ENABLED`, `SENTINEL_OFFLINE`, `SENTINEL_HEURISTIC_FALLBACK`, and `SENTINEL_DB_*` (local SQLite trail).

### Database (local only)

Analyses can be appended to a **SQLite** file under your OS user data directory (e.g. macOS `~/Library/Application Support/sentinel-x/sentinel.db`), controlled by `SENTINEL_DB_ENABLED` and optional `SENTINEL_DB_PATH`. There is **no hosted database** — everything stays on disk unless you copy the file yourself.

Browse stored data:

- **`sentinel-x history`** — table of recent analysis runs (id, time, mode, risk, query).
- **`sentinel-x inspect <id>`** — full saved report plus optional JSON snapshot (network + host posture as recorded).
- **`sentinel-x sessions`** — sessions created via **`--session`**; **`sentinel-x sessions --show <id>`** lists each stored turn (queries, actions, excerpts).

Database file path: **`sentinel-x doctor`** (or `sentinel-x configure path` for LLM config — different file).

## CLI

```bash
sentinel-x tui                 # full-screen UI (recommended entry)
sentinel-x doctor              # Rich status table (no vendor API call)
sentinel-x version
sentinel-x analyze "SSH brute force spikes from 203.0.113.4" --session prod-incident-42
sentinel-x analyze "SSH brute force spikes from 203.0.113.4" --json
sentinel-x history             # recent runs (ids for inspect)
sentinel-x inspect 12          # full text + stored context JSON for run 12
sentinel-x sessions            # --session recall keys
sentinel-x sessions --show mycase
sentinel-x chat                # interactive REPL (/exit to quit)
sentinel-x chat "How do I harden RDP?" --stream
sentinel-x serve               # HTTP API on http://127.0.0.1:8000 (needs [web])
```

Useful flags:

- `--offline-network` — no ipify/ipwho calls (query-only context).
- `--skip-enrichment` — skip ipwho.is but still uses ipify egress probe by default.
- `--no-local-scan` — skip psutil host posture and **probe_scan** for that run (AI narrative without local telemetry).
- `--public-ip x.x.x.x` — override enriched IP.
- `--plain` — skip Markdown formatting on analyze/chat output.

`POST /analyze` and **`POST /chat`** accept **`include_local_host_scan`** (default `true`). Set `false` to omit posture + probes from the JSON context for that request.

`POST /analyze` responses include optional **`mode`**: `llm` or `offline`.

## Publish for downloads

### PyPI

```bash
pip install build twine
python -m build
twine upload dist/*
```

Source repository: [github.com/Anantvarma11/Sentinel-X](https://github.com/Anantvarma11/Sentinel-X).

### GitHub Releases

Attach **wheel + sdist** from `dist/` built with `python -m build`. Users can also `pip install git+https://github.com/Anantvarma11/Sentinel-X.git`.

## Docker (HTTP mode)

```bash
docker build -t sentinel-x .
docker run --rm -e DEEPSEEK_API_KEY=... -p 8000:8000 sentinel-x
```

Pass `SENTINEL_*` env vars instead if you use OpenAI or Anthropic.

## License

MIT — see [LICENSE](LICENSE).
