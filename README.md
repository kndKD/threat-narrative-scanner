# Threat Narrative Scanner

**Innovation: LLM Threat Narrative Generator**

Scan the Project 1/2 Flask app with Nmap + Wireshark/tshark, then turn
the raw output into a readable report: an executive summary a
non-technical reader can follow, plus a technical remediation plan —
in JSON and Markdown.

## Purpose

Raw scan output is a wall of ports and packets. This project makes it
a story: what is exposed, how bad is it, and what do you fix first.

## Architecture

See [docs/architecture.md](docs/architecture.md) — Nmap XML + tshark
stats → parser → rule-based risk rating → narrative → `report.md`
+ `report.json`, driven end to end by the Day 6 live-scan runner.

## Safety rule (hard)

Scan ONLY the user's own app — localhost, or the user's own free-tier
host from Project 2. Never scan a third-party host, and never scan an
address the user has not approved for this project. The live-scan
runner enforces this: its default target is 127.0.0.1 and any other
host is refused unless `--allow-host` names that exact target.

## Tools used

Python 3.12, Nmap, tshark (Wireshark), pytest, ruff, GitHub Actions.
The narrative is rule-based by default; the LLM narrative uses Ollama
locally (free) when available, and falls back to rule-based text when
it is not. No paid tools.

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q
python app/main.py
# Scan only your own app:
python live_scan.py --target 127.0.0.1
# Scan a deployed host that is your own, only with explicit opt-in:
# python live_scan.py --target <host> --allow-host <host>
```

## Status (Day 7 — full week)

- Day 1 (14 Nov): Project 1 app copied in as the scan target, sample
  Nmap XML (`data/sample_nmap.xml`), README + architecture, CI green.
- Day 2 (24 Nov): `scan_report.py` — Nmap XML parser, 13 tests.
  Localhost sample: up, 4 of 5 ports open — 22/ssh, 80/http,
  5000/http, 5432/postgresql; 443 closed.
- Day 3 (25 Nov): `tshark_stats.py` — protocol breakdown and top
  talkers, 14 tests. Fixture capture: 6 frames, 734 bytes total,
  http 612 bytes (83%); top talker 127.0.0.1.
- Day 4 (26 Nov): `risk.py` — rule-based ratings, 17 tests. Sample
  rates 5432/postgresql Critical, 5000/http Medium, 22/ssh Medium,
  80/http Low; highest Critical — or High with localhost exposure.
- Day 5 (27 Nov): `narrative.py` — plain-language report, 16 tests.
  End to end on the sample chain it writes: "The scan of 127.0.0.1
  found 4 open ports (1 critical, 2 medium, 1 low). The highest
  rating is Critical. The main concern is port 5432 (postgresql)…"
- Day 6 (28 Nov): `live_scan.py` — one command runs nmap, parses,
  rates and writes the report, 8 tests.
  [TO FILL AT LANDING: live-scan target host, highest rating and
  counts from the real report, scripted seconds from report.json.]
- Day 7 (29 Nov): docs, changelog, review and handover to Project 4
  (this file, `CHANGELOG.md`, `docs/architecture.md`,
  `docs/handover.md`, `scripts/check_docs.py`).

68 new tests were added across Days 2–6 (13 + 14 + 17 + 16 + 8), all
stdlib-only — no `requirements.txt` change in the whole week.

## Measurable impact

- Report writing time before (manual, timed) vs after (script run,
  timed) — measured during the week, not invented. The
  "2 hours → 5 minutes" claim is not made until it is timed.
  [TO FILL AT LANDING: manual baseline minutes if timed during the
  week, and the scripted total_seconds from the Day 6 report.json.
  If the manual baseline was not timed, say so here instead of
  inventing a figure.]

## What I learned

- Rule-based ratings keep the LLM honest: the model only writes
  words around ratings a rule already decided, so a report can never
  talk a Critical port down to a Low.
- Stdlib-only modules keep the whole pipeline runnable in CI with no
  extra installs — the parser, risk rater, narrative and live-scan
  runner all run on the standard library, and the sample XML plus
  hand-written tshark fixtures let every test run without nmap,
  tshark or Ollama installed.
- Exposure is a label the caller supplies, not something a scan
  measures: the same open ports rate Critical with unknown exposure
  and High with localhost exposure, so the report must always print
  the exposure it assumed.
- Verification catches what writing misses: the Day 4 single-port CLI
  crashed on a missing `host` key, and it was found by running the
  CLI, not by reading the code.
- A fixture is not a capture: the Day 3 tshark numbers (6 frames,
  734 bytes) describe hand-written parser fixtures, and the Day 5
  narrative describes the Day 1 sample scan — neither is a live
  result, and the docs must keep saying so until Day 6 runs for real.

## Challenges

- nmap, tshark and Ollama are not installed on the build machine, so
  the live-scan, live-capture and Ollama-narrative paths were verified
  only as far as their graceful failures; the first real scan, real
  capture and real Ollama run all happen at landing time.
- Project 2's free-tier host was still unknown when Days 2–6 were
  built (the `green-deploy-advisor` repo had not been created and
  the deploy-route choice was still unanswered), so Day 6 as staged
  targets localhost only and scanning a deployed host needs
  `--target` / `--allow-host` once that host exists.
- The sample scan is deliberately small — one host, five ports — so
  the ratings were proven on the sample's own terms, not on a
  production-sized network.
- Ruff flags fixable issues in the Day 3 (1), Day 5 (17 unsafe) and
  Day 6 (1) staging; run `ruff check --fix` at each landing.
  [TO FILL AT LANDING: remediation fixes actually applied after the
  Day 6 live scan, or "no remediation applied yet" if none were.]

## Handover

See [docs/handover.md](docs/handover.md) — what Project 4 inherits
from this project, and the open items it must not assume are done.
