# Changelog

All notable changes, curated from the Conventional Commits landed
each day. Dates are landing dates (23–29 Nov 2026).

## Day 1 — 14 Nov 2026 (landed early, before build week)

- Project 1 app copied in as the scan target, sample Nmap XML
  (`data/sample_nmap.xml`)
- README + architecture docs, guardian package + CI copied from
  Project 1
- CI green after a one-line fix adding the missing
  `-r requirements.txt` line to `requirements-dev.txt`

## Day 2 — 24 Nov 2026

- `scan_report.py`: Nmap XML parser to structured JSON (host,
  address, hostname, status, ports with protocol/state/service/
  product/version), `open_ports()`, per-host `summary()`, CLI JSON
  or `--summary`
- `tests/test_scan_report.py`: 13 tests on the Day 1 sample scan
- Verified: localhost up, 4 of 5 ports open (22/ssh, 80/http,
  5000/http, 5432/postgresql; 443 closed); malformed XML raises
  `ValueError`; missing file exits 2
- Stdlib only; no `requirements.txt` change

## Day 3 — 25 Nov 2026

- `tshark_stats.py`: parsers for `tshark -z io,phs` protocol
  breakdown and `tshark -z endpoints,ip` top talkers, plus
  `top_protocols()` / `top_talkers()` / `summary()` helpers and a
  live `--pcap` path via `collect_stats()`
- Hand-written tshark fixtures (`data/sample_io_phs.txt`,
  `data/sample_endpoints_ip.txt`) — parser fixtures, NOT a real
  capture: 6 frames, 734 bytes total, http 612 bytes (83%)
- `tests/test_tshark_stats.py`: 14 tests
- tshark is not installed on the build machine, so the live path was
  verified only as graceful failure (`TsharkNotAvailableError`,
  CLI exits 2)

## Day 4 — 26 Nov 2026

- `risk.py`: rule-based ratings per open port — Critical / High /
  Medium / Low — plus `highest_rating()` and `summary()`; CLI takes
  Day 2 JSON or `--port` / `--service` / `--product`, with
  `--exposure` adjusting one step
- `tests/test_risk.py`: 17 tests
- Verified on the Day 2 output for the Day 1 sample:
  5432/postgresql Critical, 5000/http Medium (dev server), 22/ssh
  Medium, 80/http Low, highest Critical; `--exposure localhost`
  drops the highest rating to High
- One bug found and fixed during verification: the single-port CLI
  crashed in `summary()` (`KeyError: 'host'`); tests re-ran green
- The LLM never decides a rating; Day 5 only narrates these ratings

## Day 5 — 27 Nov 2026

- `narrative.py`: executive summary, findings worst-first with
  plain-language meaning and remediation per port, counts, highest
  rating, recorded narrative source, `render_markdown()`; optional
  `--llm ollama` rewording of the executive summary only
- `tests/test_narrative.py`: 16 tests
- Verified end to end on the real chain with no fixtures: Day 2
  parser on the Day 1 sample XML → Day 4 risk ratings → narrative
  `--summary` — "The scan of 127.0.0.1 found 4 open ports
  (1 critical, 2 medium, 1 low). The highest rating is Critical.
  The main concern is port 5432 (postgresql)…"
- Ollama is not installed on the build machine, so `--llm ollama`
  falls back cleanly to rule-based text; the Ollama path is untested
  against a real Ollama server

## Day 6 — 28 Nov 2026

- `live_scan.py`: one command chains `nmap -sV -oX` → Day 2 parser
  → Day 4 risk ratings → Day 5 narrative → `report.md` +
  `report.json`, with optional Day 3 tshark traffic for volume only
  and scan/pipeline/total seconds recorded
- `tests/test_live_scan.py`: 8 tests, driven with a fake nmap runner
  (no live scan in CI)
- Safety rule enforced and tested: default target 127.0.0.1 only;
  any other host is refused unless `--allow-host` names that exact
  target; the script never changes the app, its config or any
  firewall
- [TO FILL AT LANDING: live-scan target host, highest rating and
  counts from the real report, scripted seconds, and whether the
  deployed host (if any) was scanned. No real scan has run yet —
  nmap is not installed on the build machine.]

## Day 7 — 29 Nov 2026

- README rewritten for the full week: status per day, "What I
  learned" / "Challenges" filled from the real verified work, and
  the measurable-impact section kept honest (no "2 hours →
  5 minutes" claim until the manual baseline is timed)
- `docs/architecture.md` updated to the five modules as built
  (`scan_report.py`, `tshark_stats.py`, `risk.py`, `narrative.py`,
  `live_scan.py`)
- `docs/handover.md`: what Project 4 inherits, and the open items
  it must not assume are done
- `scripts/check_docs.py` + `tests/test_docs.py`: a stdlib-only
  checker that guards the docs against invented live-scan results,
  unmarked placeholders and the unmeasured time-saving claim
- [TO FILL AT LANDING: the Day 6 live-scan results above, the manual
  baseline if timed, and the remediation fixes actually applied.]
