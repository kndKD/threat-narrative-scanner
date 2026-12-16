# Architecture — Threat Narrative Scanner

```mermaid
flowchart LR
    App[Flask app from Projects 1-2] --> Nmap[Nmap -sV -oX scan.xml]
    App --> Tshark[tshark -z io,phs / -z endpoints,ip]
    Nmap --> Parser[scan_report.py]
    Tshark --> Traffic[tshark_stats.py]
    Parser --> Risk[risk.py]
    Risk --> Narrative[narrative.py]
    Traffic --> Narrative
    Parser --> Runner[live_scan.py]
    Risk --> Runner
    Narrative --> Runner
    Runner --> Report[report.md + report.json]
```

## Components (as built, Days 2–6)

- `app/` — the Project 1 Flask app, copied in as the scan target.
  It is scanned, not modified, by this project.
- `scan_report.py` (Day 2) — parse Nmap XML into structured JSON
  (host, address, hostname, status, ports with protocol/state/
  service/product/version). `parse_nmap_file` /
  `parse_nmap_string`, `open_ports()`, per-host `summary()`. CLI
  prints JSON or `--summary`. Malformed XML raises `ValueError`;
  a missing file exits 2.
- `tshark_stats.py` (Day 3) — parse `tshark -z io,phs` protocol
  breakdown and `tshark -z endpoints,ip` top talkers; helpers
  `top_protocols()` / `top_talkers()` / `summary()`; live capture
  via `collect_stats()` / `--pcap`. No packet payloads are read or
  stored — frame/byte counts only.
- `risk.py` (Day 4) — rate each open port Critical / High / Medium
  / Low from service + caller-supplied exposure. Databases
  Critical; unencrypted admin/file sharing High; ssh/mail Medium;
  dev HTTP Medium; ordinary http/https/dns Low; unknown service
  Medium and flagged for manual review, never assumed safe. Closed
  ports are not rated. `rate_port()` / `rate_report()` /
  `highest_rating()` / `summary()`.
- `narrative.py` (Day 5) — turn Day 4 rated ports into a report
  dict (executive summary, findings worst-first with plain-language
  meaning and remediation per port, counts, highest rating,
  `narrative_source`) and `render_markdown()` for `report.md`.
  Optional `--llm ollama` may only reword the executive summary;
  ratings arrive already decided and are passed in as fixed input.
  Falls back to rule-based text when Ollama is absent.
- `live_scan.py` (Day 6) — chain the four modules into one live
  run: `nmap -sV -oX` → parser → risk → narrative → `report.md` +
  `report.json` (plus `scan.xml`, `scan.json`, `rated.json`), with
  optional tshark traffic for volume only and scan/pipeline/total
  seconds recorded.
- `data/sample_nmap.xml` — a small sample scan of localhost for
  tests, so CI can run without nmap installed. No live scan in CI.
- `tests/` — parser tests (Day 2, 13), tshark tests (Day 3, 14),
  risk tests (Day 4, 17), narrative tests (Day 5, 16), live-scan
  tests with a fake nmap runner (Day 6, 8), docs tests (Day 7).
  68 new tests across Days 2–6, all stdlib-only.
- `scripts/check_docs.py` (Day 7) — stdlib-only checker that guards
  the docs: every module mentioned, a changelog entry per day, no
  invented live-scan result, no unmarked placeholder, and no
  unmeasured time-saving claim.

## Decisions

- **Ratings are rule-based first.** The LLM only writes the
  narrative; it does not decide the rating. A database port open to
  the world is Critical because a rule says so, not because a model
  felt like it.
- **Exposure is a caller-supplied label, not a measurement.** The
  scan alone does not prove exposure, so the report always prints
  the exposure it assumed (`localhost`, `internal`, `firewalled`,
  `internet` or `unknown`).
- **No packet payloads stored.** tshark stats only — protocol
  breakdown and top talkers.
- **Scan only your own app.** Localhost, or the user's own free-tier
  host. Never a third-party host. The runner refuses any other
  target unless `--allow-host` names it exactly.
- **Stdlib-only pipeline.** Every scanner module runs on the
  standard library, so CI needs no extra installs and no `requirements.txt`
  change was made all week.
- **Fixtures are labelled as fixtures.** The tshark samples are
  hand-written parser fixtures and the narrative's sample run uses
  the Day 1 sample scan; neither is presented as a live result.

## What changed from the Day 1 plan

- The Day 1 architecture described one `scan_report.py` doing
  parsing, tshark stats, risk and narrative. As built, each step is
  its own module (`scan_report.py`, `tshark_stats.py`, `risk.py`,
  `narrative.py`), chained by `live_scan.py` — the same pipeline,
  split so each step is testable on its own.
- The Day 1 plan listed `tests/test_scan_report.py` for Days 2–4.
  As built, each module has its own test file, plus the Day 6
  live-scan tests and the Day 7 docs tests.
- The Day 1 plan mentioned `tshark -z io,stat` time-series parsing.
  That was not built: the Day 3 module parses `io,phs` and
  `endpoints,ip` only. Time-series parsing can be added at Day 6
  if a live capture needs it.
