# Handover — Project 3 → Project 4 (Chaos + Self-Healing Kubernetes)

Project 3 finishes Sun 29 Nov 2026. Project 4 starts Mon 30 Nov 2026
and deploys the same Flask app on Kubernetes (Minikube/kind, local,
zero budget) with Chaos Mesh experiments measured in Grafana.

## What Project 4 inherits

- The Flask app in `app/`, already the scan target of this project —
  the same app Project 4 deploys, with `/health` for its liveness
  and readiness probes.
- `live_scan.py`: a one-command health check for the deployed app.
  After Project 4 deploys, `python live_scan.py --target <host>
  --allow-host <host>` re-scans the app's host and re-rates its
  ports — a before/after check for the cluster move. The safety
  rule still applies: scan only the user's own host.
- `risk.py` rules: the port-rating rules (databases Critical, dev
  HTTP Medium, and so on) are reusable as a checklist for what the
  cluster must not expose — no database port reachable from outside
  the cluster.
- `report.md` / `report.json` format: the executive-summary +
  findings + remediation shape is the shape Project 4's Grafana
  evidence notes can follow (what broke, how bad, what fixed it).
- The honest-measurement habit: MTTR and error rate are measured,
  not claimed in advance — the same rule as this project's
  report-writing time, which was never claimed as "2 hours →
  5 minutes" because the manual baseline was not timed.

## Open items — do NOT assume these are done

- **No live scan has run yet.** nmap is not installed on the build
  machine; the first real `report.md` is produced at the Day 6
  landing (Sat 28 Nov) against the user's own app. Do not quote a
  live-scan result until that report exists.
- **The Project 2 deploy host is still unknown.** The
  `green-deploy-advisor` repo had not been created and the
  deploy-route choice was still unanswered when Days 2–6 were built
  (last checked 20 Nov). Day 6 as staged targets localhost only.
- **Manual report-writing baseline not timed.** The "before" half of
  the measurable-impact comparison is still missing; time it during
  the Project 3 week or drop the comparison.
- **Ollama narrative untested against a real server.** The
  `--llm ollama` path falls back cleanly when Ollama is absent, but
  no reworded executive summary has been produced by a real model.
- **Live tshark capture untested.** The `--pcap` path was verified
  only as graceful failure; no real capture has been parsed, and
  capture needs privileges on most systems.
- **Ruff fixes pending at landings.** Day 3 (1 fixable), Day 5
  (17 unsafe fixes) and Day 6 (1 fixable) — run `ruff check --fix`
  at each landing.
- **Docs placeholders to fill at the Day 6/7 landings.** Search the
  README and CHANGELOG for `[TO FILL AT LANDING: …]` and fill each
  from the real Day 6 report — target host, highest rating, counts,
  scripted seconds, manual baseline if timed, remediation applied.
  `scripts/check_docs.py` fails while any unmarked placeholder
  remains.

## Contacts / repos

- This repo: `kndKD/threat-narrative-scanner` (public, main).
- Project 4 repo: to be created before 30 Nov —
  `kndKD/chaos-self-healing-k8s` (public, empty), same as the other
  project repos. It does not exist yet.
