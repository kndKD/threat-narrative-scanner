"""Project 3, Day 6 — live scan runner for the user's own app.

Chain the earlier days into one live run, and nothing else:

    nmap -sV -oX scan.xml <target>   (Day 2 parses the XML)
    -> Day 4 risk.py rates the open ports (rule-based, never the LLM)
    -> Day 5 narrative.py writes report.md + report.json
    -> optional tshark capture (Day 3) adds traffic volume only

Safety rule (hard, from the project plan): scan ONLY the user's own
app — localhost, or the user's own free-tier host from Project 2.
The default target is 127.0.0.1. Any other target is refused unless
the caller passes ``--allow-host <same target>`` as an explicit
opt-in for their own host; there is no way to scan a third party by
accident through a default or a typo. This script never changes the
app, its config, or any firewall: the remediation fixes in the
report are follow-ups for the user to apply by hand at landing time.

Standard library only. No live scan runs in CI: the tests drive
``run_live_scan()`` with a fake nmap runner that writes a small
Nmap XML fixture, and the real ``nmap``/``tshark`` paths are tested
only as far as their graceful "not installed" failure — neither
binary is installed on this VM.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import narrative
import risk
import scan_report
import tshark_stats

ALLOWED_TARGETS = {"127.0.0.1", "::1", "localhost"}
DEFAULT_PORTS = "22,80,443,5000,5432,3306,27017,6379,8000,8080"


class NmapNotAvailableError(RuntimeError):
    """Raised when a live scan is requested but nmap is missing."""


def validate_target(target: str, allow_host: str | None = None) -> str:
    """Return the target if it is allowed, else raise ValueError.

    ``localhost`` / ``127.0.0.1`` / ``::1`` are always allowed. Any
    other target needs ``--allow-host`` naming that exact target —
    the caller's explicit statement that it is their own host.
    """
    target = (target or "").strip()
    if not target:
        raise ValueError("no scan target given")
    if target in ALLOWED_TARGETS:
        return target
    if allow_host is not None and allow_host.strip() == target:
        return target
    raise ValueError(
        f"refusing to scan {target!r}: only the user's own app may be "
        "scanned (localhost by default). For your own deployed host, "
        "pass --allow-host with the exact same target."
    )


def nmap_available(nmap: str = "nmap") -> bool:
    """True when the nmap binary can be found on PATH."""
    return shutil.which(nmap) is not None


def run_nmap(
    target: str,
    xml_path: str | Path,
    ports: str | None = DEFAULT_PORTS,
    timeout: int = 300,
    nmap: str = "nmap",
) -> Path:
    """Run ``nmap -sV -oX <xml_path> <target>`` and return the XML path.

    Raises :class:`NmapNotAvailableError` when nmap is missing and
    ``RuntimeError`` when nmap fails or writes no XML file.
    """
    if not nmap_available(nmap):
        raise NmapNotAvailableError(
            "nmap is not installed — install nmap to run a live scan, "
            "or parse a saved Nmap XML file with scan_report.py instead"
        )
    xml_path = Path(xml_path)
    cmd = [nmap, "-sV", "-oX", str(xml_path)]
    if ports:
        cmd += ["-p", ports]
    cmd.append(target)
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"nmap failed: {result.stderr.strip()}")
    if not xml_path.is_file():
        raise RuntimeError(f"nmap wrote no XML file at {xml_path}")
    return xml_path


def collect_traffic(
    seconds: int,
    interface: str = "lo",
    work_dir: str | Path = ".",
) -> dict | None:
    """Capture ``seconds`` of traffic and return Day 3 stats, or None.

    Returns None (with the reason recorded by the caller) when tshark
    is not installed — traffic is optional and never blocks the scan.
    A capture needs privileges on most systems; a failure to capture
    is reported, not hidden, and the scan still produces its report.
    """
    if not tshark_stats.tshark_available():
        return None
    work_dir = Path(work_dir)
    pcap_path = work_dir / "capture.pcap"
    result = subprocess.run(
        ["tshark", "-i", interface, "-a", f"duration:{seconds}", "-w", str(pcap_path)],
        capture_output=True,
        text=True,
        timeout=seconds + 60,
    )
    if result.returncode != 0 or not pcap_path.is_file():
        raise RuntimeError(
            f"tshark capture failed: {result.stderr.strip() or 'no capture file'}"
        )
    return tshark_stats.collect_stats(pcap_path)


def run_live_scan(
    target: str = "127.0.0.1",
    out_dir: str | Path = ".",
    exposure: str | None = None,
    allow_host: str | None = None,
    ports: str | None = DEFAULT_PORTS,
    capture_seconds: int = 0,
    llm: str | None = None,
    nmap_runner=None,
    traffic_collector=None,
) -> dict:
    """Run the full live pipeline and write its outputs.

    Writes ``scan.xml`` (raw nmap output), ``scan.json`` (Day 2
    parsed report), ``rated.json`` (Day 4 ratings), ``report.json``
    and ``report.md`` (Day 5 narrative) into ``out_dir``, and returns
    the report dict with a ``live_scan`` block recording target,
    tools, timings and whether traffic was captured. ``nmap_runner``
    and ``traffic_collector`` are injectable so tests can run the
    pipeline without nmap/tshark installed.
    """
    target = validate_target(target, allow_host)
    if exposure is None:
        exposure = "localhost" if target in ALLOWED_TARGETS else "unknown"
    if nmap_runner is None:
        nmap_runner = run_nmap
    if traffic_collector is None:
        traffic_collector = collect_traffic
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    started = time.monotonic()
    xml_path = out_dir / "scan.xml"
    nmap_runner(target, xml_path, ports=ports)
    scan_seconds = round(time.monotonic() - started, 3)

    pipeline_started = time.monotonic()
    report = scan_report.parse_nmap_file(xml_path)
    (out_dir / "scan.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    rated = risk.rate_report(report, exposure=exposure)
    (out_dir / "rated.json").write_text(
        json.dumps(rated, indent=2), encoding="utf-8"
    )
    traffic = None
    traffic_note = "no traffic capture requested"
    if capture_seconds:
        try:
            traffic = traffic_collector(capture_seconds, work_dir=out_dir)
            traffic_note = (
                f"captured {capture_seconds}s of traffic"
                if traffic is not None
                else "tshark is not installed — traffic skipped"
            )
        except RuntimeError as exc:
            traffic_note = f"traffic capture failed: {exc}"
    host = report["hosts"][0]["address"] if report.get("hosts") else target
    narrative_report = narrative.build_report(
        rated, host=host, exposure=exposure, traffic=traffic, llm=llm
    )
    pipeline_seconds = round(time.monotonic() - pipeline_started, 3)
    total_seconds = round(time.monotonic() - started, 3)
    narrative_report["live_scan"] = {
        "target": target,
        "exposure": exposure,
        "scan_seconds": scan_seconds,
        "pipeline_seconds": pipeline_seconds,
        "total_seconds": total_seconds,
        "traffic": traffic_note,
        "nmap": "nmap -sV",
        "ports": ports,
        "note": (
            "total_seconds is the scripted report time for this run. "
            "The manual report-writing baseline is still to be timed "
            "during the week — no '2 hours to 5 minutes' claim is made."
        ),
    }
    (out_dir / "report.json").write_text(
        json.dumps(narrative_report, indent=2), encoding="utf-8"
    )
    markdown = narrative.render_markdown(narrative_report)
    markdown += (
        "\n## Live scan\n\n"
        f"Target: {target} (exposure: {exposure})\n\n"
        f"Scan took {scan_seconds}s; parsing, rating and narrative took "
        f"{pipeline_seconds}s; {total_seconds}s in total.\n\n"
        f"Traffic: {traffic_note}.\n\n"
        "Remediation fixes listed above are follow-ups to apply by "
        "hand — this script changes nothing on the scanned host.\n"
    )
    (out_dir / "report.md").write_text(markdown, encoding="utf-8")
    return narrative_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Live-scan your own app and write a threat narrative report."
    )
    parser.add_argument(
        "--target", default="127.0.0.1",
        help="host to scan (default 127.0.0.1; anything else needs --allow-host)",
    )
    parser.add_argument(
        "--allow-host",
        help="explicit opt-in: the target is your own host (must match --target)",
    )
    parser.add_argument(
        "--exposure", default=None,
        help="exposure label (default localhost for localhost, else unknown)",
    )
    parser.add_argument(
        "--ports", default=DEFAULT_PORTS,
        help="comma-separated ports to scan (default: %(default)s)",
    )
    parser.add_argument(
        "--out-dir", default=".",
        help="directory for scan.xml, scan.json, rated.json, report.json, report.md",
    )
    parser.add_argument(
        "--capture-seconds", type=int, default=0,
        help="also capture this many seconds of traffic with tshark (0 = skip)",
    )
    parser.add_argument(
        "--llm", choices=["ollama"],
        help="rewrite the summary with local Ollama (falls back to rule-based)",
    )
    parser.add_argument(
        "--summary", action="store_true",
        help="print the executive summary only",
    )
    args = parser.parse_args(argv)
    try:
        report = run_live_scan(
            target=args.target,
            out_dir=args.out_dir,
            exposure=args.exposure,
            allow_host=args.allow_host,
            ports=args.ports,
            capture_seconds=args.capture_seconds,
            llm=args.llm,
        )
    except (ValueError, NmapNotAvailableError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.summary:
        print(report["executive_summary"])
    else:
        print(
            f"Scanned {args.target}: {len(report['findings'])} open ports, "
            f"highest rating {report['highest_rating'] or 'none'} "
            f"in {report['live_scan']['total_seconds']}s. "
            f"Report written to {args.out_dir}/report.md"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
