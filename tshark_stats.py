"""Project 3, Day 3 — tshark statistics extraction.

Parse the text output of ``tshark -z io,phs`` (protocol hierarchy:
protocol breakdown by frames/bytes) and ``tshark -z endpoints,ip``
(top talkers: packets/bytes per address) into structured JSON.

Standard library only. No packet payloads are ever read or stored —
only frame/byte counts per protocol and per endpoint address.

tshark itself is optional: the parsers work on saved text output (the
sample fixtures in ``data/``), and ``collect_stats()`` reports clearly
when the tshark binary is absent instead of failing obscurely. CI
tests the parsers on the samples only; no live capture runs in CI.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

_PHS_LINE = re.compile(r"^(\s*)(\S+)\s+frames:(\d+)\s+bytes:(\d+)\s*$")
_ENDPOINT_LINE = re.compile(
    r"^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$"
)


class TsharkNotAvailableError(RuntimeError):
    """Raised when a live tshark run is requested but tshark is missing."""


def tshark_available(tshark: str = "tshark") -> bool:
    """True when the tshark binary can be found on PATH."""
    return shutil.which(tshark) is not None


def parse_phs_text(text: str) -> dict:
    """Parse ``tshark -z io,phs`` output into a protocol breakdown.

    Returns ``{"total_frames": int, "total_bytes": int, "protocols":
    [...]}`` where each protocol entry has ``protocol``, ``depth``
    (0 for the outermost frame protocol), ``frames``, ``bytes`` and
    ``bytes_share`` (fraction of the total bytes, 0.0–1.0).
    """
    protocols = []
    for line in text.splitlines():
        match = _PHS_LINE.match(line)
        if not match:
            continue
        indent, protocol, frames, byte_count = match.groups()
        protocols.append(
            {
                "protocol": protocol,
                "depth": len(indent) // 2,
                "frames": int(frames),
                "bytes": int(byte_count),
            }
        )
    if not protocols:
        raise ValueError("no protocol hierarchy entries found in tshark output")
    total_bytes = protocols[0]["bytes"]
    total_frames = protocols[0]["frames"]
    for entry in protocols:
        entry["bytes_share"] = (
            round(entry["bytes"] / total_bytes, 4) if total_bytes else 0.0
        )
    return {
        "total_frames": total_frames,
        "total_bytes": total_bytes,
        "protocols": protocols,
    }


def parse_phs_file(path: str | Path) -> dict:
    """Parse a saved ``tshark -z io,phs`` text file."""
    return parse_phs_text(Path(path).read_text(encoding="utf-8"))


def parse_endpoints_text(text: str) -> dict:
    """Parse ``tshark -z endpoints,ip`` output into top talkers.

    Returns ``{"endpoints": [...]}`` sorted by bytes descending, each
    entry with ``address``, ``packets``, ``bytes``, ``tx_packets``,
    ``tx_bytes``, ``rx_packets`` and ``rx_bytes``.
    """
    endpoints = []
    for line in text.splitlines():
        match = _ENDPOINT_LINE.match(line)
        if not match:
            continue
        address, packets, byte_count, tx_p, tx_b, rx_p, rx_b = match.groups()
        endpoints.append(
            {
                "address": address,
                "packets": int(packets),
                "bytes": int(byte_count),
                "tx_packets": int(tx_p),
                "tx_bytes": int(tx_b),
                "rx_packets": int(rx_p),
                "rx_bytes": int(rx_b),
            }
        )
    if not endpoints:
        raise ValueError("no endpoint entries found in tshark output")
    endpoints.sort(key=lambda e: e["bytes"], reverse=True)
    return {"endpoints": endpoints}


def parse_endpoints_file(path: str | Path) -> dict:
    """Parse a saved ``tshark -z endpoints,ip`` text file."""
    return parse_endpoints_text(Path(path).read_text(encoding="utf-8"))


def top_talkers(endpoints_report: dict, n: int = 5) -> list[dict]:
    """The top ``n`` endpoints by bytes."""
    return endpoints_report["endpoints"][:n]


def top_protocols(phs_report: dict, n: int = 5) -> list[dict]:
    """The top ``n`` protocols by bytes (excluding the outermost frame)."""
    inner = [p for p in phs_report["protocols"] if p["depth"] > 0]
    return sorted(inner, key=lambda p: p["bytes"], reverse=True)[:n]


def collect_stats(pcap_path: str | Path, tshark: str = "tshark") -> dict:
    """Run tshark on a capture file and return the combined stats.

    Runs ``tshark -r <pcap> -q -z io,phs -z endpoints,ip`` and parses
    both sections. Raises :class:`TsharkNotAvailableError` when tshark
    is not installed, and ``ValueError`` when tshark produces no
    parseable statistics (e.g. an empty capture).
    """
    if not tshark_available(tshark):
        raise TsharkNotAvailableError(
            "tshark is not installed — install Wireshark/tshark to run a "
            "live capture, or parse saved tshark text output instead"
        )
    result = subprocess.run(
        [tshark, "-r", str(pcap_path), "-q", "-z", "io,phs", "-z", "endpoints,ip"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise ValueError(f"tshark failed: {result.stderr.strip()}")
    return {
        "protocols": parse_phs_text(result.stdout),
        "endpoints": parse_endpoints_text(result.stdout),
    }


def summary(phs_report: dict, endpoints_report: dict) -> str:
    """Short human-readable summary of both reports."""
    lines = [
        f"Capture: {phs_report['total_frames']} frames, "
        f"{phs_report['total_bytes']} bytes total."
    ]
    top_proto = top_protocols(phs_report, 3)
    if top_proto:
        lines.append(
            "Top protocols: "
            + ", ".join(
                f"{p['protocol']} {p['bytes']} bytes "
                f"({p['bytes_share']:.0%})"
                for p in top_proto
            )
        )
    top = top_talkers(endpoints_report, 3)
    if top:
        lines.append(
            "Top talkers: "
            + ", ".join(f"{e['address']} ({e['bytes']} bytes)" for e in top)
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Parse tshark statistics output into structured JSON."
    )
    parser.add_argument("--phs", help="saved 'tshark -z io,phs' text file")
    parser.add_argument(
        "--endpoints", help="saved 'tshark -z endpoints,ip' text file"
    )
    parser.add_argument("--pcap", help="capture file to run tshark on live")
    parser.add_argument(
        "--summary", action="store_true", help="print a short summary instead of JSON"
    )
    args = parser.parse_args(argv)
    try:
        if args.pcap:
            report = collect_stats(args.pcap)
            phs_report, endpoints_report = report["protocols"], report["endpoints"]
        else:
            if not args.phs or not args.endpoints:
                parser.error("--phs and --endpoints are required without --pcap")
            phs_report = parse_phs_file(args.phs)
            endpoints_report = parse_endpoints_file(args.endpoints)
            report = {"protocols": phs_report, "endpoints": endpoints_report}
    except FileNotFoundError:
        print("error: no such file", file=sys.stderr)
        return 2
    except (ValueError, TsharkNotAvailableError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.summary:
        print(summary(phs_report, endpoints_report))
    else:
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
