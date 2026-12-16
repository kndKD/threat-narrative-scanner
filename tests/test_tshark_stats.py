"""Tests for Project 3, Day 3 — tshark statistics extraction.

Parser tests run on the sample tshark text fixtures in ``data/``.
Live tshark runs are skipped when the binary is absent (this VM has
no tshark installed), per the plan's graceful-skip rule.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tshark_stats import (  # noqa: E402
    TsharkNotAvailableError,
    collect_stats,
    parse_endpoints_file,
    parse_endpoints_text,
    parse_phs_file,
    parse_phs_text,
    summary,
    top_protocols,
    top_talkers,
    tshark_available,
)

DATA = Path(__file__).resolve().parent.parent / "data"
PHS_SAMPLE = (DATA / "sample_io_phs.txt").read_text(encoding="utf-8")
ENDPOINTS_SAMPLE = (DATA / "sample_endpoints_ip.txt").read_text(encoding="utf-8")


def test_phs_totals_match_sample():
    report = parse_phs_text(PHS_SAMPLE)
    assert report["total_frames"] == 6
    assert report["total_bytes"] == 734


def test_phs_protocol_entries_and_depth():
    report = parse_phs_text(PHS_SAMPLE)
    by_name = {p["protocol"]: p for p in report["protocols"]}
    assert by_name["eth"]["depth"] == 0
    assert by_name["ip"]["depth"] == 1
    assert by_name["tcp"]["depth"] == 2
    assert by_name["http"] == {
        "protocol": "http",
        "depth": 3,
        "frames": 4,
        "bytes": 612,
        "bytes_share": pytest.approx(612 / 734, abs=0.001),
    }
    assert by_name["ssh"]["frames"] == 2
    assert by_name["ssh"]["bytes"] == 122


def test_phs_child_bytes_sum_to_parent():
    report = parse_phs_text(PHS_SAMPLE)
    by_name = {p["protocol"]: p for p in report["protocols"]}
    assert by_name["http"]["bytes"] + by_name["ssh"]["bytes"] == by_name["tcp"]["bytes"]
    assert (
        by_name["http"]["frames"] + by_name["ssh"]["frames"]
        == by_name["tcp"]["frames"]
    )


def test_phs_top_protocol_excludes_frame():
    report = parse_phs_text(PHS_SAMPLE)
    top = top_protocols(report, 2)
    assert [p["protocol"] for p in top] == ["ip", "tcp"]


def test_phs_empty_input_raises():
    with pytest.raises(ValueError):
        parse_phs_text("nothing here\n")


def test_endpoints_sorted_by_bytes_descending():
    report = parse_endpoints_text(ENDPOINTS_SAMPLE)
    addresses = [e["address"] for e in report["endpoints"]]
    assert addresses == ["127.0.0.1", "192.168.1.20"]
    assert report["endpoints"][0]["packets"] == 6
    assert report["endpoints"][0]["bytes"] == 734
    assert report["endpoints"][0]["tx_packets"] == 3
    assert report["endpoints"][0]["rx_bytes"] == 367


def test_endpoints_second_address_values():
    report = parse_endpoints_text(ENDPOINTS_SAMPLE)
    second = report["endpoints"][1]
    assert second["packets"] == 2
    assert second["bytes"] == 180
    assert second["tx_bytes"] == 90
    assert second["rx_packets"] == 1


def test_top_talkers_limit():
    report = parse_endpoints_text(ENDPOINTS_SAMPLE)
    assert len(top_talkers(report, 1)) == 1
    assert top_talkers(report, 1)[0]["address"] == "127.0.0.1"
    assert len(top_talkers(report, 10)) == 2


def test_endpoints_empty_input_raises():
    with pytest.raises(ValueError):
        parse_endpoints_text("no endpoints\n")


def test_summary_mentions_totals_and_top_entries():
    phs = parse_phs_text(PHS_SAMPLE)
    endpoints = parse_endpoints_text(ENDPOINTS_SAMPLE)
    text = summary(phs, endpoints)
    assert "6 frames" in text
    assert "734 bytes" in text
    assert "127.0.0.1" in text
    assert "http" in text


def test_files_parse_the_same_as_text():
    assert parse_phs_file(DATA / "sample_io_phs.txt") == parse_phs_text(PHS_SAMPLE)
    assert parse_endpoints_file(
        DATA / "sample_endpoints_ip.txt"
    ) == parse_endpoints_text(
        ENDPOINTS_SAMPLE
    )


def test_tshark_absent_is_reported_not_crash():
    assert tshark_available("tshark") is False
    with pytest.raises(TsharkNotAvailableError, match="not installed"):
        collect_stats("dummy.pcap")


def test_cli_summary_on_samples(tmp_path):
    out = subprocess.run(
        [
            sys.executable,
            "tshark_stats.py",
            "--phs",
            str(DATA / "sample_io_phs.txt"),
            "--endpoints",
            str(DATA / "sample_endpoints_ip.txt"),
            "--summary",
        ],
        capture_output=True,
        text=True,
        cwd=str(Path(__file__).resolve().parent.parent),
        check=False,
    )
    assert out.returncode == 0
    assert "6 frames" in out.stdout
    assert "127.0.0.1" in out.stdout


def test_cli_json_on_samples_is_valid_json():
    out = subprocess.run(
        [
            sys.executable,
            "tshark_stats.py",
            "--phs",
            str(DATA / "sample_io_phs.txt"),
            "--endpoints",
            str(DATA / "sample_endpoints_ip.txt"),
        ],
        capture_output=True,
        text=True,
        cwd=str(Path(__file__).resolve().parent.parent),
        check=False,
    )
    assert out.returncode == 0
    parsed = json.loads(out.stdout)
    assert parsed["protocols"]["total_bytes"] == 734
    assert parsed["endpoints"]["endpoints"][0]["address"] == "127.0.0.1"
