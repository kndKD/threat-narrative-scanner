"""Tests for Project 3, Day 6 — live scan runner.

No nmap or tshark is needed: the pipeline is driven with a fake
nmap runner that writes a small Nmap XML fixture (the Day 1 sample's
ports: 22/ssh, 80/http, 5000/http Werkzeug, 5432/postgresql open,
443 closed), and a fake traffic collector. The real binaries are
tested only as far as their graceful "not installed" failure.
"""

import json
import sys
from pathlib import Path

import pytest

STAGING = Path(__file__).resolve().parents[1]
# Day 2–5 modules live in their own staging folders until landing,
# when they all sit in the repo root together.
for folder in (
    "p3-day2-staging-2026-11-24",
    "p3-day3-staging-2026-11-25",
    "p3-day4-staging-2026-11-26",
    "p3-day5-staging-2026-11-27",
):
    sys.path.insert(0, str(Path.home() / "workspace" / "12-projects" / folder))
sys.path.insert(0, str(STAGING))

from live_scan import (  # noqa: E402
    NmapNotAvailableError,
    main,
    run_live_scan,
    run_nmap,
    validate_target,
)

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94">
<host><status state="up"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="localhost" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" product="OpenSSH"/></port>
<port protocol="tcp" portid="80"><state state="open"/>
<service name="http"/></port>
<port protocol="tcp" portid="443"><state state="closed"/>
<service name="https"/></port>
<port protocol="tcp" portid="5000"><state state="open"/>
<service name="http" product="Werkzeug"/></port>
<port protocol="tcp" portid="5432"><state state="open"/>
<service name="postgresql" product="PostgreSQL"/></port>
</ports>
</host>
</nmaprun>
"""

FAKE_TRAFFIC = {
    "protocols": {"total_frames": 6, "total_bytes": 734, "protocols": []},
    "endpoints": {"endpoints": []},
}


def fake_nmap(target, xml_path, ports=None, **_kwargs):
    Path(xml_path).write_text(SAMPLE_XML, encoding="utf-8")
    return Path(xml_path)


def fake_traffic(seconds, work_dir=".", **_kwargs):
    return FAKE_TRAFFIC


def test_validate_target_allows_localhost():
    assert validate_target("127.0.0.1") == "127.0.0.1"
    assert validate_target("localhost") == "localhost"
    assert validate_target("::1") == "::1"


def test_validate_target_refuses_third_party():
    with pytest.raises(ValueError, match="refusing to scan"):
        validate_target("8.8.8.8")
    with pytest.raises(ValueError, match="refusing to scan"):
        validate_target("example.com")
    with pytest.raises(ValueError, match="refusing to scan"):
        validate_target("example.com", allow_host="other.com")


def test_validate_target_allows_own_host_with_exact_opt_in():
    assert (
        validate_target("my-app.example.com", allow_host="my-app.example.com")
        == "my-app.example.com"
    )


def test_end_to_end_fake_scan(tmp_path):
    report = run_live_scan(
        out_dir=tmp_path, nmap_runner=fake_nmap, traffic_collector=fake_traffic
    )
    assert report["host"] == "127.0.0.1"
    # Default exposure for localhost is "localhost", so the Day 4 rules
    # step every rating down one: 5432 Critical -> High, the rest -> Low.
    assert report["highest_rating"] == "High"
    assert report["counts"] == {"Critical": 0, "High": 1, "Medium": 0, "Low": 3}
    assert report["narrative_source"] == "rule-based"
    assert any(f["port"] == 5432 for f in report["findings"])
    # With exposure unknown, the same scan rates 5432 Critical.
    unknown = run_live_scan(
        out_dir=tmp_path / "unknown",
        exposure="unknown",
        nmap_runner=fake_nmap,
        traffic_collector=fake_traffic,
    )
    assert unknown["highest_rating"] == "Critical"
    assert unknown["counts"] == {"Critical": 1, "High": 0, "Medium": 2, "Low": 1}
    assert "5432" in unknown["executive_summary"]
    assert report["live_scan"]["target"] == "127.0.0.1"
    assert report["live_scan"]["total_seconds"] >= 0
    assert report["live_scan"]["traffic"] == "no traffic capture requested"
    for name in ("scan.xml", "scan.json", "rated.json", "report.json", "report.md"):
        assert (tmp_path / name).is_file(), name
    rated = json.loads((tmp_path / "rated.json").read_text(encoding="utf-8"))
    assert [r["port"] for r in rated] == [22, 80, 5000, 5432]
    markdown = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "## Live scan" in markdown
    assert "Remediation fixes listed above are follow-ups" in markdown


def test_traffic_included_when_captured(tmp_path):
    report = run_live_scan(
        out_dir=tmp_path,
        capture_seconds=5,
        nmap_runner=fake_nmap,
        traffic_collector=fake_traffic,
    )
    assert report["traffic"] == FAKE_TRAFFIC
    assert "captured 5s of traffic" in report["live_scan"]["traffic"]


def test_missing_nmap_fails_cleanly(tmp_path, monkeypatch):
    monkeypatch.setattr("live_scan.nmap_available", lambda nmap="nmap": False)
    with pytest.raises(NmapNotAvailableError, match="nmap is not installed"):
        run_nmap("127.0.0.1", tmp_path / "scan.xml")
    assert main(["--target", "127.0.0.1", "--out-dir", str(tmp_path)]) == 2


def test_cli_refuses_third_party(tmp_path):
    assert main(["--target", "8.8.8.8", "--out-dir", str(tmp_path)]) == 2
    assert not (tmp_path / "report.md").exists()


def test_cli_summary_with_fake_scan(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("live_scan.run_nmap", fake_nmap)
    assert (
        main(["--target", "127.0.0.1", "--out-dir", str(tmp_path), "--summary"])
        == 0
    )
    assert "127.0.0.1" in capsys.readouterr().out
