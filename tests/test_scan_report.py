"""Day 2 tests: Nmap XML parser on the Day 1 sample scan.

Uses only the standard library — no nmap install needed in CI.
The fixture is the verbatim Day 1 sample (``data/sample_nmap.xml``),
a synthetic scan of localhost with 5 ports: 22, 80, 5000 and 5432
open, 443 closed.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scan_report import open_ports, parse_nmap_file, parse_nmap_string, summary

STAGING = Path(__file__).resolve().parents[1]
SAMPLE = STAGING / "data" / "sample_nmap.xml"
PARSER = STAGING / "scan_report.py"


@pytest.fixture(scope="module")
def report():
    return parse_nmap_file(SAMPLE)


def test_sample_parses_to_one_host(report):
    assert report["scanner"] == "nmap"
    assert len(report["hosts"]) == 1
    host = report["hosts"][0]
    assert host["address"] == "127.0.0.1"
    assert host["addrtype"] == "ipv4"
    assert host["hostname"] == "localhost"
    assert host["status"] == "up"


def test_sample_has_five_ports_four_open(report):
    ports = report["hosts"][0]["ports"]
    assert len(ports) == 5
    assert sorted(p["port"] for p in ports) == [22, 80, 443, 5000, 5432]
    assert sorted(p["port"] for p in open_ports(report)) == [22, 80, 5000, 5432]


def test_postgres_port_fields(report):
    ports = {p["port"]: p for p in report["hosts"][0]["ports"]}
    pg = ports[5432]
    assert pg["protocol"] == "tcp"
    assert pg["state"] == "open"
    assert pg["service"] == "postgresql"
    assert pg["product"] == "PostgreSQL"
    assert pg["version"] == "16.1"


def test_app_port_is_werkzeug_http(report):
    ports = {p["port"]: p for p in report["hosts"][0]["ports"]}
    assert ports[5000]["service"] == "http"
    assert ports[5000]["product"] == "Werkzeug"
    assert ports[5000]["version"] == "3.0.1"
    assert ports[22]["service"] == "ssh"
    assert ports[22]["product"] == "OpenSSH"


def test_closed_port_has_no_product_or_version(report):
    ports = {p["port"]: p for p in report["hosts"][0]["ports"]}
    https = ports[443]
    assert https["state"] == "closed"
    assert https["service"] == "https"
    assert https["product"] is None
    assert https["version"] is None


def test_open_ports_carry_host_address(report):
    assert all(p["host"] == "127.0.0.1" for p in open_ports(report))


def test_report_is_json_serialisable(report):
    parsed = json.loads(json.dumps(report))
    assert parsed["hosts"][0]["address"] == "127.0.0.1"


def test_summary_names_host_and_open_ports(report):
    text = summary(report)
    assert "127.0.0.1" in text
    assert "4 of 5 ports open" in text
    assert "5432/postgresql" in text


def test_empty_scan_has_no_hosts():
    report = parse_nmap_string(
        '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94"></nmaprun>'
    )
    assert report["hosts"] == []
    assert summary(report) == "No hosts in scan."


def test_malformed_xml_raises_value_error():
    with pytest.raises(ValueError, match="not valid Nmap XML"):
        parse_nmap_string("<nmaprun><host>")


def test_wrong_root_raises_value_error():
    with pytest.raises(ValueError, match="expected <nmaprun>"):
        parse_nmap_string("<scan></scan>")


def test_missing_file_raises():
    with pytest.raises(FileNotFoundError):
        parse_nmap_file(STAGING / "data" / "does-not-exist.xml")


def test_cli_summary_runs():
    result = subprocess.run(
        [sys.executable, str(PARSER), "--summary", str(SAMPLE)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "127.0.0.1" in result.stdout
    assert "4 of 5 ports open" in result.stdout
