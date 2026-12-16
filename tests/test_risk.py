"""Day 4 tests: rule-based risk ratings for open ports.

Uses only the standard library — no nmap install needed in CI.
The report fixture mirrors the Day 1 sample scan (localhost,
22/ssh, 80/http, 5000/http Werkzeug, 5432/postgresql open,
443/https closed) without copying the sample file: Day 4 rates
port dicts, it does not parse XML.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from risk import highest_rating, rate_port, rate_report, summary

STAGING = Path(__file__).resolve().parents[1]
RISK = STAGING / "risk.py"


def port(number, service=None, product=None, state="open"):
    return {
        "port": number,
        "protocol": "tcp",
        "state": state,
        "service": service,
        "product": product,
    }


@pytest.fixture(scope="module")
def sample_report():
    """The Day 1 sample's open ports, as Day 2 parser dicts."""
    return {
        "hosts": [
            {
                "address": "127.0.0.1",
                "hostname": "localhost",
                "status": "up",
                "ports": [
                    port(22, "ssh", "OpenSSH"),
                    port(80, "http", "nginx"),
                    port(443, "https", None, state="closed"),
                    port(5000, "http", "Werkzeug"),
                    port(5432, "postgresql", "PostgreSQL"),
                ],
            }
        ]
    }


def test_sample_postgres_is_critical(sample_report):
    rated = {r["port"]: r for r in rate_report(sample_report)}
    assert rated[5432]["rating"] == "Critical"
    assert "postgresql" in rated[5432]["reason"]


def test_sample_dev_http_is_medium_not_low(sample_report):
    rated = {r["port"]: r for r in rate_report(sample_report)}
    assert rated[5000]["rating"] == "Medium"
    assert "development" in rated[5000]["reason"]


def test_sample_ssh_medium_and_web_low(sample_report):
    rated = {r["port"]: r for r in rate_report(sample_report)}
    assert rated[22]["rating"] == "Medium"
    assert rated[80]["rating"] == "Low"


def test_closed_port_is_not_rated(sample_report):
    rated = rate_report(sample_report)
    assert sorted(r["port"] for r in rated) == [22, 80, 5000, 5432]
    assert rate_port(port(443, "https", state="closed"))["rating"] is None


def test_highest_rating_is_critical(sample_report):
    assert highest_rating(rate_report(sample_report)) == "Critical"
    assert highest_rating([]) is None


def test_internet_exposure_raises_one_step():
    assert rate_port(port(22, "ssh"), "internet")["rating"] == "High"
    assert rate_port(port(5432, "postgresql"), "internet")["rating"] == "Critical"


def test_firewalled_dev_http_drops_to_low():
    rated = rate_port(port(5000, "http", "Werkzeug"), "firewalled")
    assert rated["rating"] == "Low"
    assert "firewalled" in rated["reason"]


def test_localhost_database_drops_to_high():
    assert rate_port(port(5432, "postgresql"), "localhost")["rating"] == "High"


def test_internal_ssh_drops_to_low():
    assert rate_port(port(22, "ssh"), "internal")["rating"] == "Low"


def test_unknown_exposure_leaves_base_unchanged():
    assert rate_port(port(22, "ssh"), "unknown")["rating"] == "Medium"
    assert rate_port(port(22, "ssh"))["rating"] == "Medium"


def test_unknown_service_is_medium_and_flagged():
    rated = rate_port(port(9999, "mystery-service"))
    assert rated["rating"] == "Medium"
    assert "unknown service" in rated["reason"]


def test_known_port_fallback_when_service_missing():
    assert rate_port(port(3306, None))["rating"] == "Critical"
    assert rate_port(port(23, None))["rating"] == "High"


def test_unencrypted_admin_is_high():
    assert rate_port(port(23, "telnet"))["rating"] == "High"
    assert rate_port(port(21, "ftp"))["rating"] == "High"


def test_bad_exposure_raises():
    with pytest.raises(ValueError, match="unknown exposure"):
        rate_port(port(22, "ssh"), "public-ish")


def test_summary_lists_ratings_and_highest(sample_report):
    text = summary(rate_report(sample_report))
    assert "5432/postgresql — Critical" in text
    assert "Highest rating: Critical" in text
    assert summary([]) == "No open ports to rate."


def test_cli_single_port_json():
    out = subprocess.run(
        [sys.executable, str(RISK), "--port", "5432", "--service", "postgresql"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(out.stdout)[0]["rating"] == "Critical"


def test_cli_summary_with_exposure(tmp_path):
    report = {
        "hosts": [
            {"address": "127.0.0.1", "ports": [port(5000, "http", "Werkzeug")]}
        ]
    }
    report_file = tmp_path / "report.json"
    report_file.write_text(json.dumps(report), encoding="utf-8")
    out = subprocess.run(
        [
            sys.executable,
            str(RISK),
            str(report_file),
            "--exposure",
            "firewalled",
            "--summary",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "5000/http — Low" in out.stdout
    assert "Highest rating: Low" in out.stdout
