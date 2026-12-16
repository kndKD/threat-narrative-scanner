"""Tests for Project 3, Day 5 — narrative generator.

The fixture mirrors the Day 1 sample's ports as Day 4 rated dicts
(22/ssh Medium, 80/http Low, 5000/http Werkzeug Medium,
5432/postgresql Critical, 443 closed so it is not rated).
"""

import json

import pytest

from narrative import (
    build_report,
    render_markdown,
)

SAMPLE_RATED = [
    {
        "host": "127.0.0.1",
        "port": 22,
        "protocol": "tcp",
        "state": "open",
        "service": "ssh",
        "product": "OpenSSH",
        "rating": "Medium",
        "reason": "service ssh",
    },
    {
        "host": "127.0.0.1",
        "port": 80,
        "protocol": "tcp",
        "state": "open",
        "service": "http",
        "product": None,
        "rating": "Low",
        "reason": "service http",
    },
    {
        "host": "127.0.0.1",
        "port": 5000,
        "protocol": "tcp",
        "state": "open",
        "service": "http",
        "product": "Werkzeug",
        "rating": "Medium",
        "reason": "development HTTP server — not built for untrusted traffic",
    },
    {
        "host": "127.0.0.1",
        "port": 5432,
        "protocol": "tcp",
        "state": "open",
        "service": "postgresql",
        "product": "PostgreSQL",
        "rating": "Critical",
        "reason": "service postgresql",
    },
]


def test_highest_rating_and_counts():
    report = build_report(SAMPLE_RATED, host="127.0.0.1")
    assert report["highest_rating"] == "Critical"
    assert report["counts"] == {
        "Low": 1,
        "Medium": 2,
        "High": 0,
        "Critical": 1,
    }


def test_findings_sorted_worst_first():
    report = build_report(SAMPLE_RATED)
    assert [f["port"] for f in report["findings"]] == [5432, 22, 5000, 80]


def test_executive_summary_names_the_critical_port():
    report = build_report(SAMPLE_RATED, host="127.0.0.1")
    summary = report["executive_summary"]
    assert "5432" in summary
    assert "Critical" in summary
    assert "4 open ports" in summary


def test_postgresql_remediation_is_specific():
    report = build_report(SAMPLE_RATED)
    finding = next(f for f in report["findings"] if f["port"] == 5432)
    assert "localhost" in finding["remediation"]
    assert "firewall" in finding["remediation"]


def test_dev_http_gets_production_advice_not_generic_web():
    report = build_report(SAMPLE_RATED)
    finding = next(f for f in report["findings"] if f["port"] == 5000)
    assert "production server" in finding["remediation"]
    assert "gunicorn" in finding["remediation"]


def test_ssh_remediation_mentions_keys():
    report = build_report(SAMPLE_RATED)
    finding = next(f for f in report["findings"] if f["port"] == 22)
    assert "key-only" in finding["remediation"]


def test_unknown_service_gets_generic_rating_advice():
    rated = [
        {
            "host": "127.0.0.1",
            "port": 9999,
            "protocol": "tcp",
            "state": "open",
            "service": "weirdthing",
            "rating": "Medium",
            "reason": "unknown service — review manually, do not assume safe",
        }
    ]
    report = build_report(rated)
    assert (
        report["findings"][0]["remediation"]
        == "Harden when the items above are done."
    )


def test_empty_ratings_report():
    report = build_report([], host="127.0.0.1")
    assert report["highest_rating"] is None
    assert "no open ports" in report["executive_summary"]
    assert report["findings"] == []


def test_invalid_rating_rejected():
    rated = [{"port": 80, "service": "http", "rating": "Scary"}]
    with pytest.raises(ValueError, match="no valid rating"):
        build_report(rated)


def test_not_a_list_rejected():
    with pytest.raises(ValueError, match="must be a JSON list"):
        build_report({"port": 80})


def test_default_source_is_rule_based():
    report = build_report(SAMPLE_RATED)
    assert report["narrative_source"] == "rule-based"


def test_ollama_unavailable_falls_back_to_rule_based():
    # Ollama is not installed on this VM, so this must fall back
    # cleanly instead of raising.
    report = build_report(SAMPLE_RATED, llm="ollama")
    assert report["narrative_source"] == "rule-based"
    assert "5432" in report["executive_summary"]


def test_markdown_has_all_sections():
    md = render_markdown(build_report(SAMPLE_RATED, host="127.0.0.1"))
    assert "# Threat Narrative Report" in md
    assert "## Executive summary" in md
    assert "## Findings" in md
    assert "## Technical remediation" in md
    assert "## Method and limits" in md
    assert "| 5432/tcp | postgresql | Critical |" in md
    assert "### Port 5432 (postgresql) — Critical" in md


def test_markdown_empty_findings():
    md = render_markdown(build_report([], host="127.0.0.1"))
    assert "No open ports were found." in md


def test_traffic_included_but_changes_no_rating():
    traffic = {"total_frames": 6, "total_bytes": 734}
    report = build_report(SAMPLE_RATED, traffic=traffic)
    assert report["traffic"] == traffic
    assert report["highest_rating"] == "Critical"
    assert "## Traffic observed" in render_markdown(report)


def test_report_is_json_serialisable():
    report = build_report(SAMPLE_RATED, host="127.0.0.1")
    assert json.loads(json.dumps(report))["highest_rating"] == "Critical"
