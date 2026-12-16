"""Tests for the Project 3 Day 7 docs checker and the staged docs.

Stdlib only (plus pytest, as with Days 2-6). The staged docs live in
the staging root (one level up from this file's directory); the unit
tests check the detector helpers on synthetic strings so a bad doc
cannot pass by accident.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import check_docs  # noqa: E402

STAGING = Path(__file__).resolve().parents[1]


def test_staged_readme_mentions_all_modules():
    readme = (STAGING / "README.md").read_text(encoding="utf-8")
    for module in check_docs.MODULES:
        assert module in readme, f"README missing {module}"


def test_staged_architecture_mentions_all_modules():
    architecture = (STAGING / "docs" / "architecture.md").read_text(
        encoding="utf-8")
    for module in check_docs.MODULES:
        assert module in architecture, f"architecture missing {module}"


def test_staged_changelog_covers_days_1_to_7():
    changelog = (STAGING / "CHANGELOG.md").read_text(encoding="utf-8")
    for day in check_docs.DAYS:
        assert f"Day {day}" in changelog, f"changelog missing Day {day}"


def test_staged_docs_pass_checker():
    assert check_docs.check_docs(STAGING) == []


def test_staged_readme_has_landing_markers_not_bare_placeholders():
    readme = (STAGING / "README.md").read_text(encoding="utf-8")
    assert "[TO FILL AT LANDING" in readme
    assert check_docs.find_unmarked_placeholders(readme) == []


def test_handover_states_no_live_scan_yet():
    handover = (STAGING / "docs" / "handover.md").read_text(
        encoding="utf-8")
    assert "No live scan has run yet" in handover


def test_live_scan_claim_detector_flags_completed_scan():
    assert check_docs.find_live_scan_claims(
        "The live scan ran against the deployed host.") != []
    assert check_docs.find_live_scan_claims(
        "No live scan has run yet.") == []


def test_unmarked_placeholder_detector():
    assert check_docs.find_unmarked_placeholders(
        "What I learned\n\n- To be filled in as the project runs.") != []
    assert check_docs.find_unmarked_placeholders(
        "[TO FILL AT LANDING: the live-scan target host]") == []
    assert check_docs.find_unmarked_placeholders(
        "Carbon for Oracle is TBD.") != []


def test_time_claim_detector():
    honest = ('The "2 hours → 5 minutes" claim is not made until it '
              'is timed.')
    assert check_docs.find_time_claim(honest) is False
    assert check_docs.find_time_claim(
        'kept honest (no "2 hours → 5 minutes" claim until timed)') \
        is False
    assert check_docs.find_time_claim(
        'which was never claimed as "2 hours → 5 minutes"') is False
    assert check_docs.find_time_claim(
        "Report writing went from 2 hours to 5 minutes.") is True
    assert check_docs.find_time_claim("No timing claim here.") is False
