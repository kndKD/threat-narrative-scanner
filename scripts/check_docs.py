"""Stdlib-only docs checker for Project 3 Day 7.

Guards the staged docs (README.md, CHANGELOG.md, docs/architecture.md,
docs/handover.md) against the three honest-claims failures this project
keeps having to watch for:

1. An invented live-scan result — a real scan has not run yet (nmap is
   not installed on the build machine), so no doc may state one as fact.
2. An unmarked placeholder — "To be filled" / bare "TBD" left in the
   docs. The only allowed placeholders are explicit
   "[TO FILL AT LANDING: ...]" markers, which the landing fills from
   the real Day 6 report.
3. The unmeasured time-saving claim — "2 hours -> 5 minutes" may only
   appear in the sentence that says the claim is NOT made until the
   manual baseline is timed.

Usage: python scripts/check_docs.py [staging-dir]
Exit 0 when all checks pass, 1 with a message per failure otherwise.
"""

import re
import sys
from pathlib import Path

MODULES = ["scan_report.py", "tshark_stats.py", "risk.py",
           "narrative.py", "live_scan.py"]
DAYS = [1, 2, 3, 4, 5, 6, 7]

# Phrases that would state a live scan as completed fact.
LIVE_SCAN_CLAIMS = [
    "live scan ran",
    "the live scan ran",
    "real report.md exists",
    "first real report was produced",
    "the first real report was produced",
    "scanned the deployed host",
    "the deployed host was scanned",
]

def find_live_scan_claims(text):
    """Return the completed-live-scan phrases found in text."""
    lowered = text.lower()
    return [c for c in LIVE_SCAN_CLAIMS if c in lowered]


def find_unmarked_placeholders(text):
    """Return unmarked placeholder phrases found in text.

    "[TO FILL AT LANDING: ...]" markers are allowed; bare
    "To be filled" / "TBD" are not.
    """
    cleaned = re.sub(r"\[TO FILL AT LANDING:[^\]]*\]", "", text)
    found = []
    if "to be filled" in cleaned.lower():
        found.append("To be filled")
    if re.search(r"\bTBD\b", cleaned):
        found.append("TBD")
    return found


def find_time_claim(text):
    """Return True if the time-saving claim is asserted as fact.

    The claim is only allowed on a line that negates it ("not made",
    'no "..." claim', "never claimed"). Any other line putting
    "2 hours" next to "5 minutes" asserts the unmeasured saving.
    """
    for line in text.splitlines():
        if "2 hours" in line and "5 minutes" in line:
            if re.search(r"\b(not|no|never)\b", line.lower()):
                continue
            return True
    return False


def check_docs(root):
    """Check the staged docs under root. Return a list of failures."""
    root = Path(root)
    failures = []
    readme = (root / "README.md").read_text(encoding="utf-8")
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    architecture = (root / "docs" / "architecture.md").read_text(
        encoding="utf-8")
    handover = (root / "docs" / "handover.md").read_text(encoding="utf-8")

    for module in MODULES:
        if module not in readme:
            failures.append(f"README.md does not mention {module}")
        if module not in architecture:
            failures.append(
                f"docs/architecture.md does not mention {module}")

    for day in DAYS:
        if f"Day {day}" not in changelog:
            failures.append(f"CHANGELOG.md has no Day {day} entry")

    for name, text in [("README.md", readme),
                       ("CHANGELOG.md", changelog),
                       ("docs/architecture.md", architecture),
                       ("docs/handover.md", handover)]:
        for claim in find_live_scan_claims(text):
            failures.append(f"{name} states a live scan as fact: {claim!r}")
        for placeholder in find_unmarked_placeholders(text):
            failures.append(
                f"{name} has an unmarked placeholder: {placeholder!r}")
        if find_time_claim(text):
            failures.append(
                f"{name} asserts the unmeasured time-saving claim")

    if "[TO FILL AT LANDING" not in readme:
        failures.append("README.md has no [TO FILL AT LANDING] marker "
                        "for the Day 6 live-scan results")
    if "No live scan has run yet" not in handover:
        failures.append("docs/handover.md does not state that no live "
                        "scan has run yet")
    return failures


def main(argv):
    root = argv[1] if len(argv) > 1 else "."
    failures = check_docs(root)
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        return 1
    print("Docs OK: all modules mentioned, changelog covers Days 1-7, "
          "no invented live-scan result, no unmarked placeholder, "
          "no unmeasured time-saving claim.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
