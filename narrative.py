"""Project 3, Day 5 — LLM narrative generator (rule-based fallback first).

Turn Day 4 rated ports into a readable report: a non-technical
executive summary plus a technical remediation plan, in JSON and
Markdown. Standard library only.

The ratings are NEVER decided here. This module takes the rated
ports produced by Day 4 ``risk.py`` (a JSON list with ``rating`` and
``reason`` per open port) and only writes words around them. The
optional Ollama path may reword the executive summary; it receives
the ratings as fixed input and cannot change them, and when Ollama
is absent or unreachable the rule-based text is used instead — the
report always says which source wrote it.

Usage:
    python narrative.py rated.json [--exposure localhost]
        [--traffic traffic.json] [--out report.md] [--json report.json]
        [--llm ollama] [--summary]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

RATINGS = ["Low", "Medium", "High", "Critical"]
_OLLAMA_URL = "http://localhost:11434/api/generate"
_OLLAMA_MODEL = os.environ.get("NARRATIVE_OLLAMA_MODEL", "llama3.2")

# service (lowercase, as Nmap reports it) -> (plain-language meaning,
# remediation). Anything not listed gets the generic text for its rating.
_SERVICE_GUIDANCE = {
    # databases — never public
    "postgresql": (
        "a database listening for connections",
        "Do not expose it beyond its own host: bind it to localhost, "
        "block the port at the firewall, require strong authenticated "
        "access, and encrypt connections (TLS).",
    ),
    "mysql": (
        "a database listening for connections",
        "Do not expose it beyond its own host: bind it to localhost, "
        "block the port at the firewall, require strong authenticated "
        "access, and encrypt connections (TLS).",
    ),
    "mariadb": (
        "a database listening for connections",
        "Do not expose it beyond its own host: bind it to localhost, "
        "block the port at the firewall, require strong authenticated "
        "access, and encrypt connections (TLS).",
    ),
    "mongodb": (
        "a database listening for connections",
        "Do not expose it beyond its own host: bind it to localhost, "
        "block the port at the firewall, require strong authenticated "
        "access, and encrypt connections (TLS).",
    ),
    "redis": (
        "a database / cache listening for connections",
        "Do not expose it beyond its own host: bind it to localhost, "
        "block the port at the firewall, and require authentication — "
        "an unauthenticated Redis is a classic takeover.",
    ),
    "mssql": (
        "a database listening for connections",
        "Do not expose it beyond its own host: bind it to localhost, "
        "block the port at the firewall, require strong authenticated "
        "access, and encrypt connections (TLS).",
    ),
    # unencrypted admin / file sharing
    "telnet": (
        "an unencrypted remote-login service",
        "Disable it. Use SSH (key-only) instead — Telnet sends "
        "passwords in clear text.",
    ),
    "ftp": (
        "an unencrypted file-transfer service",
        "Replace it with SFTP or FTPS, or disable it if nothing needs it.",
    ),
    "rdp": (
        "a remote-desktop service",
        "Put it behind a VPN, require multi-factor authentication, "
        "and block it at the firewall from the open internet.",
    ),
    "vnc": (
        "a remote-desktop service",
        "Put it behind a VPN or SSH tunnel, require a strong password, "
        "and block it at the firewall from the open internet.",
    ),
    "smb": (
        "a Windows file-sharing service",
        "Block it at the firewall from the open internet and allow it "
        "only inside the trusted network.",
    ),
    "microsoft-ds": (
        "a Windows file-sharing service",
        "Block it at the firewall from the open internet and allow it "
        "only inside the trusted network.",
    ),
    "nfs": (
        "a network file-sharing service",
        "Allow it only inside the trusted network, restrict which "
        "hosts may mount it, and never expose it publicly.",
    ),
    "snmp": (
        "a device-management service",
        "Use SNMPv3 with authentication, or disable it; never leave "
        "SNMPv1/v2c with a default community string reachable.",
    ),
    # authenticated / encrypted
    "ssh": (
        "a secure remote-login service",
        "Keep it, but harden it: key-only login, disable password "
        "authentication, and consider rate-limiting or fail2ban.",
    ),
    "smtp": (
        "a mail service",
        "Make sure it requires authentication for sending, is not an "
        "open relay, and uses TLS.",
    ),
    "imap": (
        "a mail service",
        "Require TLS and strong authentication, and keep it patched.",
    ),
    "pop3": (
        "a mail service",
        "Require TLS and strong authentication, and keep it patched.",
    ),
    # web
    "http": (
        "a web service",
        "Keep it patched and, if it serves the public site, put it "
        "behind HTTPS in production.",
    ),
    "https": (
        "an encrypted web service",
        "Keep it patched and renew its certificate before it expires.",
    ),
    "dns": (
        "a name-lookup service",
        "Keep it patched and make sure it does not answer recursive "
        "queries from the open internet.",
    ),
}

_RATING_GUIDANCE = {
    "Critical": "Fix first, before anything else on this list.",
    "High": "Fix soon — this is the next priority after any Critical item.",
    "Medium": "Harden when the items above are done.",
    "Low": "No urgent action; keep it patched and re-check on the next scan.",
}


def _validate_ratings(ratings) -> list[dict]:
    if not isinstance(ratings, list):
        raise ValueError("rated ports must be a JSON list, as risk.py prints")
    for item in ratings:
        if not isinstance(item, dict) or "port" not in item:
            raise ValueError("each rated port needs at least a 'port' number")
        if item.get("rating") not in RATINGS:
            raise ValueError(
                f"port {item.get('port')} has no valid rating "
                f"({item.get('rating')!r}); rate it with risk.py first"
            )
    return ratings


def _counts(ratings: list[dict]) -> dict[str, int]:
    return {r: sum(1 for item in ratings if item["rating"] == r) for r in RATINGS}


def _highest(ratings: list[dict]) -> str | None:
    present = [item["rating"] for item in ratings]
    return max(present, key=RATINGS.index) if present else None


def _finding(item: dict) -> dict:
    service = (item.get("service") or "unknown").lower()
    meaning, remediation = _SERVICE_GUIDANCE.get(
        service,
        (
            "a service listening for connections",
            _RATING_GUIDANCE[item["rating"]],
        ),
    )
    if service == "http" and "development" in (item.get("reason") or ""):
        meaning = "a development web server — not built for untrusted traffic"
        remediation = (
            "Serve the app with a production server (for example gunicorn) "
            "behind a reverse proxy, bind the development server to "
            "localhost only, and never expose it directly."
        )
    return {
        "host": item.get("host"),
        "port": item["port"],
        "protocol": item.get("protocol"),
        "service": item.get("service"),
        "product": item.get("product"),
        "rating": item["rating"],
        "reason": item.get("reason"),
        "what_it_means": meaning,
        "remediation": remediation,
    }


def _executive_summary(ratings: list[dict], host: str | None) -> str:
    if not ratings:
        return (
            "The scan found no open ports on "
            f"{host or 'the host'}. Nothing on this host is listening for "
            "incoming connections, so there is nothing here to fix."
        )
    counts = _counts(ratings)
    worst = _highest(ratings)
    parts = [
        f"{counts[r]} {r.lower()}" for r in reversed(RATINGS) if counts[r]
    ]
    summary = (
        f"The scan of {host or 'the host'} found {len(ratings)} open "
        f"port{'s' if len(ratings) != 1 else ''} "
        f"({', '.join(parts)}). The highest rating is {worst}."
    )
    criticals = [f for f in ratings if f["rating"] == "Critical"]
    if criticals:
        names = ", ".join(
            f"port {c['port']} ({c.get('service') or 'unknown service'})"
            for c in criticals
        )
        summary += (
            f" The main concern is {names}: "
            "a database or sensitive service is reachable, and it should "
            "not be. Everything else on the list is less urgent."
        )
    elif worst == "High":
        summary += (
            " Nothing is rated Critical, but the High items should be "
            "fixed soon — they are services that should not face "
            "untrusted traffic unprotected."
        )
    elif worst == "Medium":
        summary += (
            " Nothing is rated Critical or High. The Medium items are "
            "hardening work, not emergencies."
        )
    else:
        summary += (
            " All open ports are rated Low"
            " — the expected public face of the app."
        )
    return summary


def _ollama_rewrite(prompt: str) -> str | None:
    """Ask local Ollama to reword the summary; None on any failure."""
    payload = json.dumps(
        {
            "model": _OLLAMA_MODEL,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.2},
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        _OLLAMA_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))["response"].strip()
    except (urllib.error.URLError, OSError, ValueError, KeyError):
        return None


def build_report(
    ratings,
    host: str | None = None,
    exposure: str = "unknown",
    traffic: dict | None = None,
    llm: str | None = None,
) -> dict:
    """Build the full report dict from Day 4 rated ports.

    ``llm="ollama"`` tries a local Ollama rewrite of the executive
    summary only; any failure silently keeps the rule-based text and
    the report records which source wrote it.
    """
    ratings = _validate_ratings(ratings)
    ordered = sorted(ratings, key=lambda i: RATINGS.index(i["rating"]), reverse=True)
    findings = [_finding(item) for item in ordered]
    summary = _executive_summary(ratings, host)
    source = "rule-based"
    if llm == "ollama":
        rewritten = _ollama_rewrite(
            "You are a senior security consultant. Rewrite this executive "
            "summary for a non-technical reader, keeping every fact and "
            "rating exactly as written — do not add, remove or change any "
            f"finding:\n\n{summary}"
        )
        if rewritten:
            summary = rewritten
            source = f"ollama:{_OLLAMA_MODEL}"
    report = {
        "host": host,
        "exposure": exposure,
        "highest_rating": _highest(ratings),
        "counts": _counts(ratings),
        "executive_summary": summary,
        "narrative_source": source,
        "findings": findings,
        "method": (
            "Ratings are rule-based (Day 4 risk.py) from service and "
            "exposure; the narrative only describes those ratings and "
            "never decides one."
        ),
    }
    if traffic is not None:
        report["traffic"] = traffic
    return report


def render_markdown(report: dict) -> str:
    """Render a report dict as report.md."""
    lines = [
        "# Threat Narrative Report",
        "",
        f"Host: {report.get('host') or 'unknown'}",
        f"Exposure: {report.get('exposure') or 'unknown'}",
        f"Highest rating: {report.get('highest_rating') or 'none'}",
        f"Narrative source: {report.get('narrative_source')}",
        "",
        "## Executive summary",
        "",
        report["executive_summary"],
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No open ports were found.")
    else:
        lines.append("| Port | Service | Rating | What it is |")
        lines.append("| --- | --- | --- | --- |")
        for finding in report["findings"]:
            lines.append(
                f"| {finding['port']}/{finding.get('protocol') or 'tcp'} "
                f"| {finding.get('service') or '?'} "
                f"| {finding['rating']} | {finding['what_it_means']} |"
            )
        lines.append("")
        lines.append("## Technical remediation")
        lines.append("")
        for finding in report["findings"]:
            lines.append(
                f"### Port {finding['port']} "
                f"({finding.get('service') or 'unknown'}) — {finding['rating']}"
            )
            lines.append("")
            lines.append(f"Reason: {finding.get('reason') or '—'}.")
            lines.append("")
            lines.append(f"{finding['remediation']}")
            lines.append("")
    traffic = report.get("traffic")
    if traffic:
        lines.append("## Traffic observed")
        lines.append("")
        lines.append(
            "Traffic figures come from the Day 3 tshark summary, if one "
            "was supplied; they describe volume only and change no rating."
        )
        lines.append("")
        lines.append(f"```json\n{json.dumps(traffic, indent=2)}\n```")
        lines.append("")
    lines.append("## Method and limits")
    lines.append("")
    lines.append(report["method"])
    lines.append("")
    lines.append(
        "Exposure is a caller-supplied label, not something the scan "
        "measures. A service outside the guidance table gets its rating's "
        "generic advice and is flagged for manual review."
    )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Write a threat narrative report from Day 4 rated ports."
    )
    parser.add_argument(
        "rated_json",
        help="JSON list produced by risk.py (rated ports)",
    )
    parser.add_argument("--exposure", default="unknown",
                        help="exposure label used for the ratings")
    parser.add_argument("--host", help="host the report is about")
    parser.add_argument("--traffic",
                        help="optional Day 3 tshark summary JSON file")
    parser.add_argument("--llm", choices=["ollama"],
                        help="rewrite the summary with local Ollama (falls back)")
    parser.add_argument("--out", help="write report.md to this path")
    parser.add_argument("--json", dest="json_out",
                        help="write report.json to this path")
    parser.add_argument("--summary", action="store_true",
                        help="print the executive summary only")
    args = parser.parse_args(argv)
    try:
        ratings = json.loads(Path(args.rated_json).read_text(encoding="utf-8"))
        traffic = None
        if args.traffic:
            traffic = json.loads(Path(args.traffic).read_text(encoding="utf-8"))
        host = args.host or (ratings[0].get("host") if ratings else None)
        report = build_report(
            ratings, host=host, exposure=args.exposure,
            traffic=traffic, llm=args.llm,
        )
    except FileNotFoundError as exc:
        print(f"error: no such file: {exc.filename}", file=sys.stderr)
        return 2
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.summary:
        print(report["executive_summary"])
        return 0
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
    if args.out:
        Path(args.out).write_text(render_markdown(report), encoding="utf-8")
    if not args.out and not args.json_out:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
