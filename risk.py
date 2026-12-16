"""Project 3, Day 4 — rule-based risk ratings for open ports.

Rate each open port from the Day 2 Nmap parser output as
Critical / High / Medium / Low, from the service (and port, as a
fallback) plus the host's exposure. The rules are deterministic and
documented here — no LLM, no network, no live scan — so the Day 5
narrative can quote a rating without ever deciding one.

Rules (base rating, before exposure):
- Database services are Critical: postgresql, mysql, mariadb,
  mongodb, redis, mssql, oracle, cassandra, elasticsearch,
  memcached, couchdb (ports 5432, 3306, 27017, 6379, 1433, 1521,
  9042, 9200, 11211). A database listener should never be reachable
  from outside its own trust boundary.
- Unencrypted remote admin / file sharing is High: telnet, ftp,
  rdp, vnc, snmp, rpcbind, smb / microsoft-ds, netbios-ssn, nfs
  (ports 23, 21, 3389, 5900, 161, 111, 139, 445, 2049).
- ssh and mail services are Medium: ssh, smtp, pop3, imap, ldap
  (ports 22, 25, 110, 143, 389). Encrypted and authenticated, but
  an exposed admin / mail listener is still worth hardening.
- A development HTTP server is Medium, not Low: http on a dev port
  (5000, 8000, 8080, 8888) or with a dev product such as Werkzeug.
  It is not built to face untrusted traffic.
- Ordinary web / name services are Low: http, https, dns
  (ports 80, 443, 53) — the expected public face of the app.
- An open port with an unknown service is Medium, with the reason
  saying so: never assume an unknown listener is safe.

Exposure adjusts the base by one step, never past the ends:
- "internet"  raises one step (cap Critical) — the host is
  reachable from the world.
- "internal" / "localhost" / "firewalled" lowers one step
  (floor Low) — e.g. http on 5000 behind a firewall is Low, and a
  database on localhost is High, not Critical.
- "unknown" (the default) leaves the base unchanged: the scan
  alone does not prove exposure, so the rating stays at its
  service-based value. That is why the Day 1 sample's 5432/postgresql
  rates Critical with the default — exposure was not established.

Closed / filtered ports are not rated at all: only open ports are
returned. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

RATINGS = ["Low", "Medium", "High", "Critical"]

# service name (lowercase, as Nmap reports it) -> base rating
_SERVICE_RATINGS = {
    # databases — Critical
    "postgresql": "Critical",
    "mysql": "Critical",
    "mariadb": "Critical",
    "mongodb": "Critical",
    "redis": "Critical",
    "mssql": "Critical",
    "ms-sql-s": "Critical",
    "oracle": "Critical",
    "oracle-db": "Critical",
    "cassandra": "Critical",
    "elasticsearch": "Critical",
    "memcached": "Critical",
    "couchdb": "Critical",
    # unencrypted admin / file sharing — High
    "telnet": "High",
    "ftp": "High",
    "rdp": "High",
    "ms-wbt-server": "High",
    "vnc": "High",
    "snmp": "High",
    "rpcbind": "High",
    "smb": "High",
    "microsoft-ds": "High",
    "netbios-ssn": "High",
    "nfs": "High",
    # authenticated / encrypted, still worth hardening — Medium
    "ssh": "Medium",
    "smtp": "Medium",
    "pop3": "Medium",
    "imap": "Medium",
    "ldap": "Medium",
    # ordinary web / name services — Low
    "http": "Low",
    "https": "Low",
    "dns": "Low",
    "domain": "Low",
}

# port number -> base rating, used only when the service is unknown
_PORT_RATINGS = {
    5432: "Critical",
    3306: "Critical",
    27017: "Critical",
    6379: "Critical",
    1433: "Critical",
    1521: "Critical",
    9042: "Critical",
    9200: "Critical",
    11211: "Critical",
    23: "High",
    21: "High",
    3389: "High",
    5900: "High",
    161: "High",
    111: "High",
    139: "High",
    445: "High",
    2049: "High",
    22: "Medium",
    25: "Medium",
    110: "Medium",
    143: "Medium",
    389: "Medium",
    80: "Low",
    443: "Low",
    53: "Low",
}

_DEV_PORTS = {5000, 8000, 8080, 8888}
_DEV_PRODUCTS = ("werkzeug", "flask", "django", "development", "dev server")

_EXPOSURES = {"internet", "internal", "localhost", "firewalled", "unknown"}


def _step(rating: str, delta: int) -> str:
    index = RATINGS.index(rating)
    return RATINGS[max(0, min(len(RATINGS) - 1, index + delta))]


def _base_rating(port: dict) -> tuple[str, str]:
    """Base rating and reason for one port dict (Day 2 parser shape)."""
    service = (port.get("service") or "").lower()
    product = (port.get("product") or "").lower()
    number = port.get("port")
    # A development HTTP server is Medium, whatever its port says.
    if service == "http" and (
        number in _DEV_PORTS or any(d in product for d in _DEV_PRODUCTS)
    ):
        return "Medium", "development HTTP server — not built for untrusted traffic"
    if service in _SERVICE_RATINGS:
        return _SERVICE_RATINGS[service], f"service {service}"
    if number in _PORT_RATINGS:
        return _PORT_RATINGS[number], f"port {number} (service unknown)"
    return "Medium", "unknown service — review manually, do not assume safe"


def rate_port(port: dict, exposure: str = "unknown") -> dict:
    """Rate one open port dict; closed ports return rating None.

    ``exposure`` is one of "internet", "internal", "localhost",
    "firewalled" or "unknown" (default). Anything else raises ValueError.
    """
    if exposure not in _EXPOSURES:
        raise ValueError(
            f"unknown exposure {exposure!r}; expected one of {sorted(_EXPOSURES)}"
        )
    if port.get("state") != "open":
        return {**port, "rating": None, "reason": "port is not open"}
    base, reason = _base_rating(port)
    if exposure == "internet":
        rating = _step(base, +1)
    elif exposure in {"internal", "localhost", "firewalled"}:
        rating = _step(base, -1)
    else:
        rating = base
    if rating != base:
        reason = f"{reason}; exposure {exposure} adjusts {base} to {rating}"
    return {**port, "rating": rating, "reason": reason}


def rate_report(report: dict, exposure: str = "unknown") -> list[dict]:
    """Rate every open port in a Day 2 parser report, host by host."""
    rated = []
    for host in report.get("hosts", []):
        for port in host.get("ports", []):
            if port.get("state") == "open":
                rated.append({"host": host.get("address"), **rate_port(port, exposure)})
    return rated


def highest_rating(ratings: list[dict]) -> str | None:
    """Worst rating in a rated list, or None when there is nothing open."""
    present = [r["rating"] for r in ratings if r.get("rating")]
    if not present:
        return None
    return max(present, key=RATINGS.index)


def summary(ratings: list[dict]) -> str:
    """One human-readable line per rated port, plus the worst rating."""
    if not ratings:
        return "No open ports to rate."
    lines = [
        f"{r.get('host') or 'port'}:{r['port']}/{r.get('service') or '?'} — "
        f"{r['rating']} ({r['reason']})"
        for r in ratings
    ]
    lines.append(f"Highest rating: {highest_rating(ratings)}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rate open ports (Critical/High/Medium/Low) from a scan report."
    )
    parser.add_argument(
        "report_json",
        nargs="?",
        help="JSON file produced by scan_report.py (Day 2 parser)",
    )
    parser.add_argument("--port", type=int, help="rate a single port number")
    parser.add_argument("--service", help="service name for --port")
    parser.add_argument("--product", help="product name for --port")
    parser.add_argument(
        "--exposure",
        default="unknown",
        choices=sorted(_EXPOSURES),
        help="how reachable the host is (default: unknown)",
    )
    parser.add_argument(
        "--summary", action="store_true", help="print a short summary instead of JSON"
    )
    args = parser.parse_args(argv)
    try:
        if args.report_json:
            report = json.loads(Path(args.report_json).read_text(encoding="utf-8"))
            ratings = rate_report(report, args.exposure)
        elif args.port is not None:
            ratings = [
                rate_port(
                    {
                        "port": args.port,
                        "protocol": "tcp",
                        "state": "open",
                        "service": args.service,
                        "product": args.product,
                    },
                    args.exposure,
                )
            ]
        else:
            parser.error("give a report JSON file or --port")
            return 2
    except FileNotFoundError:
        print(f"error: no such file: {args.report_json}", file=sys.stderr)
        return 2
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.summary:
        print(summary(ratings))
    else:
        print(json.dumps(ratings, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
