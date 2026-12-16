"""Project 3, Day 2 — Nmap XML parser.

Parse an Nmap XML report (``nmap -oX``) into structured JSON: host,
open ports, service, version and state. Standard library only, so CI
can run it without nmap installed — the sample scan in
``data/sample_nmap.xml`` is the test fixture.

This module only parses. Risk ratings (Day 4) and the LLM narrative
(Day 5) are separate steps, and the LLM never decides a rating.
"""

from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def _text_or_none(element: ET.Element | None, attr: str) -> str | None:
    if element is None:
        return None
    return element.get(attr)


def _parse_port(port_el: ET.Element) -> dict:
    state_el = port_el.find("state")
    service_el = port_el.find("service")
    return {
        "port": int(port_el.get("portid")),
        "protocol": port_el.get("protocol"),
        "state": _text_or_none(state_el, "state"),
        "reason": _text_or_none(state_el, "reason"),
        "service": _text_or_none(service_el, "name"),
        "product": _text_or_none(service_el, "product"),
        "version": _text_or_none(service_el, "version"),
        "extrainfo": _text_or_none(service_el, "extrainfo"),
    }


def _parse_host(host_el: ET.Element) -> dict:
    address_el = host_el.find("address")
    hostname_el = host_el.find("hostnames/hostname")
    status_el = host_el.find("status")
    ports_el = host_el.find("ports")
    ports = []
    if ports_el is not None:
        ports = [_parse_port(p) for p in ports_el.findall("port")]
    return {
        "address": _text_or_none(address_el, "addr"),
        "addrtype": _text_or_none(address_el, "addrtype"),
        "hostname": _text_or_none(hostname_el, "name"),
        "status": _text_or_none(status_el, "state"),
        "ports": ports,
    }


def parse_nmap_string(xml_text: str) -> dict:
    """Parse Nmap XML text into a structured report dict."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"not valid Nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ValueError(f"expected <nmaprun> root, got <{root.tag}>")
    return {
        "scanner": root.get("scanner"),
        "version": root.get("version"),
        "hosts": [_parse_host(h) for h in root.findall("host")],
    }


def parse_nmap_file(path: str | Path) -> dict:
    """Parse an Nmap XML file into a structured report dict."""
    path = Path(path)
    return parse_nmap_string(path.read_text(encoding="utf-8"))


def open_ports(report: dict) -> list[dict]:
    """All open ports across all hosts, each with its host address."""
    found = []
    for host in report["hosts"]:
        for port in host["ports"]:
            if port["state"] == "open":
                found.append({"host": host["address"], **port})
    return found


def summary(report: dict) -> str:
    """One human-readable summary line per host."""
    lines = []
    for host in report["hosts"]:
        open_ = [p for p in host["ports"] if p["state"] == "open"]
        total = len(host["ports"])
        label = host["hostname"] or host["address"]
        lines.append(
            f"{label} ({host['address']}): {host['status']}, "
            f"{len(open_)} of {total} ports open: "
            + ", ".join(f"{p['port']}/{p['service']}" for p in open_)
        )
    return "\n".join(lines) if lines else "No hosts in scan."


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Parse Nmap XML (-oX) into structured JSON."
    )
    parser.add_argument("xml_file", help="Nmap XML file to parse")
    parser.add_argument(
        "--summary", action="store_true", help="print a short summary instead of JSON"
    )
    args = parser.parse_args(argv)
    try:
        report = parse_nmap_file(args.xml_file)
    except FileNotFoundError:
        print(f"error: no such file: {args.xml_file}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.summary:
        print(summary(report))
    else:
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
