#!/usr/bin/env python3
"""Reproduce the PublicTracker review from pinned local files. No DNS or HTTP."""

import argparse
import hashlib
import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

from build_rules import DOMAIN_RE, SOURCES, load_toml, public_tracker_license, public_tracker_set


def exact_trackers(snapshot: str) -> set[str]:
    services, marker, _ = snapshot.partition("\n# Bootstrap Nodes\n")
    if not marker:
        raise ValueError("Review V2Fly sections before selecting tracker hosts")
    return {line.split("#", 1)[0].strip().removeprefix("full:")
            for line in services.splitlines() if line.startswith("full:")}


def announce_hosts(snapshot: str) -> dict[str, set[tuple[str, int]]]:
    hosts = {}
    for line in snapshot.splitlines():
        if not line.strip():
            continue
        url = urlsplit(line)
        if (url.scheme not in {"udp", "http", "https", "wss"} or not url.hostname
                or url.username is not None or url.password is not None
                or not url.port or url.path != "/announce" or "?" in line or "#" in line
                or any(c.isspace() for c in line)):
            raise ValueError("Review unsupported announce format")
        try:
            ipaddress.ip_address(url.hostname)
        except ValueError:
            if not DOMAIN_RE.fullmatch(url.hostname):
                raise ValueError("Review malformed announce host")
            hosts.setdefault(url.hostname, set()).add((url.scheme, url.port))
    return hosts


def review(folder: Path) -> None:
    catalog = load_toml(SOURCES / "catalog/public-tracker.toml")
    approved = {rule.value for rule in public_tracker_set(catalog).rules}
    public_tracker_license()
    snapshots = {}
    for name in ("v2fly", "ngosang", "xiu2"):
        raw = (folder / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != catalog["review"][name]["sha256"]:
            raise ValueError(f"Unexpected snapshot for {name}")
        snapshots[name] = raw.decode("utf-8")
    first = announce_hosts(snapshots["ngosang"])
    second = announce_hosts(snapshots["xiu2"])
    shared = first.keys() & second.keys()
    exact = shared & exact_trackers(snapshots["v2fly"])
    candidates = {host for host in exact if host.startswith("tracker.")}
    if candidates != approved | set(catalog["review"]["excluded"]):
        raise ValueError("Review missing or unclassified tracker candidates")
    if any(not first[host] & second[host] for host in approved):
        raise ValueError("Reviewed tracker lacks a shared announce endpoint")
    print(f"{len(shared)} shared domains, {len(exact)} exact V2Fly matches, "
          f"{len(candidates)} tracker-prefixed, {len(approved)} approved")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="Directory containing v2fly, ngosang and xiu2 snapshots")
    review(parser.parse_args().folder)
