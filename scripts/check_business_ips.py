"""Review business routing evidence locally. This script never edits or publishes rules."""

from __future__ import annotations

import argparse
from fnmatch import fnmatchcase
import bisect
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import gzip
import hashlib
from ipaddress import ip_address, ip_network, summarize_address_range
import json
from pathlib import Path
import socket
import sys
import time
from urllib.request import Request, urlopen

from build_rules import SOURCES, parse_cidr_list, parse_list_rules
from verify_build import business_addresses, business_policy, verify_business_addresses, verify_checksums


RDAP = {
    "arin": "https://rdap.arin.net/registry/ip/",
    "apnic": "https://rdap.apnic.net/ip/",
    "ripencc": "https://rdap.db.ripe.net/ip/",
    "lacnic": "https://rdap.lacnic.net/rdap/ip/",
    "afrinic": "https://rdap.afrinic.net/rdap/ip/",
}


def lookup(net, registry):
    data = json.loads(download(RDAP[registry] + str(net)))
    if data.get("objectClassName") != "ip network":
        raise ValueError("expected network record")
    if not ip_address(data["startAddress"]) <= net.network_address <= net.broadcast_address <= ip_address(data["endAddress"]):
        raise ValueError("partial registration")
    return {
        "name": data.get("name", ""),
        "registrants": sorted(e["handle"] for e in data.get("entities", []) if "registrant" in e.get("roles", [])),
        "start": data["startAddress"], "end": data["endAddress"],
        "registry": registry, "checked": datetime.now(timezone.utc).isoformat(),
    }

URLS = {
    **{f"ris{v}.gz": f"https://www.ris.ripe.net/dumps/riswhoisdump.IPv{v}.gz" for v in (4, 6)},
    **{r + ".txt": f"https://ftp.apnic.net/stats/{r}/delegated-{r}-extended-latest" for r in RDAP},
    "ripencc.txt": "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
    "asn.txt": "https://ftp.ripe.net/ripe/asnames/asn.txt",
    "goog.json": "https://www.gstatic.com/ipranges/goog.json",
    "cloud.json": "https://www.gstatic.com/ipranges/cloud.json",
}


def download(url):
    request = Request(url, headers={"User-Agent": "CustomRules-IP-review/1.0"})
    for attempt in range(2):
        try:
            with urlopen(request, timeout=30) as response:
                return response.read(2_000_000)
        except OSError as error:
            # One retry for a transient failure. Respect throttling and permanent errors.
            if attempt or getattr(error, "code", 500) < 500:
                raise
            time.sleep(2)


def fresh(when, hours):
    return timedelta(0) <= datetime.now(timezone.utc) - when <= timedelta(hours=hours)


def bulk(root, offline):
    root.mkdir(exist_ok=True, parents=True)
    for name, url in URLS.items():
        dest, info = root / name, root / (name + ".meta")
        if not offline:
            with urlopen(url, timeout=90) as response:
                raw = response.read()
                meta = dict(url=url, modified=response.headers["Last-Modified"], sha256=hashlib.sha256(raw).hexdigest())
            dest.write_bytes(raw)
            info.write_text(json.dumps(meta), encoding="utf-8")
        meta = json.loads(info.read_bytes())
        if (meta["url"] != url or hashlib.sha256(dest.read_bytes()).hexdigest() != meta["sha256"]
                or not fresh(parsedate_to_datetime(meta["modified"]), 24 if name.startswith("ris") else 96)):
            raise ValueError(f"Stale or invalid snapshot: {name}")


def span(net):
    return int(net.network_address), int(net.broadcast_address) + 1


def intip(text, version):
    return int.from_bytes(socket.inet_pton(socket.AF_INET if version == 4 else socket.AF_INET6, text), "big")


class Overlaps:
    """Intersect half-open ranges with all target prefixes, including nested rules."""
    def __init__(self, targets):
        self.index = {}
        for version in (4, 6):
            rows = sorted((*span(n), n) for n in targets if n.version == version)
            starts, ends = [], []
            for lo, hi, _ in rows:
                starts.append(lo)
                ends.append(max(hi, ends[-1] if ends else 0))
            self.index[version] = starts, ends, rows

    def hits(self, version, lo, hi):
        starts, ends, rows = self.index[version]
        for i in range(bisect.bisect_right(ends, lo), bisect.bisect_left(starts, hi)):
            if rows[i][1] > lo:
                yield rows[i][2]


def covered(net, ranges):
    start, limit = span(net)
    for left, right in sorted(ranges):
        if left > start:
            break
        start = max(start, right)
        if start >= limit:
            return True
    return False


def registries(root, targets):
    result = defaultdict(list)
    asn_holders = {}
    for registry in RDAP:
        with (root / (registry + ".txt")).open(encoding="utf-8", errors="replace") as source:
            for line in source:
                parts = line.strip().split("|")
                if not line.strip() or line.startswith("#") or parts[0].startswith("2") or "summary" in parts:
                    continue
                if len(parts) < 7 or parts[0] != registry:
                    raise ValueError(f"Unexpected record in {registry}")
                if parts[2] == "asn" and parts[6] in ("allocated", "assigned") and len(parts) >= 8 and parts[7]:
                    for number in range(int(parts[3]), int(parts[3]) + int(parts[4])):
                        asn_holders[str(number)] = registry + ":" + parts[7]
                    continue
                if parts[2] not in ("ipv4", "ipv6") or parts[6] not in ("allocated", "assigned"):
                    continue
                v = 4 if parts[2] == "ipv4" else 6
                lo = intip(parts[3], v)
                hi = lo + (int(parts[4]) if v == 4 else 1 << (128 - int(parts[4])))
                for net in targets.hits(v, lo, hi):
                    result[net].append((lo, hi, registry, parts[7] if len(parts) >= 8 else ""))
    return result, asn_holders


def origin_id(value):
    # RIS also renders singleton AS sets in braces. Never infer one origin
    # from a multi-AS set, even if one of its members is a known operator.
    if value.startswith("{") and value.endswith("}") and value[1:-1].isdigit():
        return value[1:-1]
    return value


def routes(root, targets):
    result = defaultdict(list)
    for v in (4, 6):
        with gzip.open(root / f"ris{v}.gz", "rt", encoding="ascii") as source:
            for line in source:
                if line.startswith("%") or not line.strip():
                    continue
                origin, block, peers = line.split()
                address, length = block.split("/")
                if int(length) == 0 or int(peers) < 1:
                    continue
                lo = intip(address, v)
                hi = lo + (1 << ((32 if v == 4 else 128) - int(length)))
                for net in targets.hits(v, lo, hi):
                    result[net].append((lo, hi, origin_id(origin), int(peers)))
    return result


def route_summary(net, entries):
    # Compare all origins tied for the longest prefix at each address interval.
    # An unrelated parent of two /48s must not be attributed to their /47.
    lo, hi = span(net)
    events = defaultdict(list)
    observed = set()
    exact = False
    children = set()
    for start, end, origin, peers in entries:
        width = end - start
        if width == hi - lo:
            exact = True
        if width <= hi - lo:
            observed.add(origin)
        if width < hi - lo:
            children.add((start, end))
        events[max(lo, start)].append((width, origin, peers))
        events[min(hi, end)].append((width, origin, 0))
    active = defaultdict(dict)
    effective = {}
    examples = {}
    gaps = []
    points = sorted(set(events) | {lo, hi})
    address = type(net.network_address)
    for point, end in zip(points, points[1:]):
        # Retire the preceding interval before adding an adjacent route.
        for width, origin, peers in sorted(events[point], key=lambda item: item[2]):
            if peers:
                active[width][origin] = peers
            else:
                active[width].pop(origin, None)
                if not active[width]:
                    del active[width]
        if not active:
            gaps.extend(map(str, summarize_address_range(address(point), address(end - 1))))
            continue
        width = min(active)
        for origin, peers in active[width].items():
            if peers > effective.get(origin, 0):
                effective[origin] = peers
                prefix = net.max_prefixlen - (width.bit_length() - 1)
                examples[origin] = str(type(net)((point - point % width, prefix)))
    return dict(origins=sorted(effective), peak_peers=effective, observed=sorted(observed),
                origin_examples=examples, route_gaps=gaps,
                exact=exact, children=len(children), routed=not gaps)


def net_key(net):
    return net.version, net.network_address, net.prefixlen


def inventory(output, policy):
    approved = verify_business_addresses(output)
    groups = {name: (policy["services"][name], sorted(map(ip_network, cidrs), key=net_key))
              for name, cidrs in approved.items() if cidrs}
    for name, path in policy["external"].items():
        cidrs = business_addresses(name, parse_list_rules(SOURCES.parent / path), {})
        groups[name] = {"note": "HTTPDNS endpoint policy, not a single owner"}, sorted(map(ip_network, cidrs), key=net_key)
    selection = json.loads((output / "reports/IP/Proxy-selection.json").read_bytes())
    seen = set()
    for entry in selection["sources"]:
        if entry["role"] == "excluded":
            continue
        brand = "supplement" if entry["role"] == "supplement" else Path(entry["url"]).stem
        expected = policy["components"][brand]
        if isinstance(expected, str):
            expected = policy["services"][expected]["asns"]
        nets = [ip_network(r.value) for r in parse_cidr_list(entry["text"].lstrip("\ufeff"), entry["url"])]
        if brand in seen:
            raise ValueError("Duplicate proxy component")
        seen.add(brand)
        groups["Proxy-source/" + brand] = {"bulk": True, "asns": expected}, nets
    if seen != set(policy["components"]):
        raise ValueError("Incomplete proxy source inventory")
    return groups


def registrations(directory, targets, allocations, offline):
    directory.mkdir(parents=True, exist_ok=True)
    pending, result = defaultdict(list), {}
    for net in sorted(targets, key=net_key):
        providers = {registry for _, _, registry, _ in allocations[net]}
        if len(providers) == 1 and net.is_global:
            pending[next(iter(providers))].append(net)

    def batch(registry):
        for net in pending[registry]:
            dest = directory / (str(net).replace("/", "_").replace(":", "-") + ".json")
            try:
                if not offline:
                    time.sleep(1)
                    record = lookup(net, registry)
                    dest.write_text(json.dumps(record), encoding="utf-8")
                else:
                    record = json.loads(dest.read_bytes())
                if (record["registry"] == registry and fresh(datetime.fromisoformat(record["checked"]), 24)
                        and ip_address(record["start"]) <= net.network_address
                        and net.broadcast_address <= ip_address(record["end"])):
                    result[net] = record
            except (OSError, ValueError, TypeError, KeyError) as exc:
                print(f"RDAP unavailable: {registry} {net} ({type(exc).__name__})", file=sys.stderr)
                if getattr(exc, "code", 0) == 429:
                    break

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(batch, pending))
    return result


def official_ranges(directory, targets):
    result = defaultdict(list)
    for label in ("goog", "cloud"):
        data = json.loads((directory / (label + ".json")).read_bytes())
        for entry in data["prefixes"]:
            source = ip_network(entry.get("ipv4Prefix") or entry["ipv6Prefix"])
            for net in targets.hits(source.version, *span(source)):
                result[net].append(label)
    return result


def facts(net, allocation, routes_seen, record, google):
    return {
        "cidr": str(net),
        "registries": sorted({r for _, _, r, _ in allocation}),
        "allocated": covered(net, [(a, b) for a, b, _, _ in allocation]),
        "allocations": sorted({r + ":" + ident for _, _, r, ident in allocation}),
        "rdap": record,
        "overlap": sorted(set(google)),
        **route_summary(net, routes_seen),
    }


def classify(row, spec):
    issues = []
    if not row["allocated"]:
        issues.append("allocation-gap")
    if not row["routed"]:
        issues.append("route-gap")
    if spec.get("exact_route") and not row["exact"]:
        issues.append("no-exact-route")
    origins = set(row["origins"])
    if spec.get("exact_route"):
        origins.update(row["observed"])
    if spec.get("asns") and origins - set(map(str, spec["asns"])):
        issues.append("unexpected-origin")
    if not spec.get("bulk"):
        rdap = row["rdap"]
        if not rdap:
            issues.append("missing-rdap")
        else:
            if spec.get("registrants") and not set(rdap["registrants"]).intersection(spec["registrants"]):
                issues.append("registrant-mismatch")
            if spec.get("names") and not any(fnmatchcase(rdap["name"], pat) for pat in spec["names"]):
                issues.append("registration-name-mismatch")
    return issues


def review_counts(results):
    # Count literal prefixes once. An upstream prefix may also occur in a
    # merged output, or be subsumed by a different prefix after aggregation.
    active, flagged, dedicated, components = set(), set(), set(), set()
    for name, group in results.items():
        if name.startswith("Proxy-source/"):
            components.update(group["review"])
            continue
        active.update(group["cidrs"])
        flagged.update(group["review"])
        if group["mode"] == "RDAP":
            dedicated.update(group["review"])
    return dict(active_distinct=len(active), active_review=len(flagged),
                rdap_review=len(dedicated), component_review=len(components),
                review_distinct=len(components | flagged))


def audit(groups, cache, offline):
    directory = cache / "bulk"
    bulk(directory, offline)
    targets = {net for _, nets in groups.values() for net in nets}
    direct = {net for spec, nets in groups.values() if not spec.get("bulk") for net in nets}
    if len(direct) > 1000:
        raise ValueError("Review RDAP query volume before contacting the registries")
    index = Overlaps(targets)
    allocations, asn_holders = registries(directory, index)
    rib = routes(directory, index)
    google = official_ranges(directory, index)
    records = registrations(cache / "rdap", direct, allocations, offline)
    networks = {str(n): facts(n, allocations[n], rib[n], records.get(n), google[n]) for n in sorted(targets, key=net_key)}
    # Opaque allocation IDs may be compared only within the same registry and
    # snapshot. A missing link can mean a lease, suballocation or another RIR.
    for row in networks.values():
        row["same_holder_origins"] = [a for a in row["origins"] if asn_holders.get(a) in row["allocations"]]
    origins = {a for row in networks.values() for a in row["origins"]}
    names = {}
    with (directory / "asn.txt").open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            num, _, desc = line.strip().partition(" ")
            if num in origins:
                names[num] = desc
    results = {}
    for name, (spec, nets) in groups.items():
        issues = {str(net): reasons for net in nets if (reasons := classify(networks[str(net)], spec))}
        results[name] = dict(count=len(nets), mode="bulk" if spec.get("bulk") else "RDAP",
                             note=spec.get("note"), review=issues, cidrs=list(map(str, nets)))
        print(f"{name}: {len(nets)} prefixes, {len(issues)} to review")
    return dict(summary=dict(distinct=len(networks), **review_counts(results),
                             rdap_required=len(direct), rdap_received=len(records)),
                snapshots={k: json.loads((directory / (k + ".meta")).read_bytes()) for k in URLS},
                groups=results, networks=networks, asns=names)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="verified rule output")
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--strict", action="store_true", help="fail for any advisory finding")
    args = parser.parse_args()
    verify_checksums(args.output)
    groups = inventory(args.output, business_policy())
    report = audit(groups, args.cache, args.offline)
    report["source"] = json.loads((args.output / "manifest.json").read_bytes())["source_commit"]
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(report["summary"])
    return review_status(report, groups, args.strict)


def review_status(report, groups, strict=False):
    # Keep network detail in the artifact. Do not duplicate component and
    # aggregate warnings in Actions or turn bulk route churn into a build gate.
    failed = False
    for name, group in report["groups"].items():
        spec = groups[name][0]
        blocking = {"missing-rdap", "registrant-mismatch", "registration-name-mismatch",
                    "no-exact-route"}
        if spec.get("asns") and "cidrs" in spec:
            blocking.update({"route-gap", "unexpected-origin", "allocation-gap"})
        for cidr, reasons in group["review"].items():
            if blocking.intersection(reasons):
                print(f"::error::{name} {cidr}: {', '.join(reasons)}")
                failed = True
    summary = report["summary"]
    if summary["review_distinct"]:
        print(f"::warning::Review {summary['active_review']} active prefixes "
              f"({summary['rdap_review']} dedicated), {summary['review_distinct']} including source components. "
              "See business-ips.json for details.")
    return int(failed or (strict and bool(summary["review_distinct"])))


if __name__ == "__main__":
    sys.exit(main())
