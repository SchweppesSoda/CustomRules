#!/usr/bin/env python3
"""Build deterministic CustomRules artifacts from reviewed sources."""

from __future__ import annotations

import argparse
import bisect
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "sources"
METACUBEX_SNAPSHOT_API_URL = "https://api.github.com/repos/MetaCubeX/meta-rules-dat/commits/meta"
RULE_RE = re.compile(
    r"^(DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD|DOMAIN-WILDCARD|IP-CIDR6?|IP-ASN|PROCESS-NAME|USER-AGENT|URL-REGEX),(.+)$"
)
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)*$"
)
DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX"}
IP_TYPES = {"IP-CIDR", "IP-CIDR6"}
ADDRESS_TYPES = IP_TYPES | {"IP-ASN"}
SPECIAL_SET = "Classical/Special"
NON_IP_TYPES = DOMAIN_TYPES | {
    "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "PROCESS-NAME", "USER-AGENT", "URL-REGEX",
}
AIRPORT_DOMAIN_SOURCE_NAMES = frozenset({"AirportServers", "AirportServersCTC"})
BEHAVIOR_TYPES = {
    "domain": DOMAIN_TYPES,
    "ipcidr": IP_TYPES,
}
SHARED_INFRASTRUCTURE = (
    "amazonaws.com",
    "akamaized.net",
    "appsflyersdk.com",
    "azureedge.net",
    "cloudfront.net",
    "cloudinary.com",
    "freshchat.com",
    "googleapis.com",
    "gstatic.com",
    "zendesk.com",
)
REGIONS = (
    "Global",
    "NorthAmerica",
    "Europe",
    "HongKongMacau",
    "Singapore",
    "JapanKorea",
    "MiddleEast",
    "Other",
)
REQUIRED_CRYPTO_IDS = {
    "binance", "okx", "bybit", "bitget", "mexc", "gate", "kucoin",
    "coinbase", "kraken", "crypto-com", "gemini", "htx", "bingx", "coinw",
    "whitebit", "bitfinex", "bitstamp", "bitmex", "deribit", "bitflyer",
    "coincheck", "upbit", "bithumb", "pionex", "metamask", "trust-wallet",
    "onekey", "safepal", "ledger", "trezor", "tangem", "rabby", "imtoken",
    "phantom", "exodus", "redotpay", "fiat24", "straitsx",
}
REQUIRED_BANKING_IDS = {
    "wise", "ifast-global-bank", "starryblu", "n26", "revolut",
    "airwallex", "worldfirst", "payoneer", "currenxie", "statrys", "aspire",
    "mercury", "brex",
}
CRYPTO_OUT_OF_SCOPE = {
    "1inch.io", "aave.com", "bitcoin.org", "bitcoincore.org", "coindesk.com",
    "coingecko.com", "coinmarketcap.com", "cryptocompare.com", "curve.fi",
    "ethereum.org", "opensea.io", "solana.com", "uniswap.org",
}
STOPPED_CRYPTO_SERVICES = {"bittrex.com", "ftx.com", "localbitcoins.com"}
BANKING_OUT_OF_SCOPE = {
    "binance.com", "bitcoin.org", "mastercard.com", "paypal.com", "stripe.com",
    "visa.com",
}


@dataclass(frozen=True, order=True)
class Rule:
    kind: str
    value: str

    @property
    def classical(self) -> str:
        return f"{self.kind},{self.value}"

    @property
    def domain_token(self) -> str:
        if self.kind == "DOMAIN":
            return self.value
        if self.kind == "DOMAIN-SUFFIX":
            return f"+.{self.value}"
        raise ValueError(f"Not a domain rule: {self.classical}")

    @property
    def ip_token(self) -> str:
        if self.kind in IP_TYPES:
            return self.value
        raise ValueError(f"Not an IP rule: {self.classical}")


@dataclass
class RuleSet:
    rules: list[Rule]
    behavior: str
    selection: dict[str, object] | None = None


class SourceRegistry:
    def __init__(self, journal: Path | None = None) -> None:
        self.items: dict[str, dict[str, str]] = {}
        self.journal = journal
        self.journal_items: dict[str, dict[str, str]] = {}
        if journal is not None and journal.exists():
            document = json.loads(journal.read_text(encoding="utf-8"))
            for item in document["sources"]:
                url = item["url"]
                if (not isinstance(url, str) or url in self.journal_items or
                        set(item) != {"url", "size", "sha256"}):
                    raise ValueError("Invalid source journal")
                self.journal_items[url] = {"sha256": item["sha256"], "size": item["size"]}

    def add(self, url: str, body: bytes) -> None:
        self.items[url] = {
            "sha256": hashlib.sha256(body).hexdigest(),
            "size": str(len(body)),
        }
        # Preserve each received input before a parser or later safety gate
        # can fail. This is separate from the final published SOURCES.json.
        if self.journal is not None:
            # The offline second build shares this run's snapshot. Retain all
            # prior successful responses even if its parser/compiler fails early.
            self.journal_items[url] = self.items[url]
            self.journal.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(prefix=".sources-", dir=self.journal.parent)
            try:
                with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                    snapshot = {"sources": [{"url": item, **self.journal_items[item]} for item in sorted(self.journal_items)]}
                    json.dump(snapshot, handle, sort_keys=True, indent=2)
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary, self.journal)
            finally:
                Path(temporary).unlink(missing_ok=True)

    def as_json(self) -> dict[str, object]:
        return {
            "sources": [
                {"url": url, **self.items[url]}
                for url in sorted(self.items)
            ]
        }


class Fetcher:
    def __init__(
        self, registry: SourceRegistry, cache_dir: Path | None = None, offline: bool = False,
        *, snapshot_token: str | None = None,
    ) -> None:
        self.registry = registry
        self.cache: dict[str, bytes] = {}
        self.cache_dir = cache_dir
        self.offline = offline
        self.snapshot_token = snapshot_token

    def bytes(self, url: str) -> bytes:
        if url not in self.cache:
            cached = self.cache_dir / hashlib.sha256(url.encode()).hexdigest() if self.cache_dir else None
            if cached and cached.is_file():
                body = cached.read_bytes()
            else:
                if self.offline:
                    raise RuntimeError(f"Source snapshot is missing: {url}")
                request = urllib.request.Request(url, headers={"User-Agent": "CustomRules-AutoBuild/1.0"})
                if self.snapshot_token and url == METACUBEX_SNAPSHOT_API_URL:
                    # urllib drops unredirected headers on every redirect.
                    request.add_unredirected_header("Authorization", f"Bearer {self.snapshot_token}")
                for attempt in range(3):
                    try:
                        with urllib.request.urlopen(request, timeout=45) as response:
                            body = response.read()
                        break
                    except OSError as exc:
                        if attempt == 2:
                            reason = type(exc).__name__
                            if isinstance(exc, urllib.error.HTTPError):
                                reason = f"HTTP {exc.code}"
                                if url == METACUBEX_SNAPSHOT_API_URL and exc.headers.get("X-RateLimit-Remaining") == "0":
                                    reason += ", GitHub rate limit exhausted"
                            raise RuntimeError(f"Failed to fetch approved upstream: {url} ({reason})") from None
                        time.sleep(attempt + 1)
                if cached and body.strip():
                    cached.parent.mkdir(parents=True, exist_ok=True)
                    cached.write_bytes(body)
            if not body.strip():
                raise RuntimeError(f"Upstream returned empty content: {url}")
            self.cache[url] = body
            self.registry.add(url, body)
        return self.cache[url]

    def text(self, url: str) -> str:
        return self.bytes(url).decode("utf-8-sig")


def load_toml(path: Path) -> dict[str, object]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def normalize_domain(raw: str) -> str:
    domain = raw.strip().rstrip(".").lower()
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid internationalized domain: {raw}") from exc
    if not DOMAIN_RE.fullmatch(domain):
        raise ValueError(f"Invalid domain: {raw}")
    return domain


def normalize_ip_network(raw: str) -> Rule:
    token = raw.strip()
    if token.startswith("IP-CIDR6:"):
        token = token.removeprefix("IP-CIDR6:")
    elif token.startswith("IP-CIDR:"):
        token = token.removeprefix("IP-CIDR:")
    try:
        network = ipaddress.ip_network(token, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IP network: {raw}") from exc
    kind = "IP-CIDR6" if network.version == 6 else "IP-CIDR"
    return Rule(kind, network.with_prefixlen)


def canonical_ip_networks(rules: list[Rule]) -> dict[int, tuple[str, ...]]:
    """Return the exact address space after lossless CIDR aggregation."""
    grouped: dict[int, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {
        4: [],
        6: [],
    }
    for rule in rules:
        if rule.kind not in IP_TYPES:
            raise ValueError(f"Not an IP rule: {rule.classical}")
        network = ipaddress.ip_network(rule.value)
        grouped[network.version].append(network)
    canonical: dict[int, tuple[str, ...]] = {}
    for version in (4, 6):
        canonical[version] = tuple(
            str(network)
            for network in ipaddress.collapse_addresses(grouped[version])
        )
    return canonical


def parse_catalog_domain(raw: str) -> Rule:
    prefix, separator, value = raw.partition(":")
    if not separator or prefix not in {"exact", "suffix"}:
        raise ValueError(f"Catalog domain must use exact: or suffix:: {raw}")
    return Rule("DOMAIN" if prefix == "exact" else "DOMAIN-SUFFIX", normalize_domain(value))


def parse_classical_yaml(path: Path, *, allow_empty: bool = False) -> list[Rule]:
    rules: list[Rule] = []
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    for raw in lines:
        line = raw.strip()
        if not line.startswith("- "):
            continue
        match = RULE_RE.fullmatch(line[2:].strip())
        if not match:
            raise ValueError(f"Unsupported rule in {path}: {line}")
        kind, value = match.groups()
        if kind in DOMAIN_TYPES:
            value = normalize_domain(value)
        else:
            value = value.strip()
        rules.append(Rule(kind, value))
    if not rules and not (allow_empty and "payload: []" in lines):
        raise ValueError(f"No rules found in {path}")
    return stable_unique(rules)


def validate_airport_domain_source(
    name: str, rules: list[Rule], *, stage: str = "source"
) -> None:
    """Keep the two airport DNS sources strictly domain-only.

    Other classical sources, including MyDirect, may legitimately contain
    IP-CIDR/IP-CIDR6 rules.  This check is deliberately keyed to the two
    AirportServers source names instead of changing the global parser.
    """

    if name not in AIRPORT_DOMAIN_SOURCE_NAMES:
        return
    if not rules:
        raise ValueError(f"{name}: {stage} domain inventory is empty")
    invalid = [rule.classical for rule in rules if rule.kind not in DOMAIN_TYPES]
    if invalid:
        preview = ", ".join(invalid[:3])
        raise ValueError(
            f"{name}: {stage} must contain only DOMAIN/DOMAIN-SUFFIX rules: {preview}"
        )


def parse_meta_list(body: str, url: str) -> list[Rule]:
    rules: list[Rule] = []
    for raw in body.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("+."):
            rules.append(Rule("DOMAIN-SUFFIX", normalize_domain(line[2:])))
        else:
            rules.append(Rule("DOMAIN", normalize_domain(line)))
    if not rules:
        raise RuntimeError(f"No supported domains found in {url}")
    return stable_unique(rules)


def parse_cidr_list(body: str, url: str) -> list[Rule]:
    rules: list[Rule] = []
    for raw in body.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("IP-CIDR,", "IP-CIDR6,")):
            parts = [part.strip() for part in line.split(",")]
            if len(parts) < 2 or any(option != "no-resolve" for option in parts[2:]):
                raise ValueError(f"Malformed IP rule in {url}: {line}")
            line = parts[1]
        rules.append(normalize_ip_network(line))
    if not rules:
        raise RuntimeError(f"No supported IP networks found in {url}")
    return stable_unique(rules)


class ChinaDomainIndex:
    """Index domain coverage and protected descendants without pairwise scans."""

    def __init__(self, rules: list[Rule]) -> None:
        self.exact = {r.value for r in rules if r.kind == "DOMAIN"}
        self.suffix = {r.value for r in rules if r.kind == "DOMAIN-SUFFIX"}
        self.reversed = sorted(".".join(reversed(v.split("."))) for v in self.exact | self.suffix)
        self.keywords = {r.value for r in rules if r.kind == "DOMAIN-KEYWORD"}
        self.wildcards = {r.value for r in rules if r.kind == "DOMAIN-WILDCARD"}

    def covers(self, rule: Rule) -> bool:
        labels = rule.value.split(".")
        return ((rule.kind == "DOMAIN" and rule.value in self.exact) or
                any(".".join(labels[i:]) in self.suffix for i in range(len(labels))))

    def overlaps(self, rule: Rule) -> bool:
        if self.covers(rule):
            return True
        if rule.kind == "DOMAIN-SUFFIX":
            key = ".".join(reversed(rule.value.split(".")))
            if rule.value in self.exact:
                return True
            position = bisect.bisect_left(self.reversed, key + ".")
            if position < len(self.reversed) and self.reversed[position].startswith(key + "."):
                return True
        if any(keyword in rule.value for keyword in self.keywords):
            return True
        for pattern in self.wildcards:
            if fnmatch.fnmatchcase(rule.value, pattern):
                return True
            if rule.kind == "DOMAIN-SUFFIX":
                # A possible wildcard child must end in the literal '.suffix'.
                # Cutting at each glob state allows an arbitrary leading child
                # without discarding fixed fragments such as '-datadoghq.com'.
                if any(fnmatch.fnmatchcase("." + rule.value, pattern[i:]) for i in range(len(pattern))):
                    return True
        return False


def china_source_contract(config: dict[str, object]) -> list[tuple[str, str]]:
    inputs = [("base", "cn")]
    for role, key in (("candidate", "candidates"), ("overseas", "overseas"), ("ads", "ads")):
        names = config[key]
        if (not isinstance(names, list) or not names or len(set(names)) != len(names)
                or any(not isinstance(n, str) or not re.fullmatch(r"[a-z0-9@!_-]+", n) for n in names)):
            raise ValueError(f"Invalid China {role} source inventory")
        inputs.extend((role, name) for name in names)
    return inputs


def fetch_china_inputs(config: dict[str, object], fetcher: Fetcher) -> dict[str, object]:
    api = config["snapshot_api_url"]
    if api != METACUBEX_SNAPSHOT_API_URL:
        raise ValueError("China inputs require the reviewed MetaCubeX snapshot API")
    response = fetcher.bytes(api).decode("utf-8")
    commit = json.loads(response).get("sha")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Invalid China source snapshot")
    sources = []
    for role, name in china_source_contract(config):
        url = f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/{commit}/geo/geosite/{name}.list"
        body = fetcher.bytes(url)
        parse_meta_list(body.decode("utf-8-sig"), url)  # Required guards fail closed.
        sources.append(dict(role=role, name=name, url=url, sha256=hashlib.sha256(body).hexdigest(),
                            text=body.decode("utf-8")))
    return dict(schema=1, snapshot_api_url=api, snapshot_commit=commit,
                snapshot_response=response, sources=sources)


def select_china_supplement(base: list[Rule], candidates: list[Rule], guards: list[Rule],
                            protections: list[Rule], policy: dict[str, object]) -> tuple[list[Rule], list[dict[str, str]]]:
    """Add uncovered reviewed candidates; never subtract from upstream CN."""
    coverage = ChinaDomainIndex(base)
    checks = [("explicit-exclusion", ChinaDomainIndex([
        Rule("DOMAIN-SUFFIX", normalize_domain(v)) for v in policy["excluded_suffixes"]])),
        ("overseas-or-ads", ChinaDomainIndex(guards)),
        ("existing-special-policy", ChinaDomainIndex(protections))]
    selected, excluded = [], []
    for rule in stable_unique(candidates):
        if coverage.covers(rule):
            continue
        reason = next((reason for reason, index in checks if index.overlaps(rule)), None)
        if reason:
            excluded.append(dict(rule=rule.classical, reason=reason))
        else:
            selected.append(rule)
    return stable_unique(selected), excluded


def apply_china_supplement(sets: dict[str, RuleSet], upstream: dict[str, object], evidence: dict[str, object]) -> None:
    policy_path = SOURCES / "policies" / "china-supplement.toml"
    policy = load_toml(policy_path)
    groups = {role: [] for role in ("base", "candidate", "overseas", "ads")}
    for item in evidence["sources"]:
        groups[item["role"]].extend(parse_meta_list(item["text"].lstrip("\ufeff"), item["url"]))
    base = compact_domains(groups["base"])
    if sets["China"].rules != base:
        raise RuntimeError("China base differs from immutable source snapshot")
    protections = [rule for name in policy["protected_sets"] for rule in sets[name].rules]
    selected, excluded = select_china_supplement(base, groups["candidate"],
        [*groups["overseas"], *groups["ads"]], protections, policy)
    rules = compact_domains([*base, *selected])
    evidence = dict(evidence, policy_sha256=hashlib.sha256(policy_path.read_bytes()).hexdigest(),
                    selected=[r.classical for r in selected], excluded=excluded)
    sets["China"] = RuleSet(rules, "domain", evidence)
    # Reapply direct inheritance, preserving the consumer's non-domain conditions.
    for name, config in upstream["sets"].items():
        if "China" in config.get("include_sets", []):
            if config.get("include_sets") != ["China"] or not config.get("non_domain_only"):
                raise ValueError(f"Unexpected China inheritance contract: {name}")
            sets[name].rules = stable_unique([*rules, *[r for r in sets[name].rules if r.kind not in DOMAIN_TYPES]])


def subtract_ip_rules(primary: list[Rule], excluded: list[Rule]) -> list[Rule]:
    """Subtract exact address ranges without enumerating addresses (including IPv6)."""
    left, right = canonical_ip_networks(primary), canonical_ip_networks(excluded)
    result: list[Rule] = []
    for version in (4, 6):
        address = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        ranges = [(int(n.network_address), int(n.broadcast_address))
                  for token in right[version] for n in [ipaddress.ip_network(token)]]
        ends = [end for _, end in ranges]
        for token in left[version]:
            network = ipaddress.ip_network(token)
            start, end = int(network.network_address), int(network.broadcast_address)
            index = bisect.bisect_left(ends, start)
            while index < len(ranges) and ranges[index][0] <= end:
                low, high = ranges[index]
                if low > start:
                    result.extend(normalize_ip_network(str(n)) for n in
                                  ipaddress.summarize_address_range(address(start), address(low - 1)))
                start = max(start, high + 1)
                if start > end:
                    break
                index += 1
            if start <= end:
                result.extend(normalize_ip_network(str(n)) for n in
                              ipaddress.summarize_address_range(address(start), address(end)))
    return stable_unique(result)


def select_ip_union(primary: list[Rule], excluded: list[Rule], supplement: list[Rule]) -> list[Rule]:
    # Compatibility rules are added AFTER exclusion: existing coverage must survive.
    selected = canonical_ip_networks([*subtract_ip_rules(primary, excluded), *supplement])
    rules = stable_unique([normalize_ip_network(token) for version in (4, 6)
                           for token in selected[version]])
    if not rules:
        raise ValueError("IP selection has no rules")
    return rules


def build_ip_union(config: dict[str, object], fetcher: Fetcher) -> RuleSet:
    """Fetch the reviewed primary and exclusion lists from one immutable commit."""
    if config.get("behavior") != "ipcidr" or any(
        config.get(key) for key in ("include_sets", "merge_manual", "non_domain_only")
    ):
        raise ValueError("CIDR union must be an independent ipcidr set")
    api = str(config.get("snapshot_api_url", ""))
    match = re.fullmatch(r"https://api\.github\.com/repos/([^/]+/[^/]+)/commits/([^/]+)", api)
    if not match:
        raise ValueError("CIDR union requires a GitHub commit snapshot URL")
    repo, ref = match.groups()
    prefix = f"https://raw.githubusercontent.com/{repo}/{ref}/"
    groups = {role: config.get(key) for role, key in
              (("primary", "urls"), ("excluded", "exclude_urls"), ("supplement", "supplement_urls"))}
    for role, urls in groups.items():
        if not isinstance(urls, list) or not urls or any(not isinstance(url, str) for url in urls):
            raise ValueError(f"CIDR union requires nonempty {role} URLs")
        if role != "supplement" and any(not url.startswith(prefix) for url in urls):
            raise ValueError("Primary/excluded URLs must share the configured snapshot")
    snapshot_response = fetcher.bytes(api).decode("utf-8")
    sha = json.loads(snapshot_response).get("sha", "")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Invalid CIDR source commit")
    selected_inputs: dict[str, list[Rule]] = {}
    evidence: list[dict[str, str]] = []
    for role, urls in groups.items():
        rules: list[Rule] = []
        for source_url in urls:
            url = (source_url.replace(prefix, f"https://raw.githubusercontent.com/{repo}/{sha}/", 1)
                   if role != "supplement" else source_url)
            body = fetcher.bytes(url)
            text = body.decode("utf-8-sig")
            rules.extend(parse_cidr_list(text, url))
            evidence.append({"role": role, "source_url": source_url, "url": url,
                             "sha256": hashlib.sha256(body).hexdigest(),
                             "text": body.decode("utf-8")})
        selected_inputs[role] = rules
    rules = select_ip_union(**selected_inputs)
    return RuleSet(rules, "ipcidr", {"schema": 1, "snapshot_api_url": api,
                   "snapshot_commit": sha, "snapshot_response": snapshot_response, "sources": evidence})


def parse_classical_list(
    body: str,
    url: str,
    behavior: str,
    keyword_suffixes: set[str],
) -> tuple[list[Rule], list[str]]:
    selected: list[Rule] = []
    unsupported: list[str] = []
    allowed = BEHAVIOR_TYPES[behavior]
    for line_number, raw in enumerate(body.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [part.strip() for part in line.split(",")]
        kind = parts[0]
        if kind == "DOMAIN-KEYWORD" and len(parts) >= 2:
            value = parts[1]
            if value in keyword_suffixes:
                mapped = Rule("DOMAIN-SUFFIX", normalize_domain(value))
                if mapped.kind in allowed:
                    selected.append(mapped)
                continue
        if kind in DOMAIN_TYPES and len(parts) >= 2:
            if len(parts) > 2:
                unsupported.append(f"{url}:{line_number}:{line}")
                continue
            rule = Rule(kind, normalize_domain(parts[1]))
        elif kind in IP_TYPES and len(parts) >= 2:
            if any(option != "no-resolve" for option in parts[2:]):
                unsupported.append(f"{url}:{line_number}:{line}")
                continue
            rule = normalize_ip_network(parts[1])
        else:
            unsupported.append(f"{url}:{line_number}:{line}")
            continue
        if rule.kind in allowed:
            selected.append(rule)
    if not selected:
        raise RuntimeError(f"No {behavior} rules found in {url}")
    return stable_unique(selected), unsupported


def parse_v2fly_component(
    component: str,
    base_url: str,
    fetcher: Fetcher,
    stack: tuple[str, ...] = (),
) -> list[Rule]:
    if component in stack:
        raise RuntimeError(f"V2Fly include cycle: {' -> '.join((*stack, component))}")
    url = f"{base_url.rstrip('/')}/{component}"
    rules: list[Rule] = []
    for raw in fetcher.text(url).splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        token = line.split()[0]
        if token.startswith("include:"):
            rules.extend(
                parse_v2fly_component(
                    token.removeprefix("include:"),
                    base_url,
                    fetcher,
                    (*stack, component),
                )
            )
            continue
        if token.startswith(("keyword:", "regexp:")):
            raise RuntimeError(f"Unsupported broad V2Fly token in {url}: {token}")
        if token.startswith("full:"):
            rules.append(Rule("DOMAIN", normalize_domain(token.removeprefix("full:"))))
        else:
            rules.append(Rule("DOMAIN-SUFFIX", normalize_domain(token.removeprefix("domain:"))))
    if not rules:
        raise RuntimeError(f"No supported domains found in {url}")
    return stable_unique(rules)


def allowed_special_member(rule: Rule) -> bool:
    """Special is evaluated early as DIRECT. Only the reviewed shared network may match by address."""
    return rule.kind in NON_IP_TYPES or (
        rule.kind == "IP-CIDR" and rule.value in {"100.64.0.0/10", "100.64.0.0/10,no-resolve"}
    )


def build_upstream_set(
    name: str,
    config: dict[str, object],
    v2fly_base: str,
    fetcher: Fetcher,
) -> tuple[RuleSet, list[str]]:
    behavior = str(config.get("behavior", ""))
    if behavior not in {*BEHAVIOR_TYPES, "classical"}:
        raise ValueError(f"{name}: upstream behavior must be domain, ipcidr or classical")
    parser = str(config.get("parser", ""))
    if parser == "cidr-union-excluding":
        return build_ip_union(config, fetcher), []
    rules: list[Rule] = []
    unsupported: list[str] = []
    if parser == "v2fly-component":
        if behavior != "domain":
            raise ValueError(f"{name}: V2Fly components only support domain behavior")
        components = [str(value) for value in config.get("components", [])]
        if not components:
            raise ValueError(f"{name}: V2Fly component list is empty")
        for component in components:
            rules.extend(parse_v2fly_component(component, v2fly_base, fetcher))
    else:
        urls = [str(value) for value in config.get("urls", [])]
        if not urls:
            raise ValueError(f"{name}: upstream URL list is empty")
        keyword_suffixes = {
            str(value) for value in config.get("keyword_suffixes", [])
        }
        for url in urls:
            body = fetcher.text(url)
            if parser == "meta-list":
                if behavior != "domain":
                    raise ValueError(f"{name}: meta-list only supports domain behavior")
                rules.extend(parse_meta_list(body, url))
            elif parser == "wildcard-domain-list":
                if behavior != "domain":
                    raise ValueError(f"{name}: wildcard-domain-list only supports domain behavior")
                rules.extend(parse_wildcard_domain_list(body, url))
            elif parser == "cidr-list":
                if behavior != "ipcidr":
                    raise ValueError(f"{name}: cidr-list only supports ipcidr behavior")
                rules.extend(parse_cidr_list(body, url))
            elif parser in {"classical-list", "classical-yaml"}:
                if parser == "classical-yaml":
                    body = "\n".join(line.strip()[2:].strip().strip("\"'") for line in body.splitlines() if line.strip().startswith("- "))
                if behavior == "classical":
                    parsed, ignored = parse_full_classical_list(body, url), []
                else:
                    parsed, ignored = parse_classical_list(body, url, behavior, keyword_suffixes)
                rules.extend(parsed)
                unsupported.extend(ignored)
            else:
                raise ValueError(f"{name}: unsupported upstream parser: {parser}")
    rules = stable_unique(rules)
    if name == SPECIAL_SET:
        # Preserve the upstream order and report excluded members for review.
        unsupported.extend(f"{name}:unreviewed-address:{rule.classical}"
                           for rule in rules if not allowed_special_member(rule))
        rules = [rule for rule in rules if allowed_special_member(rule)]
    if config.get("non_domain_only"):
        rules = [rule for rule in rules if rule.kind not in DOMAIN_TYPES]
    if behavior == "domain" and parser != "wildcard-domain-list":
        rules = compact_domains(rules)
    allowed = BEHAVIOR_TYPES.get(behavior)
    invalid = [rule.classical for rule in rules if allowed is not None and rule.kind not in allowed]
    if invalid:
        raise ValueError(f"{name}: {behavior} set contains invalid rules: {invalid[:3]}")
    if not rules and not config.get("include_sets"):
        raise RuntimeError(f"{name}: upstream set is empty")
    return RuleSet(rules, behavior), unsupported


def parse_full_classical_list(body: str, url: str) -> list[Rule]:
    """Preserve classical match types and options; unknown syntax fails closed."""
    result: list[Rule] = []
    for number, raw in enumerate(body.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        match = RULE_RE.fullmatch(line)
        if not match:
            raise ValueError(f"Unsupported classical syntax: {url}:{number}")
        kind, value = match.groups()
        if kind in DOMAIN_TYPES:
            value = normalize_domain(value)
        elif kind in IP_TYPES:
            parts = value.split(',')
            if any(option != 'no-resolve' for option in parts[1:]):
                raise ValueError(f"Unsupported IP option: {url}:{number}")
            value = normalize_ip_network(parts[0]).value + (',no-resolve' if len(parts) > 1 else '')
        result.append(Rule(kind, value))
    if not result:
        raise ValueError(f"Empty classical source: {url}")
    return stable_unique(result)


def parse_wildcard_domain_list(body: str, url: str) -> list[Rule]:
    """HaGeZi wildcard entries cover the root AND all subdomains."""
    result: list[Rule] = []
    for number, raw in enumerate(body.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if not line.startswith('*.'):
            raise ValueError(f"Unsupported wildcard-domain syntax: {url}:{number}")
        domain = normalize_domain(line[2:])
        if '.' not in domain:
            raise ValueError(f"Top-level wildcard is forbidden: {url}:{number}")
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            pass
        else:
            raise ValueError(f"IP in wildcard-domain source: {url}:{number}")
        result.append(Rule('DOMAIN-SUFFIX', domain))
    if not result:
        raise ValueError(f"Empty wildcard-domain source: {url}")
    return stable_unique(result)


def adblock_lite_protections(policy: dict[str, object], httpdns: list[Rule]) -> list[Rule]:
    # HTTPDNS retains its own policy; protect exact/suffix match spaces alike.
    return stable_unique([
        *httpdns,
        *(Rule('DOMAIN-SUFFIX', normalize_domain(value)) for value in policy['protected_suffixes']),
    ])


def select_adblock_lite(rules: list[Rule], protected: list[Rule]) -> tuple[list[Rule], list[str]]:
    if any(rule.kind not in DOMAIN_TYPES for rule in [*rules, *protected]):
        raise ValueError("AdBlockLite and its protections must be domain-only")
    selected: list[Rule] = []
    excluded: list[str] = []
    for rule in rules:
        overlaps = [item.classical for item in protected if rules_overlap(rule, item)]
        if overlaps:
            excluded.append(f"{rule.classical} # protects: {'; '.join(overlaps)}")
        else:
            selected.append(rule)
    if not selected:
        raise ValueError("AdBlockLite has no rules after compatibility exclusions")
    return compact_domains(selected), sorted(excluded)


def stable_unique(rules: list[Rule]) -> list[Rule]:
    return list(dict.fromkeys(rules))


def add_policy_aggregates(
    sets: dict[str, RuleSet], config: dict[str, object]
) -> dict[str, dict[str, object]]:
    """Union reviewed members without projecting away any rule semantics.

    Aggregate membership is explicit and only references independent source
    sets. Existing public service artifacts remain available during migration.
    Validate the entire contract before adding anything to the caller's sets.
    """
    if config.get("schema") != 1:
        raise ValueError("Policy aggregate schema must be 1")
    staged: dict[str, RuleSet] = {}
    metadata: dict[str, dict[str, object]] = {}
    for name, spec in config.get("aggregates", {}).items():
        if not re.fullmatch(r"Policy/(?:Classical/)?[A-Za-z][A-Za-z0-9]*", name):
            raise ValueError(f"Invalid policy aggregate name: {name}")
        if name in sets:
            raise ValueError(f"Policy aggregate collides with source: {name}")
        members = spec.get("members")
        policy = spec.get("policy")
        if (not isinstance(policy, str) or not policy.strip()
                or not isinstance(members, list) or len(members) < 2
                or not all(isinstance(member, str) for member in members)
                or len(set(members)) != len(members)):
            raise ValueError(f"{name}: policy and unique source members are required")
        if any(member not in sets or member.startswith("Policy/") for member in members):
            raise ValueError(f"{name}: member must be an existing independent source")
        if any(not sets[member].rules for member in members):
            raise ValueError(f"{name}: empty source member")
        rules = stable_unique([rule for member in members for rule in sets[member].rules])
        kinds = {rule.kind for rule in rules}
        behavior = ("domain" if kinds <= DOMAIN_TYPES else "ipcidr"
                    if kinds <= IP_TYPES and all(sets[m].behavior == "ipcidr" for m in members)
                    else "classical")
        staged[name] = RuleSet(rules, behavior)
        metadata[name] = {"policy": policy, "members": members}
    sets.update(staged)
    return metadata


def rule_partition_sources(config: dict[str, object]) -> list[str]:
    if config.get("schema") != 1 or config.get("clients") != ["Egern"]:
        raise ValueError("Rule partitions require schema 1 and the Egern client contract")
    sources = config.get("sources")
    if (not isinstance(sources, list)
            or not all(isinstance(name, str) and re.fullmatch(
                r"(?:Policy/)?Classical/[A-Za-z][A-Za-z0-9+]*", name) for name in sources)
            or len(set(sources)) != len(sources)):
        raise ValueError("Rule partitions require unique classical source names")
    return sources


def split_address_rules(rules: list[Rule]) -> tuple[list[Rule], list[Rule]]:
    """Stable literal partition; unknown/compound types must never enter NonIP.

    RULE_RE also rejects unsupported upstream syntax before this stage. This
    explicit allowlist guards newly supported parser types and direct callers:
    extending the parser alone cannot silently classify a new address rule.
    """
    non_ip: list[Rule] = []
    address: list[Rule] = []
    for rule in stable_unique(rules):
        if rule.kind in ADDRESS_TYPES:
            address.append(rule)
        elif rule.kind in NON_IP_TYPES:
            non_ip.append(rule)
        else:
            raise ValueError(f"Unsupported rule partition type: {rule.kind}")
    return non_ip, address


def add_rule_partitions(
    sets: dict[str, RuleSet], config: dict[str, object]
) -> dict[str, dict[str, object]]:
    """Add both sides after source selection/aggregation, preserving full sets."""
    staged: dict[str, RuleSet] = {}
    metadata: dict[str, dict[str, object]] = {}
    for source in rule_partition_sources(config):
        if source not in sets or not sets[source].rules:
            raise ValueError(f"Rule partition requires a nonempty built source: {source}")
        non_ip, address = split_address_rules(sets[source].rules)
        for prefix, part, rules in (("NonIP", "non_ip", non_ip),
                                    ("Address", "address", address)):
            name = f"{prefix}/{source}"
            if name in sets:
                raise ValueError(f"Rule partition collides with source: {name}")
            # Classical syntax preserves flags and options verbatim. Even a
            # CIDR-only side must not implicitly gain no-resolve via ipcidr.
            staged[name] = RuleSet(rules, "classical")
            metadata[name] = {"source": source, "part": part, "clients": config["clients"]}
    sets.update(staged)
    return metadata


def merge_rule_sets(name: str, manual: RuleSet, upstream: RuleSet) -> RuleSet:
    if manual.behavior != "classical":
        raise ValueError(f"{name}: merge source must be a manual classical set")
    invalid = [
        rule.classical
        for rule in manual.rules
        if rule.kind not in BEHAVIOR_TYPES[upstream.behavior]
    ]
    if invalid:
        raise ValueError(
            f"{name}: manual rules are incompatible with {upstream.behavior}: "
            f"{invalid[:3]}"
        )
    # Keep the literal normalized union. Do not compact exact rules beneath a
    # suffix: merge_manual promises source-level union semantics to reviewers.
    return RuleSet(stable_unique([*manual.rules, *upstream.rules]), upstream.behavior)


def compact_domains(rules: list[Rule]) -> list[Rule]:
    non_domains = [rule for rule in rules if rule.kind not in DOMAIN_TYPES]
    exact = {rule.value for rule in rules if rule.kind == "DOMAIN"}
    suffixes = {rule.value for rule in rules if rule.kind == "DOMAIN-SUFFIX"}

    def covered_by(domain: str, candidates: set[str]) -> bool:
        labels = domain.split(".")
        return any(".".join(labels[index:]) in candidates for index in range(len(labels)))

    kept_suffixes: set[str] = set()
    for domain in sorted(suffixes, key=lambda value: (value.count("."), value)):
        if not covered_by(domain, kept_suffixes):
            kept_suffixes.add(domain)
    exact = {
        domain
        for domain in exact
        if not covered_by(domain, kept_suffixes)
    }
    domain_rules = [Rule("DOMAIN", value) for value in sorted(exact)]
    domain_rules.extend(Rule("DOMAIN-SUFFIX", value) for value in sorted(kept_suffixes))
    return sorted(non_domains) + domain_rules


def is_shared_infrastructure_suffix(rule: Rule) -> bool:
    return rule.kind == "DOMAIN-SUFFIX" and any(
        rule.value == item or rule.value.endswith(f".{item}")
        for item in SHARED_INFRASTRUCTURE
    )


def validate_no_shared_suffix(name: str, rules: list[Rule]) -> None:
    for rule in rules:
        if is_shared_infrastructure_suffix(rule):
            raise ValueError(f"{name}: shared infrastructure suffix is forbidden: {rule.value}")


def render_classical_yaml(name: str, rules: list[Rule]) -> str:
    validate_airport_domain_source(name, rules, stage="render")
    lines = [
        "# AUTO-GENERATED. DO NOT EDIT.",
        f"# Rule set: {name}",
        "payload:" if rules else "payload: []",
    ]
    lines.extend(f"  - {rule.classical}" for rule in rules)
    return "\n".join(lines) + "\n"


def render_domain_yaml(name: str, rules: list[Rule]) -> str:
    if any(rule.kind not in DOMAIN_TYPES for rule in rules):
        raise ValueError(f"{name}: domain YAML cannot contain non-domain rules")
    lines = [
        "# AUTO-GENERATED. DO NOT EDIT.",
        f"# Rule set: {name}",
        *adblock_lite_notices(name),
        "payload:",
    ]
    lines.extend(f"  - {rule.domain_token}" for rule in rules)
    return "\n".join(lines) + "\n"


def render_ipcidr_yaml(name: str, rules: list[Rule]) -> str:
    if any(rule.kind not in IP_TYPES for rule in rules):
        raise ValueError(f"{name}: ipcidr YAML cannot contain non-IP rules")
    lines = [
        "# AUTO-GENERATED. DO NOT EDIT.",
        f"# Rule set: {name}",
        "payload:",
    ]
    lines.extend(f"  - {rule.ip_token}" for rule in rules)
    return "\n".join(lines) + "\n"


def render_list(name: str, rules: list[Rule], behavior: str = "classical") -> str:
    validate_airport_domain_source(name, rules, stage="render")
    lines = [
        "# AUTO-GENERATED. DO NOT EDIT.",
        f"# Rule set: {name}",
        *adblock_lite_notices(name),
    ]
    if behavior == "ipcidr":
        lines.extend(f"{rule.classical},no-resolve" for rule in rules)
    else:
        lines.extend(rule.classical for rule in rules)
    return "\n".join(lines) + "\n"


def adblock_lite_notices(name: str) -> list[str]:
    if name != 'AdBlockLite':
        return []
    return [
        "# Derived from HaGeZi Multi Light: https://github.com/hagezi/dns-blocklists",
        "# Modified by CustomRules: HTTPDNS/shared-service exclusions and format conversion.",
        "# License: GPL-3.0; see reports/AdBlockLite-LICENSE.txt on auto-build.",
        "# Original source and notices: reports/AdBlockLite-Upstream.txt on auto-build.",
    ]


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_catalog(
    path: Path,
    base_url: str,
    fetcher: Fetcher,
    allowed_kinds: set[str],
    allowed_regions: set[str] | None = None,
    required_entity_ids: set[str] | None = None,
) -> tuple[list[Rule], dict[str, list[Rule]], list[dict[str, object]]]:
    document = load_toml(path)
    entities = document.get("entities", [])
    if not isinstance(entities, list) or not entities:
        raise ValueError(f"No entities in {path}")
    all_rules: list[Rule] = []
    regional: dict[str, list[Rule]] = {region: [] for region in REGIONS} if allowed_regions else {}
    entity_report: list[dict[str, object]] = []
    seen_ids: set[str] = set()
    seen_banking_rules: dict[Rule, str] = {}
    for raw_entity in entities:
        entity = dict(raw_entity)
        entity_id = str(entity["id"])
        if entity_id in seen_ids:
            raise ValueError(f"Duplicate entity id in {path}: {entity_id}")
        seen_ids.add(entity_id)
        kind = str(entity["kind"])
        if kind not in allowed_kinds:
            raise ValueError(f"Unsupported entity kind for {entity_id}: {kind}")
        region = str(entity.get("region", ""))
        if allowed_regions is not None and region not in allowed_regions:
            raise ValueError(f"Unsupported region for {entity_id}: {region}")
        rules = [parse_catalog_domain(value) for value in entity.get("domains", [])]
        for component in entity.get("upstream_components", []):
            upstream_rules = parse_v2fly_component(str(component), base_url, fetcher)
            rules.extend(rule for rule in upstream_rules if not is_shared_infrastructure_suffix(rule))
        rules = compact_domains(stable_unique(rules))
        if entity.get("required", False) and not rules:
            raise ValueError(f"Required entity lost all domains: {entity_id}")
        if not rules:
            raise ValueError(f"Entity has no domains: {entity_id}")
        if allowed_regions is not None:
            for rule in rules:
                previous = seen_banking_rules.get(rule)
                if previous and previous != region:
                    raise ValueError(
                        f"Banking rule occurs in multiple regions: {rule.classical} ({previous}, {region})"
                    )
                seen_banking_rules[rule] = region
            regional[region].extend(rules)
        all_rules.extend(rules)
        entity_report.append(
            {
                "id": entity_id,
                "name": entity["name"],
                "kind": kind,
                "region": region or None,
                "required": bool(entity.get("required", False)),
                "rule_count": len(rules),
            }
        )
    if required_entity_ids:
        missing = sorted(required_entity_ids - seen_ids)
        if missing:
            raise ValueError(f"Required entities missing from {path}: {', '.join(missing)}")
    return compact_domains(stable_unique(all_rules)), {
        key: compact_domains(stable_unique(value)) for key, value in regional.items()
    }, entity_report


def parse_list_rules(path: Path, behavior: str = "classical") -> list[Rule]:
    rules: list[Rule] = []
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if behavior == "ipcidr":
            parts = [part.strip() for part in line.split(",")]
            if len(parts) not in {2, 3} or parts[0] not in IP_TYPES:
                raise ValueError(f"Unsupported generated IP list rule in {path}: {line}")
            if len(parts) == 3 and parts[2] != "no-resolve":
                raise ValueError(f"Unsupported generated IP option in {path}: {line}")
            rules.append(normalize_ip_network(parts[1]))
            continue
        match = RULE_RE.fullmatch(line)
        if not match:
            raise ValueError(f"Unsupported generated list rule in {path}: {line}")
        rules.append(Rule(*match.groups()))
    return rules


def validate_forbidden_domains(name: str, rules: list[Rule], forbidden: set[str]) -> None:
    for rule in rules:
        if any(
            rule.value == domain or rule.value.endswith(f".{domain}")
            for domain in forbidden
        ):
            raise ValueError(f"{name}: forbidden out-of-scope domain: {rule.value}")


def rules_overlap(left: Rule, right: Rule) -> bool:
    if left == right:
        return True
    if left.kind == "DOMAIN-SUFFIX":
        if right.value == left.value or right.value.endswith(f".{left.value}"):
            return True
    if right.kind == "DOMAIN-SUFFIX":
        if left.value == right.value or left.value.endswith(f".{right.value}"):
            return True
    return False


def validate_region_exclusivity(regions: dict[str, list[Rule]]) -> None:
    names = list(REGIONS)
    for index, left_name in enumerate(names):
        if not regions[left_name]:
            raise ValueError(f"Banking region is empty: {left_name}")
        for right_name in names[index + 1:]:
            for left in regions[left_name]:
                for right in regions[right_name]:
                    if rules_overlap(left, right):
                        raise ValueError(
                            "Banking regions overlap: "
                            f"{left_name}:{left.classical} and {right_name}:{right.classical}"
                        )


def report_baseline_changes(output: Path, baseline: Path | None) -> dict[str, object]:
    """Report size changes without treating percentages as data validity checks."""
    if baseline is not None and not (baseline / "Surge").is_dir():
        raise ValueError("Explicit baseline has no Surge rule inventory")
    manifest_path = output / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    current_files = {p.relative_to(output).as_posix(): p for p in (output / "Surge").rglob("*.list")}
    previous_files = ({p.relative_to(baseline).as_posix(): p for p in (baseline / "Surge").rglob("*.list")}
                      if baseline is not None else {})
    records: dict[str, object] = {}
    summary = [
        "# Rule changes", "",
        "Percentages are advisory. Source, semantic, compiler and consistency checks remain mandatory.", "",
        "Coverage below only checks DOMAIN/DOMAIN-SUFFIX removals against current suffix rules;",
        "it does not establish IP, wildcard, process or cross-set routing equivalence.", "",
        "| Set | Previous | Current | Added | Removed | Removed covered by suffix | Shrink | Change | Notice |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for relative in sorted(current_files.keys() | previous_files.keys()):
        current, previous = current_files.get(relative), previous_files.get(relative)
        old = set(parse_list_rules(previous)) if previous else set()
        new = set(parse_list_rules(current)) if current else set()
        name = relative.removeprefix("Surge/").removesuffix(".list")
        if current:
            info = manifest.get("sets", {}).get(name, {})
            if not new and "partition" not in info:
                raise ValueError(f"{name}: non-partition output is empty")
            validate_airport_domain_source(name, list(new), stage="publication")
        added, removed = new - old, old - new
        reduction = max(0, len(old) - len(new)) / len(old) if old else None
        change = len(added | removed) / len(old) if old else None
        notices = []
        if reduction is not None and reduction > 0.05:
            notices.append(f"shrank by {reduction:.1%}")
        if change is not None and change > 0.20:
            notices.append(f"changed by {change:.1%}")
        suffixes = {r.value for r in new if r.kind == "DOMAIN-SUFFIX"}
        covered = {}
        for rule in sorted(removed):
            if rule.kind not in DOMAIN_TYPES:
                continue
            labels = rule.value.split(".")
            parent = next((".".join(labels[i:]) for i in range(len(labels))
                           if ".".join(labels[i:]) in suffixes), None)
            if parent is not None:
                covered[rule.classical] = f"DOMAIN-SUFFIX,{parent}"
        records[name] = {
            "status": "added-set" if previous is None else "removed-set" if current is None else "existing",
            "old_count": len(old), "new_count": len(new),
            "added": [r.classical for r in sorted(added)],
            "removed": [r.classical for r in sorted(removed)],
            "removed_covered_by_suffix": covered,
            "shrink_ratio": reduction, "change_ratio": change, "notices": notices,
        }
        if added or removed:
            shrink_text = f"{reduction:.1%}" if reduction is not None else "n/a"
            change_text = f"{change:.1%}" if change is not None else "n/a"
            summary.append(f"| {name} | {len(old)} | {len(new)} | {len(added)} | {len(removed)} | "
                           f"{len(covered)} | {shrink_text} | {change_text} | {'; '.join(notices) or '-'} |")
        if notices:
            message = f"{relative}: {'; '.join(notices)}; +{len(added)}/-{len(removed)}. See reports/Rule-Changes.json."
            if os.environ.get("GITHUB_ACTIONS") == "true":
                message = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
                print(f"::warning title=Rule change notice::{message}")
            else:
                print(f"WARNING: {message}")
    report = {"schema": 1, "baseline_available": baseline is not None,
              "warning_thresholds": {"shrink_ratio": 0.05, "change_ratio": 0.20}, "sets": records}
    write_text(output / "reports/Rule-Changes.json", json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    write_text(output / "reports/Rule-Changes.md", "\n".join(summary) + "\n")
    return report


def compile_mrs(mihomo: Path, source: Path, target: Path, behavior: str) -> None:
    if behavior not in BEHAVIOR_TYPES:
        raise ValueError(f"Unsupported MRS behavior: {behavior}")
    target.parent.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        [str(mihomo), "convert-ruleset", behavior, "yaml", str(source), str(target)],
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0 or not target.exists() or target.stat().st_size == 0:
        raise RuntimeError(f"MRS compile failed for {source}: {result.stdout}{result.stderr}")
    with tempfile.TemporaryDirectory(prefix="customrules-mrs-") as temporary:
        roundtrip = Path(temporary) / "roundtrip.txt"
        result = subprocess.run(
            [str(mihomo), "convert-ruleset", behavior, "mrs", str(target), str(roundtrip)],
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode != 0 or not roundtrip.exists():
            raise RuntimeError(f"MRS round-trip failed for {target}: {result.stdout}{result.stderr}")
        if behavior == "domain":
            expected_rules = parse_domain_yaml(source)
            actual_rules = [
                Rule(
                    "DOMAIN-SUFFIX" if line.strip().startswith("+.") else "DOMAIN",
                    normalize_domain(
                        line.strip()[2:]
                        if line.strip().startswith("+.")
                        else line.strip()
                    ),
                )
                for line in roundtrip.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            if set(compact_domains(expected_rules)) != set(
                compact_domains(actual_rules)
            ):
                raise RuntimeError(f"MRS domain-semantics mismatch for {target}")
        else:
            expected_rules = parse_ipcidr_yaml(source)
            actual_rules = [
                normalize_ip_network(line)
                for line in roundtrip.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            if canonical_ip_networks(expected_rules) != canonical_ip_networks(
                actual_rules
            ):
                raise RuntimeError(f"MRS address-space mismatch for {target}")


def parse_domain_yaml(path: Path) -> list[Rule]:
    rules: list[Rule] = []
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line.startswith("- "):
            continue
        token = line[2:].strip()
        if token.startswith("+."):
            rules.append(Rule("DOMAIN-SUFFIX", normalize_domain(token[2:])))
        else:
            rules.append(Rule("DOMAIN", normalize_domain(token)))
    return rules


def parse_ipcidr_yaml(path: Path) -> list[Rule]:
    rules: list[Rule] = []
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line.startswith("- "):
            continue
        rules.append(normalize_ip_network(line[2:].strip()))
    return rules


def render_candidates(
    url: str,
    body: str,
    registered_components: set[str],
    production: set[Rule],
) -> str:
    candidates: list[str] = []
    for raw in body.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        token = line.split()[0]
        if token.startswith("include:"):
            component = token.removeprefix("include:")
            if component not in registered_components:
                candidates.append(f"UNREGISTERED-COMPONENT,{component}")
            continue
        if token.startswith(("keyword:", "regexp:")):
            candidates.append(f"UNSUPPORTED,{token}")
            continue
        rule = Rule(
            "DOMAIN" if token.startswith("full:") else "DOMAIN-SUFFIX",
            normalize_domain(token.removeprefix("full:").removeprefix("domain:")),
        )
        if rule not in production:
            candidates.append(f"UNMAPPED-DOMAIN,{rule.classical}")
    lines = [
        "# AUTO-GENERATED REVIEW REPORT. NOT USED FOR ROUTING.",
        f"# Candidate source: {url}",
        *sorted(set(candidates)),
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mihomo", type=Path, required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--allow-large-change", action="store_true",
                        help="Deprecated compatibility option; warnings and validation are always enabled")
    parser.add_argument("--source-commit", default=os.environ.get("GITHUB_SHA", "working-tree"))
    parser.add_argument("--source-cache", type=Path, help="Fresh per-build input snapshot; reuse only for replay")
    parser.add_argument("--offline", action="store_true", help="Replay only the existing input snapshot")
    args = parser.parse_args()

    if not args.mihomo.is_file():
        raise FileNotFoundError(f"Mihomo executable not found: {args.mihomo}")
    if args.output.exists():
        shutil.rmtree(args.output)
    args.output.mkdir(parents=True)

    upstream_config = load_toml(SOURCES / "upstreams.toml")
    v2fly_base = str(upstream_config["v2fly"]["base_url"])
    registry = SourceRegistry(args.source_cache / "SOURCES.json" if args.source_cache else None)
    fetcher = Fetcher(
        registry, args.source_cache, args.offline,
        snapshot_token=os.environ.get("CUSTOMRULES_SNAPSHOT_TOKEN"),
    )
    china_evidence = fetch_china_inputs(upstream_config["china_supplement"], fetcher)
    sets: dict[str, RuleSet] = {}
    unsupported_upstream_rules: list[str] = []
    entity_reports: dict[str, list[dict[str, object]]] = {}

    for path in sorted((SOURCES / "manual").glob("*.yaml")):
        rules = parse_classical_yaml(path)
        validate_airport_domain_source(path.stem, rules)
        sets[path.stem] = RuleSet(rules, "classical")

    for name, config in sorted(upstream_config.get("sets", {}).items()):
        config = dict(config)
        if name == "China":
            if config["urls"] != ["https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.list"]:
                raise ValueError("China base must remain the reviewed MetaCubeX cn.list")
            config["urls"] = [china_evidence["sources"][0]["url"]]
        built, unsupported = build_upstream_set(
            name, dict(config), v2fly_base, fetcher
        )
        unsupported_upstream_rules.extend(unsupported)
        existing = sets.get(name)
        if existing is not None:
            if not bool(config.get("merge_manual", False)):
                raise ValueError(
                    f"{name}: upstream set collides with manual source without merge_manual"
                )
            built = merge_rule_sets(name, existing, built)
        sets[name] = built

    for name, config in upstream_config.get("sets", {}).items():
        for included in config.get("include_sets", []):
            if included not in sets or upstream_config.get("sets", {}).get(included, {}).get("include_sets"):
                raise ValueError(f"{name}: included set must be an independent built source: {included}")
            sets[name].rules = stable_unique([*sets[included].rules, *sets[name].rules])
        if not sets[name].rules:
            raise ValueError(f"{name}: merged set is empty")

    lite_policy = load_toml(SOURCES / "policies" / "adblock-lite.toml")
    lite_rules, lite_excluded = select_adblock_lite(
        sets["AdBlockLite"].rules,
        adblock_lite_protections(lite_policy, sets["HTTPDNS"].rules),
    )
    sets["AdBlockLite"] = RuleSet(lite_rules, "domain")

    crypto, _, entity_reports["Crypto"] = build_catalog(
        SOURCES / "catalog" / "crypto.toml",
        v2fly_base,
        fetcher,
        {"exchange", "custodian", "wallet", "hardware-wallet", "onramp", "crypto-card"},
        required_entity_ids=REQUIRED_CRYPTO_IDS,
    )
    validate_no_shared_suffix("Crypto", crypto)
    validate_forbidden_domains(
        "Crypto", crypto, CRYPTO_OUT_OF_SCOPE | STOPPED_CRYPTO_SERVICES
    )
    sets["Crypto"] = RuleSet(crypto, "domain")

    banking, regions, entity_reports["Banking"] = build_catalog(
        SOURCES / "catalog" / "banking.toml",
        v2fly_base,
        fetcher,
        {"bank", "digital-bank", "cross-border-account", "licensed-fintech"},
        set(REGIONS),
        REQUIRED_BANKING_IDS,
    )
    validate_no_shared_suffix("Banking", banking)
    validate_forbidden_domains("Banking", banking, BANKING_OUT_OF_SCOPE)
    sets["Banking"] = RuleSet(banking, "domain")
    union = set().union(*(set(value) for value in regions.values()))
    if union != set(banking):
        raise RuntimeError("Banking region union does not equal Banking aggregate")
    validate_region_exclusivity(regions)

    apply_china_supplement(sets, upstream_config, china_evidence)

    policy_aggregates = add_policy_aggregates(
        sets, load_toml(SOURCES / "policy-aggregates.toml")
    )
    rule_partitions = add_rule_partitions(
        sets, load_toml(SOURCES / "rule-partitions.toml")
    )
    manifests: dict[str, dict[str, object]] = {}
    for name, rule_set in sorted(sets.items()):
        rules = stable_unique(rule_set.rules)
        validate_airport_domain_source(name, rules, stage="build")
        behavior = rule_set.behavior
        is_domain_only = all(rule.kind in DOMAIN_TYPES for rule in rules)
        yaml_path = args.output / "Mihomo" / f"{name}.yaml"
        list_path = args.output / "Surge" / f"{name}.list"
        if behavior == "domain":
            write_text(yaml_path, render_domain_yaml(name, rules))
            yaml_rules = parse_domain_yaml(yaml_path)
        elif behavior == "ipcidr":
            write_text(yaml_path, render_ipcidr_yaml(name, rules))
            yaml_rules = parse_ipcidr_yaml(yaml_path)
        else:
            write_text(yaml_path, render_classical_yaml(name, rules))
            yaml_rules = parse_classical_yaml(yaml_path, allow_empty=name in rule_partitions)
        validate_airport_domain_source(name, yaml_rules, stage="YAML output")
        write_text(list_path, render_list(name, rules, behavior))
        list_rules = parse_list_rules(list_path, behavior)
        validate_airport_domain_source(name, list_rules, stage="LIST output")
        if yaml_rules != list_rules:
            raise RuntimeError(f"YAML/LIST mismatch for {name}")
        formats = ["yaml", "list"]
        mrs_behavior: str | None = None
        if behavior in BEHAVIOR_TYPES:
            compile_source = yaml_path
            mrs_behavior = behavior
        elif rules and is_domain_only:
            compile_source = args.output / ".compile" / f"{name}.yaml"
            write_text(compile_source, render_domain_yaml(name, rules))
            mrs_behavior = "domain"
        if mrs_behavior:
            compile_mrs(
                args.mihomo,
                compile_source,
                args.output / "Mihomo" / f"{name}.mrs",
                mrs_behavior,
            )
            formats.append("mrs")
        manifests[name] = {
            "rule_count": len(rules),
            "behavior": behavior,
            "formats": formats,
            "rules_sha256": hashlib.sha256(
                "\n".join(rule.classical for rule in rules).encode()
            ).hexdigest(),
        }
        if mrs_behavior:
            manifests[name]["mrs_behavior"] = mrs_behavior
        if name in policy_aggregates:
            manifests[name]["aggregation"] = policy_aggregates[name]
        if name in rule_partitions:
            manifests[name]["partition"] = rule_partitions[name]
        if rule_set.selection is not None:
            report = f"reports/{name}-selection.json"
            write_text(args.output / report, json.dumps(rule_set.selection, indent=2, sort_keys=True) + "\n")
            manifests[name]["domain_selection" if name == "China" else "ip_selection"] = report

    for region, rules in regions.items():
        name = f"Banking/{region}"
        yaml_path = args.output / "Mihomo" / "Banking" / f"{region}.yaml"
        list_path = args.output / "Surge" / "Banking" / f"{region}.list"
        write_text(yaml_path, render_domain_yaml(name, rules))
        write_text(list_path, render_list(name, rules, "domain"))
        if parse_domain_yaml(yaml_path) != parse_list_rules(list_path):
            raise RuntimeError(f"YAML/LIST mismatch for {name}")
        compile_mrs(
            args.mihomo,
            yaml_path,
            args.output / "Mihomo" / "Banking" / f"{region}.mrs",
            "domain",
        )
        manifests[name] = {
            "rule_count": len(rules),
            "behavior": "domain",
            "formats": ["yaml", "list", "mrs"],
            "mrs_behavior": "domain",
            "rules_sha256": hashlib.sha256(
                "\n".join(rule.classical for rule in rules).encode()
            ).hexdigest(),
        }

    candidate_url = str(upstream_config["crypto_candidates"]["url"])
    lite_url = upstream_config['sets']['AdBlockLite']['urls'][0]
    write_text(args.output / 'reports' / 'AdBlockLite-Excluded.txt', '\n'.join([
        '# AUTO-GENERATED REVIEW REPORT. NOT USED FOR ROUTING.',
        '# HaGeZi Light rules removed for HTTPDNS and shared-service compatibility.',
        f'# Upstream: {lite_url}',
        f'# Excluded rules: {len(lite_excluded)}',
        *lite_excluded, '',
    ]))
    write_text(args.output / 'reports' / 'AdBlockLite-Upstream.txt', fetcher.text(lite_url))
    write_text(args.output / 'reports' / 'AdBlockLite-LICENSE.txt',
               (SOURCES / 'licenses' / 'HaGeZi-GPL-3.0.txt').read_text(encoding='utf-8'))
    registered = {
        str(component)
        for entity in load_toml(SOURCES / "catalog" / "crypto.toml")["entities"]
        for component in entity.get("upstream_components", [])
    }
    write_text(
        args.output / "reports" / "Crypto-Unmapped-Candidates.txt",
        render_candidates(candidate_url, fetcher.text(candidate_url), registered, set(crypto)),
    )
    write_text(
        args.output / "reports" / "Unsupported-Upstream-Rules.txt",
        "\n".join(
            [
                "# AUTO-GENERATED REVIEW REPORT. NOT USED FOR ROUTING.",
                "# Excluded upstream rules, including unreviewed Special addresses.",
                *sorted(set(unsupported_upstream_rules)),
                "",
            ]
        ),
    )

    shutil.rmtree(args.output / ".compile", ignore_errors=True)
    manifest = {
        "schema": 2,
        "branch": "auto-build",
        "source_commit": args.source_commit,
        "mihomo_version": load_toml(SOURCES / "toolchain.toml")["mihomo"]["version"],
        "sets": manifests,
        "entities": entity_reports,
    }
    write_text(args.output / "manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    write_text(args.output / "SOURCES.json", json.dumps(registry.as_json(), indent=2, sort_keys=True) + "\n")
    write_text(
        args.output / ".gitattributes",
        "# AUTO-GENERATED. DO NOT EDIT.\n"
        "* text=auto eol=lf\n"
        "*.mrs binary\n",
    )

    report_baseline_changes(args.output, args.baseline)

    checksum_files = [
        path for path in args.output.rglob("*") if path.is_file() and path.name != "SHA256SUMS"
    ]
    checksum_lines = [
        f"{file_sha256(path)}  {path.relative_to(args.output).as_posix()}"
        for path in sorted(checksum_files)
    ]
    write_text(args.output / "SHA256SUMS", "\n".join(checksum_lines) + "\n")
    print(f"Built {len(manifests)} rule sets in {args.output}")


if __name__ == "__main__":
    main()
