#!/usr/bin/env python3
"""Verify a complete auto-build tree, including loading every MRS with Mihomo."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from build_rules import (SOURCES, SPECIAL_SET, allowed_special_member,
                         adblock_lite_protections, load_toml, stable_unique,
                         parse_classical_yaml, parse_list_rules,
                         parse_cidr_list, select_ip_union,
                         DOMAIN_TYPES, china_source_contract, compact_domains,
                         rule_partition_sources, split_address_rules,
                         parse_meta_list, select_china_supplement,
                         parse_wildcard_domain_list, select_adblock_lite)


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


def data_lines(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip() and not line.lstrip().startswith("#") and line.strip() != "payload:"
    ]


def yaml_domain_rules(path: Path) -> list[str]:
    rules: list[str] = []
    for line in data_lines(path):
        if not line.startswith("- "):
            continue
        token = line[2:].strip()
        if token.startswith("+."):
            rules.append(f"DOMAIN-SUFFIX,{token[2:]}")
        else:
            rules.append(f"DOMAIN,{token}")
    return rules


def yaml_ip_rules(path: Path) -> list[str]:
    rules: list[str] = []
    for line in data_lines(path):
        if not line.startswith("- "):
            continue
        token = line[2:].strip()
        kind = "IP-CIDR6" if ":" in token else "IP-CIDR"
        rules.append(f"{kind},{token}")
    return rules


def list_rules(path: Path, behavior: str = "classical") -> list[str]:
    rules = data_lines(path)
    if behavior == "ipcidr":
        if any(not line.endswith(",no-resolve") for line in rules):
            raise RuntimeError(f"IP LIST rule is missing no-resolve: {path.name}")
        return [
            line.removesuffix(",no-resolve")
            for line in rules
        ]
    return rules


def verify_checksums(root: Path) -> None:
    expected: dict[str, str] = {}
    for number, line in enumerate(
        (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines(), 1
    ):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            raise RuntimeError(f"Malformed SHA256SUMS entry at line {number}")
        digest, relative = match.groups()
        if relative in expected:
            raise RuntimeError(f"Duplicate SHA256SUMS entry: {relative}")
        expected[relative] = digest
    actual_files = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if (
            path.is_file()
            and path.name != "SHA256SUMS"
            and ".git" not in path.relative_to(root).parts
        )
    }
    if set(expected) != actual_files:
        raise RuntimeError("SHA256SUMS inventory does not match generated files")
    for relative, digest in expected.items():
        body = (root / relative).read_bytes()
        actual = hashlib.sha256(body).hexdigest()
        text_artifact = (
            Path(relative).suffix.lower() in {".yaml", ".list", ".json", ".txt"}
            or relative == ".gitattributes"
        )
        # Only checkout-normalized text may differ from the original LF bytes.
        # MRS and any other binary artifacts must match their exact checksum.
        if actual != digest and text_artifact and b"\r\n" in body:
            actual = hashlib.sha256(body.replace(b"\r\n", b"\n")).hexdigest()
        if actual != digest:
            raise RuntimeError(f"Checksum mismatch: {relative}")


def verify_behavior_sets(root: Path, manifest: dict[str, object]) -> None:
    for name, info in manifest["sets"].items():
        behavior = info.get("behavior", "classical")
        yaml_path = root / "Mihomo" / f"{name}.yaml"
        list_path = root / "Surge" / f"{name}.list"
        if name == SPECIAL_SET and behavior != "classical":
            raise RuntimeError(f"{name}: expected classical behavior")
        if behavior == "domain":
            yaml_rules = yaml_domain_rules(yaml_path)
        elif behavior == "ipcidr":
            yaml_rules = yaml_ip_rules(yaml_path)
        else:
            members = parse_classical_yaml(yaml_path, allow_empty="partition" in info)
            if name == SPECIAL_SET and not all(map(allowed_special_member, members)):
                raise RuntimeError(f"{name}: unreviewed early DIRECT address")
            yaml_rules = [rule.classical for rule in members]
        if yaml_rules != list_rules(list_path, behavior):
            raise RuntimeError(f"YAML/LIST {behavior} rule mismatch: {name}")
        if len(yaml_rules) != info['rule_count']:
            raise RuntimeError(f"Manifest count mismatch: {name}")
        if hashlib.sha256('\n'.join(yaml_rules).encode()).hexdigest() != info['rules_sha256']:
            raise RuntimeError(f"Manifest rule hash mismatch: {name}")

    verify_policy_aggregates(root, manifest)
    verify_rule_partitions(root, manifest)
    verify_ip_selections(root, manifest)
    verify_china_selection(root, manifest)

    lite = parse_list_rules(root / 'Surge' / 'AdBlockLite.list')
    policy = load_toml(SOURCES / 'policies' / 'adblock-lite.toml')
    protected = adblock_lite_protections(policy, parse_list_rules(root / 'Surge' / 'HTTPDNS.list'))
    upstream = parse_wildcard_domain_list(
        (root / 'reports' / 'AdBlockLite-Upstream.txt').read_text(encoding='utf-8'), 'HaGeZi Light')
    expected, excluded = select_adblock_lite(upstream, protected)
    if lite != expected:
        raise RuntimeError('AdBlockLite differs from HaGeZi Light with compatibility exclusions')
    report = data_lines(root / 'reports' / 'AdBlockLite-Excluded.txt')
    if report != excluded:
        raise RuntimeError('AdBlockLite exclusion report mismatch')

    aggregate = set(list_rules(root / "Surge" / "Banking.list", "domain"))
    region_sets = {
        region: set(
            list_rules(root / "Surge" / "Banking" / f"{region}.list", "domain")
        )
        for region in REGIONS
    }
    union = set().union(*region_sets.values())
    if aggregate != union:
        raise RuntimeError("Banking aggregate is not equal to the region union")
    for index, left in enumerate(REGIONS):
        for right in REGIONS[index + 1:]:
            overlap = region_sets[left] & region_sets[right]
            if overlap:
                raise RuntimeError(f"Banking region overlap: {left}/{right}: {sorted(overlap)}")


def verify_manifest(root: Path) -> dict[str, object]:
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema") != 2:
        raise RuntimeError("manifest schema must be 2")
    if manifest.get("branch") != "auto-build":
        raise RuntimeError("manifest branch must be auto-build")
    required = {
        "AdBlockLite",
        "AdBlock",
        "HTTPDNS",
        "Crypto",
        "Banking",
        "Emby",
        "AICN",
        "MicrosoftCN",
        "ScholarCN",
        "ScholarGlobal",
        "SteamCN",
        "GameDownloadCN",
        "GameDownload",
        "GoogleGlobal",
        "ApplePush",
        "Telegram",
        "Twitter",
        "GoogleFCM",
        "YouTube",
        "Netflix",
        "ProxyGlobal",
        "IP/ApplePush",
        "IP/Telegram",
        "IP/Twitter",
        "IP/GoogleFCM",
        "IP/YouTube",
        "IP/Netflix",
        "IP/Google",
        "IP/Proxy",
        *(f"Banking/{region}" for region in REGIONS),
    }
    missing = required - set(manifest["sets"])
    if missing:
        raise RuntimeError(f"Missing manifest rule sets: {sorted(missing)}")
    for name, info in manifest["sets"].items():
        if info.get("behavior") not in {"classical", "domain", "ipcidr"}:
            raise RuntimeError(f"Invalid manifest behavior for {name}")
        if "mrs" in info.get("formats", []) and info.get("mrs_behavior") not in {
            "domain",
            "ipcidr",
        }:
            raise RuntimeError(f"Missing MRS behavior for {name}")
    return manifest


def verify_mrs_loading(root: Path, mihomo: Path, manifest: dict[str, object]) -> None:
    mrs_files = sorted((root / "Mihomo").rglob("*.mrs"))
    if not mrs_files:
        raise RuntimeError("No MRS files were generated")
    with tempfile.TemporaryDirectory(prefix="customrules-config-") as temporary:
        home = Path(temporary)
        providers: list[str] = []
        rules: list[str] = []
        for index, path in enumerate(mrs_files):
            name = f"set_{index}"
            set_name = path.relative_to(root / "Mihomo").with_suffix("").as_posix()
            behavior = manifest["sets"].get(set_name, {}).get("mrs_behavior")
            if behavior not in {"domain", "ipcidr"}:
                raise RuntimeError(f"MRS file is not registered with behavior: {set_name}")
            copied = home / f"{name}.mrs"
            shutil.copy2(path, copied)
            providers.extend(
                [
                    f"  {name}:",
                    "    type: file",
                    f"    behavior: {behavior}",
                    "    format: mrs",
                    f"    path: {json.dumps(copied.as_posix())}",
                ]
            )
            rules.append(f"  - RULE-SET,{name},DIRECT")
        config = "\n".join(
            [
                "mixed-port: 7890",
                "mode: rule",
                "log-level: silent",
                "proxies: []",
                "proxy-groups: []",
                "rule-providers:",
                *providers,
                "rules:",
                *rules,
                "  - MATCH,DIRECT",
                "",
            ]
        )
        config_path = home / "config.yaml"
        config_path.write_text(config, encoding="utf-8", newline="\n")
        result = subprocess.run(
            [str(mihomo), "-d", temporary, "-t", "-f", str(config_path)],
            text=True,
            capture_output=True,
            check=False,
        )
    if result.returncode != 0:
        raise RuntimeError(f"Mihomo failed to load generated MRS files:\n{result.stdout}{result.stderr}")


def verify_policy_aggregates(root: Path, manifest: dict[str, object]) -> None:
    contract = load_toml(SOURCES / 'policy-aggregates.toml')['aggregates']
    actual = {name for name, info in manifest['sets'].items() if 'aggregation' in info}
    if actual != set(contract):
        raise RuntimeError('Policy aggregate inventory differs from source contract')
    for name, spec in contract.items():
        info = manifest['sets'][name]
        if info['aggregation'] != {'policy': spec['policy'], 'members': spec['members']}:
            raise RuntimeError(f'Policy aggregate membership mismatch: {name}')
        expected = stable_unique([
            rule for member in spec['members']
            for rule in parse_list_rules(root / 'Surge' / f'{member}.list',
                                         manifest['sets'][member]['behavior'])
        ])
        found = parse_list_rules(root / 'Surge' / f'{name}.list', info['behavior'])
        if found != expected:
            raise RuntimeError(f'Policy aggregate is not the literal member union: {name}')


def verify_rule_partitions(root: Path, manifest: dict[str, object]) -> None:
    contract = load_toml(SOURCES / "rule-partitions.toml")
    sources = rule_partition_sources(contract)
    expected_names = {f"{part}/{source}" for source in sources for part in ("NonIP", "Address")}
    actual = {name for name, info in manifest["sets"].items()
              if "partition" in info or name.startswith(("NonIP/", "Address/"))}
    if actual != expected_names:
        raise RuntimeError("Rule partition inventory differs from source contract")
    for source in sources:
        if source not in manifest["sets"]:
            raise RuntimeError(f"Rule partition source is missing: {source}")
        full = parse_list_rules(root / "Surge" / f"{source}.list",
                                manifest["sets"][source]["behavior"])
        if not full or full != stable_unique(full):
            raise RuntimeError(f"Rule partition source must be nonempty and deduplicated: {source}")
        non_ip, address = split_address_rules(full)
        for prefix, part, expected in (("NonIP", "non_ip", non_ip),
                                       ("Address", "address", address)):
            name = f"{prefix}/{source}"
            info = manifest["sets"][name]
            metadata = {"source": source, "part": part, "clients": contract["clients"]}
            if info.get("partition") != metadata or info.get("behavior") != "classical":
                raise RuntimeError(f"Rule partition metadata/behavior mismatch: {name}")
            eligible_mrs = bool(expected) and all(rule.kind in DOMAIN_TYPES for rule in expected)
            formats = ["yaml", "list", "mrs"] if eligible_mrs else ["yaml", "list"]
            if (info.get("formats") != formats
                    or info.get("mrs_behavior") != ("domain" if eligible_mrs else None)
                    or (root / "Mihomo" / f"{name}.mrs").exists() != eligible_mrs):
                raise RuntimeError(f"Rule partition format/behavior mismatch: {name}")
            found = parse_list_rules(root / "Surge" / f"{name}.list")
            if found != expected:
                raise RuntimeError(f"Rule partition differs from the literal source subsequence: {name}")
        if set(non_ip) & set(address) or set(non_ip) | set(address) != set(full):
            raise RuntimeError(f"Rule partitions do not conserve the full source: {source}")


def verify_ip_selections(root: Path, manifest: dict[str, object]) -> None:
    contracts = {name: config for name, config in load_toml(SOURCES / 'upstreams.toml')['sets'].items()
                 if config['parser'] == 'cidr-union-excluding'}
    actual = {name for name, info in manifest['sets'].items() if 'ip_selection' in info}
    if actual != set(contracts):
        raise RuntimeError('IP selection inventory differs from source contract')
    sources = {item['url']: item['sha256'] for item in
               json.loads((root / 'SOURCES.json').read_text(encoding='utf-8'))['sources']}
    for name, config in contracts.items():
        report = f'reports/{name}-selection.json'
        if manifest['sets'][name]['ip_selection'] != report:
            raise RuntimeError(f'IP selection report path mismatch: {name}')
        evidence = json.loads((root / report).read_text(encoding='utf-8'))
        if evidence['schema'] != 1 or evidence['snapshot_api_url'] != config['snapshot_api_url']:
            raise RuntimeError(f'IP selection snapshot contract mismatch: {name}')
        sha = evidence['snapshot_commit']
        if not re.fullmatch(r'[0-9a-f]{40}', sha):
            raise RuntimeError(f'Invalid IP selection snapshot: {name}')
        response = evidence['snapshot_response']
        if (json.loads(response).get('sha') != sha or
            sources.get(config['snapshot_api_url']) != hashlib.sha256(response.encode('utf-8')).hexdigest()):
            raise RuntimeError(f'IP selection commit evidence mismatch: {name}')
        repo, ref = config['snapshot_api_url'].split('/repos/', 1)[1].split('/commits/')
        prefix = f'https://raw.githubusercontent.com/{repo}/{ref}/'
        expected_sources = [(role, url) for role, key in
                            (('primary', 'urls'), ('excluded', 'exclude_urls'), ('supplement', 'supplement_urls'))
                            for url in config[key]]
        if [(s['role'], s['source_url']) for s in evidence['sources']] != expected_sources:
            raise RuntimeError(f'IP selection sources mismatch: {name}')
        groups = {role: [] for role in ('primary', 'excluded', 'supplement')}
        for item in evidence['sources']:
            expected_url = (item['source_url'].replace(prefix, f'https://raw.githubusercontent.com/{repo}/{sha}/', 1)
                            if item['role'] != 'supplement' else item['source_url'])
            digest = hashlib.sha256(item['text'].encode('utf-8')).hexdigest()
            if item['url'] != expected_url or item['sha256'] != digest or sources.get(expected_url) != digest:
                raise RuntimeError(f'IP selection source checksum mismatch: {name}')
            groups[item['role']].extend(parse_cidr_list(item['text'].lstrip('\ufeff'), expected_url))
        expected = select_ip_union(**groups)
        found = parse_list_rules(root / 'Surge' / f'{name}.list', 'ipcidr')
        if found != expected:
            raise RuntimeError(f'IP selection differs from (primary minus CN) union supplement: {name}')


def verify_china_selection(root: Path, manifest: dict[str, object]) -> None:
    upstream = load_toml(SOURCES / 'upstreams.toml')
    contract = upstream['china_supplement']
    report = 'reports/China-selection.json'
    actual = {name for name, info in manifest['sets'].items() if 'domain_selection' in info}
    if actual != {'China'} or manifest['sets']['China']['domain_selection'] != report:
        raise RuntimeError('China selection report inventory mismatch')
    evidence = json.loads((root / report).read_text(encoding='utf-8'))
    sources = {item['url']: item['sha256'] for item in
               json.loads((root / 'SOURCES.json').read_text(encoding='utf-8'))['sources']}
    commit = evidence['snapshot_commit']
    response = evidence['snapshot_response']
    api = contract['snapshot_api_url']
    if (evidence['schema'] != 1 or evidence['snapshot_api_url'] != api or
            not isinstance(commit, str) or not re.fullmatch(r'[0-9a-f]{40}', commit) or
            json.loads(response).get('sha') != commit or
            sources.get(api) != hashlib.sha256(response.encode('utf-8')).hexdigest()):
        raise RuntimeError('China source snapshot evidence mismatch')
    if [(item['role'], item['name']) for item in evidence['sources']] != china_source_contract(contract):
        raise RuntimeError('China source inventory mismatch')
    groups = {role: [] for role in ('base', 'candidate', 'overseas', 'ads')}
    for item in evidence['sources']:
        url = f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/{commit}/geo/geosite/{item['name']}.list"
        digest = hashlib.sha256(item['text'].encode('utf-8')).hexdigest()
        if item['url'] != url or item['sha256'] != digest or sources.get(url) != digest:
            raise RuntimeError('China source checksum mismatch')
        groups[item['role']].extend(parse_meta_list(item['text'].lstrip('\ufeff'), url))
    policy_path = SOURCES / 'policies' / 'china-supplement.toml'
    if evidence['policy_sha256'] != hashlib.sha256(policy_path.read_bytes()).hexdigest():
        raise RuntimeError('China selection policy checksum mismatch')
    policy = load_toml(policy_path)
    protections = [rule for name in policy['protected_sets'] for rule in
                   parse_list_rules(root / 'Surge' / f'{name}.list', manifest['sets'][name]['behavior'])]
    base = compact_domains(groups['base'])
    selected, excluded = select_china_supplement(base, groups['candidate'],
        [*groups['overseas'], *groups['ads']], protections, policy)
    if evidence['selected'] != [r.classical for r in selected] or evidence['excluded'] != excluded:
        raise RuntimeError('China selection decisions differ from source policy')
    expected = compact_domains([*base, *selected])
    if parse_list_rules(root / 'Surge' / 'China.list', 'domain') != expected:
        raise RuntimeError('China differs from base plus selected supplement')
    for name, config in upstream['sets'].items():
        if 'China' not in config.get('include_sets', []):
            continue
        if config.get('include_sets') != ['China'] or not config.get('non_domain_only'):
            raise RuntimeError(f'Unexpected China inheritance contract: {name}')
        domains = [r for r in parse_list_rules(root / 'Surge' / f'{name}.list', 'classical')
                   if r.kind in DOMAIN_TYPES]
        if domains != expected:
            raise RuntimeError(f'China domain inheritance mismatch: {name}')


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mihomo", type=Path, required=True)
    args = parser.parse_args()
    manifest = verify_manifest(args.output)
    verify_behavior_sets(args.output, manifest)
    verify_checksums(args.output)
    verify_mrs_loading(args.output, args.mihomo, manifest)
    print(f"Verified generated tree: {args.output}")


if __name__ == "__main__":
    main()
