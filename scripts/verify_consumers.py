#!/usr/bin/env python3
"""Read-only gate: all ordinary client rule subscriptions resolve to this build.

Plugins, scripts, icons, proxy subscriptions and GeoIP/ASN databases are outside
the rule-set publication contract. Never print arbitrary configuration URLs.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import tomllib
from urllib.parse import unquote

BASE = 'https://raw.githubusercontent.com/SchweppesSoda/CustomRules/refs/heads/auto-build/'
CANONICAL = ('Mihomo/AutoMihomo.Mobile.yaml', 'Mihomo/AutoMihomo.OpenWrt.yaml',
             'Mihomo/SafeMihomo.yaml', 'Stash/AutoStash.yaml', 'Egern/AutoEgern.yaml',
             'Egern/AutoEgernLite.yaml')
GENERATED = ('Mihomo/AutoMihomo.OpenWrt-Home.yaml',)


def subscriptions(relative: str, text: str):
    yaml_rules = False
    provider_context = ''
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith('#'): continue
        if line.startswith('rule-providers:'): yaml_rules = True
        elif yaml_rules and line and not line[0].isspace() and not stripped.startswith('#'): yaml_rules = False
        if relative.startswith('Egern/'):
            active = bool(re.match(r'\s+match:\s*["\x27]?https?://', line, re.I))
        else:
            active = yaml_rules
        if yaml_rules and re.match(r'^  [^ ]',line): provider_context = line
        elif yaml_rules: provider_context += '\n' + line
        if active:
            for url in re.findall(r'https?://[^\s"\x27,}]+', line, re.I):
                yield number, url, provider_context


def verify(repo: Path, output: Path, generated: bool = False, *, profiles=None, allow_external=None):
    """Use the consumer's active inventory and its narrow external-source contract, if supplied."""
    manifest=json.loads((output/'manifest.json').read_text(encoding='utf-8'))
    sources = Path(__file__).resolve().parents[1] / 'sources'
    policy = tomllib.loads((sources / 'policies/business-ips.toml').read_text(encoding='utf-8'))
    partitions = tomllib.loads((sources / 'rule-partitions.toml').read_text(encoding='utf-8'))
    covered = set(policy['services']) | set(policy['non_business'])
    covered.update('Address/' + source for source in partitions['sources'])
    checked=0
    failures=[]
    paths = profiles if profiles is not None else CANONICAL + (GENERATED if generated else ())
    if not paths:
        raise ValueError("No active profiles to verify")
    for relative in paths:
        file=repo/relative
        if not file.is_file():
            failures.append(f'{relative}: missing profile')
            continue
        text = file.read_text(encoding='utf-8-sig')
        in_dns = False
        dns_lines = set()
        if relative.startswith('Egern/'):
            for index, line in enumerate(text.splitlines(), 1):
                if re.match(r'^[\w-]+:', line):
                    in_dns = line.startswith('dns:')
                if in_dns:
                    dns_lines.add(index)
        for number,url,context in subscriptions(relative,text):
            label=f'{relative}:{number}'
            if not url.startswith(BASE):
                if allow_external and allow_external(relative, url, context):
                    continue
                failures.append(label+': rule subscription bypasses CustomRules')
                continue
            artifact=unquote(url[len(BASE):])
            path=Path(artifact)
            if (path.is_absolute() or '..' in path.parts or len(path.parts) < 2
                    or path.as_posix() != artifact or "\\" in artifact):
                failures.append(label+': invalid artifact path'); continue
            name=Path(*path.parts[1:]).with_suffix('').as_posix()
            extension=path.suffix.removeprefix('.')
            info=manifest['sets'].get(name,{})
            family = 'Surge' if relative.startswith('Egern/') else 'Mihomo'
            formats = {'list'} if family == 'Surge' else {'mrs', 'yaml'}
            if path.parts[0] != family or extension not in formats:
                failures.append(label + ': wrong client artifact format')
                continue
            if extension not in info.get('formats',[]) or not (output/path).is_file():
                failures.append(label+': artifact missing from verified build'); continue
            if name not in covered and number not in dns_lines:
                listing = output / 'Surge' / (name + '.list')
                if not listing.is_file() or re.search(r'(?m)^IP-(?:CIDR6?|ASN),', listing.read_text(encoding='utf-8')):
                    failures.append(label + ': address provider missing from business IP review')
                else:
                    covered.add(name)
            if extension=='mrs':
                expected='ipcidr' if 'rp-mrs-ipcidr' in context else 'domain'
                if info.get('mrs_behavior')!=expected:
                    failures.append(label+': MRS behavior mismatch')
            if extension=='yaml' and 'rp-classical' in context and info.get('behavior')!='classical':
                failures.append(label+': classical provider points to non-classical YAML')
            checked+=1
    return checked,failures


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--proxyconfig-root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--include-generated',action='store_true')
    args=parser.parse_args()
    count,failures=verify(args.proxyconfig_root,args.output,args.include_generated)
    print(f'Checked {count} rule subscriptions; failures={len(failures)}; generated={args.include_generated}')
    for failure in failures: print(failure)
    raise SystemExit(bool(failures))


if __name__=='__main__': main()
