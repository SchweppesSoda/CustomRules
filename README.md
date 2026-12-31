# CustomRules

This repository separates reviewed rule sources from generated client artifacts.

## Branch contract

- `main`: catalogs, manual sources, build scripts, workflows, Egern modules,
  Stash overrides, Sub-Store scripts, and [icon assets/collections](Icons/README.md).
- `auto-build`: generated rules only. Every rule artifact is marked
  `AUTO-GENERATED. DO NOT EDIT.`

Production rule URLs use:

```text
https://raw.githubusercontent.com/SchweppesSoda/CustomRules/refs/heads/auto-build/...
```

Non-rule resources such as `Egern/Modules/`, `Stash/` and `Icons/` use
`main`. Update legacy source URLs to `main` before refreshing older clients.
Branch creation runs checks without publishing fresh rule or icon updates.
Subsequent source pushes, scheduled runs and manual runs use the regular publication gates.

## Icons

`Icons/` contains fixed PNG selections, mirrored Sub-Store collections, source
provenance and original licenses. Use the [selected collection](https://raw.githubusercontent.com/SchweppesSoda/CustomRules/main/Icons/collections/selected.json)
or [all packages](https://raw.githubusercontent.com/SchweppesSoda/CustomRules/main/Icons/collections/all.json).
Weekly/manual icon sync has its own [workflow](.github/workflows/sync-icons.yml),
tests and dependency file under `Icons/`; it never builds rules or changes
`auto-build`. Automatic library updates keep selected artwork fixed. See the
[icon guide](Icons/README.md) for direct image URLs and source usage restrictions.

## Unified client subscriptions

Reviewed sources produce shared domain, IP and classical sets for Mihomo,
Stash and Egern. The [rule guide](docs/rule-sources.md#unified-client-subscriptions)
describes source selection and client-specific semantics.

### Shared China coverage

[China coverage](docs/rule-sources.md#shared-china-coverage) combines the pinned
MetaCubeX snapshot with reviewed supplements and exclusions.

### Conservative ad blocking

[AdBlockLite, AdBlock and HTTPDNS](docs/rule-sources.md#conservative-ad-blocking)
have distinct sources and routing requirements; they are not interchangeable.

### Migration validation

[Validate consumers](docs/rule-sources.md#migration-validation) against verified
artifacts before changing subscriptions. Retired clients stay outside active discovery.

### Claude supplemental routing

[Claude supplements](docs/rule-sources.md#claude-supplemental-routing) cover
optional telemetry and ASN routing without changing exit selection.

## Policy aggregates

[Policy aggregates](docs/rule-sources.md#policy-aggregates) preserve the exact
member union and each client's rule conditions.

## Egern rule partitions

[Egern partitions](docs/rule-sources.md#egern-rule-partitions) preserve source
order while separating domestic and overseas policy coverage.

## Sources

[Source ownership](docs/rule-sources.md#sources) covers manual rules, catalogs,
upstream declarations, generated airport markers and the pinned compiler.

## Published formats

The [format guide](docs/rule-sources.md#published-formats) documents stable
YAML, MRS and LIST paths, behavior and compatibility exceptions.

## Safety and reproducibility

[Build and validation](docs/build-and-validation.md) explains the workflow's
validation gates, reproducibility checks and bounded build evidence.

## Stash and other non-rule resources

- [AdvertisingLite](Egern/Modules/AdvertisingLite.yaml) and [AdvertisingFull](Egern/Modules/AdvertisingFull.yaml) are alternative native Egern URL filters. Enable one. Keep domain filtering in AdBlockLite. See [sources and regeneration](#advertisinglite).
- [Egern 网络诊断雷达](Egern/Modules/README.md): native widgets combining local/exit IP information, ASN, IPPure risk and service probes, with medium/large layouts and scoped local caching.
- [Stash Network Radar](Stash/Overrides/NetworkRadar.stoverride) adds two homepage exit cards, each showing its last seven successful HTTPS request times. Tap a card for local network details, ASN, IPPure risk, or a fresh measurement. Nine third-party service cards show their configured policy’s observed exit and service response. In standalone profiles, set `proxyPolicy` and any `servicePolicies` overrides in the shared `radar-settings` argument to match local group names.
- `Stash/Overrides/`: reusable Stash modules.
- `Stash/Scripts/`: scripts used by Stash modules.
- `Stash/Rules/`: Stash-specific supplements.
- `Sub-Store/scripts/stash-provider-transform.js`: provider transformation.

### AdvertisingLite

Use [Lite](Egern/Modules/AdvertisingLite.yaml) for daily use. It covers
reviewed launch placements and dedicated ad requests. [Full](Egern/Modules/AdvertisingFull.yaml)
starts with the same rewrites in the same order, including their replies. It adds
reviewed marketing popups, banners, ad assets and SDK reporting. Full can
hide optional offers and may inspect additional application hosts. Enable only
one version. HTTPS inspection applies to the entire listed host, including
ordinary traffic that matches no rewrite. Apps with certificate pinning or
inspection detection may fail. The Lite download path is unchanged. Publishing
a new Lite file there also updates existing subscribers on their next refresh.

[The writer](scripts/generate_advertising_lite.py) reads
[fmz200's blockAds](https://github.com/fmz200/wool_scripts/blob/main/Surge/module/blockAds.module)
([GPL-3.0](Icons/licenses/fmz200--wool_scripts/LICENSE)) and
[ddgksf2013's StartUpAds converted by Walvez](https://github.com/Walvez/surge-startup-ads/blob/main/dist/StartUpAds_Selected.sgmodule).
Both files record the same input hashes. Only selected URL rejections and inline
Map Local responses produce native replies. Ordinary rejections and drops use
HTTP 404. Supported alternatives return a fixed empty, blank, JSON or transparent
image response. The homepage coupon bubble on `mall.meituan.com` alone accepts
a fixed `{"code":0}` reply for an exact upstream statement. Neither module can
edit individual response fields or reproduce a packet drop. No remote response,
script, redirect, DNS, domain policy or HTTP engine setting is imported.

The [review policy](Egern/Modules/Advertising.hosts) pins the exact host ceiling
and the allowed route families on each host. A bare name grants no HTTPS
permission. Each HTTPS rule also requires an explicit declaration by its own
source. Wildcards grant no permission. Only hosts in selected HTTPS rules enter
MITM. The writer's `HTTP_ONLY` table restricts separate cleartext rules by
source scheme, host and path. BabyTree banners and activity popups stay HTTP
only even when the feed also matches HTTPS.
The writer keeps a short list of separately reviewed local HTTPS conditions
cross-checked against Kelee's request filters. These use the same ceiling and
require an exact declaration in at least one current feed. No third download
is needed.

- `open` and `ad` cover reviewed launch and ad delivery routes in both versions.
  `dual` requires evidence from both feeds for the same family in Lite.
- `extra`, `media`, `sdk` and `promo` are Full only. Use `promo` for a
  reviewed marketing placement. Keep adjacent login, order, reward, update
  and page configuration branches out. When a value selects a placement,
  anchor the final value to exclude duplicate or extended parameters.
- A version component marked `v#` can follow upstream versions. Ports,
  query selectors and business IDs stay explicit. Named children of a
  directory require their own review.
- Resolve identical routes per protocol in feed order, with fmz200 first.
  A single-digit version pattern subsumes a redundant literal version.
  The writer checks representative requests for overlaps. Review each new
  mixed expression by branch and test neighbouring business paths before
  adding a permission. A size threshold alone cannot authorize a route.

From the repository root, use Python 3.12 or newer.

```sh
python scripts/generate_advertising_lite.py --snapshot .tmp/advertising --output-dir .tmp/preview
python scripts/generate_advertising_lite.py --snapshot .tmp/advertising --offline --review --output-dir .tmp/preview
python scripts/generate_advertising_lite.py --snapshot .tmp/advertising --offline
python scripts/generate_advertising_lite.py --snapshot .tmp/advertising --offline --check
python -m unittest discover -s tests -p test_advertising_lite.py
python -m unittest discover -s tests -p test_service_routing.py -k independent_ad
```

`--review` lists projected but unapproved source lines and missing approvals.
Inspect those in the snapshot before changing policy. The writer checks input
structure, per-source contributions, output sizes, Full promotion count, host
scope, tier ordering and key paths before staging the pair. It rolls back a
failed file replacement.
[The module workflow](.github/workflows/sync-advertising-lite.yml) checks pull
requests and refreshes both files together on `main` weekly or on manual dispatch.
The ordinary rule builder and `auto-build` remain independent.

## Maintenance entry points

[AGENTS.md](./AGENTS.md) records the `main` / `auto-build` exception, checkout ownership, validation and commit rules. [.github/workflows/sync-rules.yml](./.github/workflows/sync-rules.yml) owns generated publication; [scripts/verify_consumers.py](./scripts/verify_consumers.py) checks downstream subscription paths and behavior.

PO0 official reporting modules belong to [VPS-Toolkit](https://github.com/SchweppesSoda/VPS-Toolkit/tree/main/scripts/po0/nftables/clients), and reusable maintenance workflows belong to [proxy-vps-skills](https://github.com/SchweppesSoda/proxy-vps-skills). Private client configuration and device recovery records remain outside this public repository.

Use ignored `.tmp/` for disposable checks and `.build/` for build/tool caches.
Before cleanup, distinguish disposable output from unique recovery evidence;
see [temporary files and build evidence](docs/build-and-validation.md#temporary-files-and-build-evidence).
