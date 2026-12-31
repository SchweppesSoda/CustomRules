# Rule sources and client formats

[Repository overview](../README.md) · [Build and validation](build-and-validation.md)

Paths and commands on this page are relative to the repository root.

## Unified client subscriptions

[CustomRules](../sources/upstreams.toml) builds the shared rule sets.
ProxyConfig owns the profile inventory, selectors, priorities and two Stash
HTTPDNS declarations. Validate the actual profiles against the generated
manifest with the [consumer gate](#migration-validation). Keep proxy
subscriptions, modules, icons and geographic databases separate.

Resolve the MetaCubeX `meta` branch once per build. Domain, address, China
and Proxy inputs all use that commit. Use `YouTube` for music and video.
Mihomo and Stash consume domain/IP MRS or classical YAML. Egern consumes
LIST files. Use the same GitHub, Discord and Steam domain sources across
clients. Preserve distinct regional media membership and application rules
where the clients use them.

### Application and address exceptions

Review literal rules against the references below. Reference-only lists
do not enter the build cache. Process names are exact. User agents allow
a single trailing wildcard. OpenAI has one intentional keyword. A
`composed` source includes independent sets and reviewed literals. When
`application_only` is set, keep only UA and process conditions from Dler
and inherit domains from the named source. An inline supplement cannot
supply IP or ASN rules.

- MetaCubeX supplies the main GeoSite and GeoIP data. Review UA prefixes
  against [Dler providers](https://github.com/dler-io/Rules/tree/main/Surge/Surge%203/Provider)
  and BiliBili packages against [Dler Clash](https://github.com/dler-io/Rules/blob/main/Clash/Provider/Media/Bilibili.yaml).
- Project the [FCM list](https://github.com/dler-io/Rules/blob/main/Surge/Surge%203/Provider/Google%20FCM.list)
  into exact device hosts and single-address fallbacks. Prefer the
  [documented hostnames](https://firebase.google.com/docs/cloud-messaging/network-configuration)
  over static IPs. Check Apple Push against the [APNs networks](https://support.apple.com/en-us/102266).
- Use GeoSite for Steam domains and only CIDRs from [Dler Steam](https://github.com/dler-io/Rules/blob/main/Surge/Surge%203/Provider/Steam.list).
  Compare partial announcements with Valve registration and [relay data](https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=570).
- Cross-check YouTube addresses, Spotify, Disney and HBO identifiers against
  [LM-Firefly international services](https://github.com/LM-Firefly/Rules/tree/master/Global-Services).
  Keep the Spotify domain and application rules ahead of Google IP. Keep
  [international iQIYI](https://github.com/LM-Firefly/Rules/blob/master/Global-Services/iQIYI-Intl.list)
  separate from [mainland app identifiers](https://github.com/LM-Firefly/Rules/blob/master/Domestic-Services/iQIYI.list).
  Route `iq.com` to Asian TV before mainland media on both client families.
- Review OneDrive processes, mainland media and music endpoints against
  [ACL4SSR Clash](https://github.com/ACL4SSR/ACL4SSR/tree/master/Clash).
  Tencent Video and NetEase Music start with the narrow Dler media sets.
  Keep shared downloads, ad hosts, unrelated parent domains and broad
  carrier ranges out. The inline compatibility entries for older apps
  are local policy and require review when those clients change.

### Business IP review

The [network catalog](../sources/policies/business-ips.toml) classifies
business addresses. Only `local = true` adds literal CIDRs to a composed
source. `select_from` requires exact upstream prefixes, including the three
YouTube ranges selected from Google. The verifier checks `no-resolve`,
host-only limits, literal boundaries and the address unions derived from
[aggregates](../sources/policy-aggregates.toml) and [partitions](../sources/rule-partitions.toml).
Classify new traffic IP providers before subscription. Private space,
geographic fallback, source selectors and DNS-only use have separate scopes.

Keep the three reviewed mainland iQIYI ranges. A bare `118.26.32.162` falls
inside the mainland network. Only international domains or the two application
IDs establish an international match. Identify BiliBili, Youku, Spotify,
NetEase Music and WeChat by domain or application. Shared networks do not
identify those services. Keep Stash's ordered HTTPDNS lists separate.
`118.89.204.198/32` must not cover adjacent Tencent Cloud addresses.

Run the [shared reviewer](../scripts/check_business_ips.py) from the root
against a verified build. Use a new cache directory for each online run.

```sh
python -B scripts/check_business_ips.py --output .tmp/build-a --cache .tmp/network-data --report .tmp/business-ips.json
```

The read-only [weekly job](../.github/workflows/review-business-ips.yml)
uses published rules. Use `--offline` to replay a fresh cache. Compare
older versions with their own reviewed code and frozen sources. The current
verifier always checks the active policy contract.

- Check each range against [RIS IPv4 and IPv6 data](https://ris.ripe.net/docs/ris-whois/)
  and all five regional delegation files. Each interval uses the longest
  visible prefix, keeping all origins on ties. Exact-route policies also
  check all observed child announcements. Ignore internet default routes.
  The report names uncovered ranges, an example route per effective origin
  and its peak peer count. Peer counts describe visibility in the snapshot.
  Counts for active lists and for upstream components overlap. Use
  `summary.active_review` for distinct active CIDRs and `summary.review_distinct`
  for the union including upstream components. Check service documentation
  such as [Telegram's list](https://core.telegram.org/resources/cidr.txt)
  and RPKI authorizations before acting on sparse routes. A single missing
  announcement does not justify deleting a registered service range.
- Fetch RDAP records for dedicated lists and HTTPDNS endpoints. Compare
  organization handles, network names and origin ASNs where specified.
  HTTPDNS is a multi-operator policy. Registration cannot confirm that an
  individual address currently serves a resolver.
- For the large Google and Proxy lists and the latter's individual components,
  use bulk delegation coverage and origin checks. The report records allocation
  ID matches within each registry, AS descriptions and intersections with
  Google's [network](https://www.gstatic.com/ipranges/goog.json) and
  [cloud](https://www.gstatic.com/ipranges/cloud.json) lists. A missing ID
  match does not establish a change in ownership. A matching network does
  not prove exclusive use by a product.
- Routing and RDAP evidence expire after 24 hours. Other bulk inputs expire
  after 96 hours. Missing required evidence, controlled registration
  mismatches and exact-list violations fail the review. For fixed prefixes
  with approved ASNs, allocation gaps, unexpected origins and missing routes
  also fail. Other findings produce one deduplicated summary and a detailed
  report. `--strict` fails on any finding. Registry and BGP queries run
  separately from daily builds.

### Shared China coverage

`China` retains MetaCubeX `cn.list` coverage and adds uncovered domain rules
from the 18 reviewed sources in `sources/upstreams.toml`'s `china_supplement`.
The CN base, candidates, overseas tags and ad tags use one immutable MetaCubeX
commit resolved on each scheduled build. Missing or empty classifier inputs
fail the build. `sources/policies/china-supplement.toml` excludes deferred and
foreign/shared-service domains and protects existing ad, HTTPDNS and dedicated
policy sets, including protected children beneath a proposed parent suffix.
Exact DOMAIN rules retain their exact-match semantics; this is an upstream
classification supplement, not proof of domestic hosting for every service.

All YAML/MRS/LIST outputs use the same selected rules. `Classical/China`
inherits the resulting domain coverage, plus WeChat and MicroMessenger UA
prefixes and the resolver hosts `101.32.104.104/32` and `119.28.28.28/32`.
Do not extend the resolver policy to surrounding cloud addresses. Client
rule order and DNS use still determine the effect (including Egern's China DNS
selection). Private client profiles are audit targets, never builder inputs.
The daily workflow fetches fresh inputs, verifies selection, then reproduces
the build offline before publication. `reports/China-selection.json` records
source hashes, selected rules and exclusions for verification, not routing.

### Conservative ad blocking

- `AdBlockLite`, the default, uses HaGeZi Multi Light from the
  [official build mirror](https://hagezi-mirror.dnsbunker.org/wildcard/light.txt).
  This low-interference tier covers ads, tracking, metrics, telemetry and
  some badware. The build reads the wildcard file once per snapshot. The
  evidence allowlist accepts only that file on the mirror.
  Wildcard entries preserve root and subdomain coverage in
  every client; keyword/IP/rewrite rules are not imported.
  Each build removes blockers whose match space overlaps `HTTPDNS`, including
  broader parent suffixes, plus shared-service protections declared in
  `sources/policies/adblock-lite.toml`. Exclusions do not force traffic DIRECT:
  the normal client policy still decides routing. Zero false positives is not
  guaranteed; this is a compatibility-oriented default, not an ads-only list.
- `AdBlock`: the unchanged full MetaCubeX category, available as an alternative.
  It is a different source, not a superset of HaGeZi Light. Do not stack them.
- `HTTPDNS`: the deduplicated domain union of MetaCubeX `httpdns` and
  `category-httpdns-cn`. Clients default to DIRECT and retain an opt-in REJECT
  selection. The [Stash supplement](../Stash/Rules/HTTPDNS.Block.list)
  uses reviewed [HTTPDNS endpoints](https://github.com/VirgilClyne/GetSomeFries/blob/main/stoverride/HTTPDNS.Block.stoverride),
  four MetaCubeX suffixes and the music host shared with
  [Loon Extra](../Stash/Rules/HTTPDNS.Loon-Extra.list). It precedes Loon Extra
  and the domain set. The client supplies the HTTPDNS policy. Independent
  rewrites and saved selections remain under separate client controls.

Both ad variants and HTTPDNS emit `Mihomo/<Name>.yaml/.mrs` and
`Surge/<Name>.list`. All formats are generated from the same selected rules.
HaGeZi-derived outputs retain attribution and the GPL-3.0 license. The
`reports/AdBlockLite-Upstream.txt`, `AdBlockLite-Excluded.txt`, and
`AdBlockLite-LICENSE.txt` files preserve the original source snapshot, exact
exclusions and license on `auto-build`; they are not routing subscriptions.

### Migration validation

Build and publish artifacts before switching client subscriptions. Run the
ProxyConfig read-only gate against the candidate to check URLs, artifact
existence and provider behavior. It uses the validator from this repository
and separately verifies both independent Stash HTTPDNS providers. The basic
validator alone flags those two external declarations.

```text
python ../ProxyConfig/tools/check_rule_sources.py --validator scripts/verify_consumers.py --proxyconfig-root ../ProxyConfig --output <verified-build> --include-generated
```

Its required canonical inventory is Mihomo Mobile/OpenWrt/Safe, Stash, and
Egern Full/Lite. `--include-generated` adds OpenWrt Home. Retired Loon profiles
and the retired Egern SH/GZ derivatives are outside active discovery.

Source provenance and hashes remain in `SOURCES.json`. A fresh per-run
`--source-cache` captures inputs; the second build uses the same cache with
`--offline`. Never reuse an old cache for a new scheduled update. The CI also
verifies the final publication tree and skips copying byte-identical files.

Build evidence records the compiler binary and its platform's archive lock.
Linux CI uses the default `linux_amd64`; local Windows evidence capture passes
`--compiler-platform windows_amd64` to `scripts/build_evidence.py capture`.
Unknown platforms and metadata that differs from the source lock are rejected.

### Claude supplemental routing

`ClaudeSupplement` supplies optional Datadog telemetry routing. Browser
intake uses separate registered domains; wildcard rules cover regional names
and their subdomains without pinning one region such as US5. This set emits
classical YAML/LIST, retaining wildcard semantics rather than projecting them
into a domain MRS. These shared domains also affect other applications;
telemetry coverage is not evidence of a fix for a Claude region error.

`IP/Claude` follows MetaCubeX `asn/AS399358.list` through the existing CIDR
pipeline and emits IP-only YAML/MRS/LIST. The official API/Console inbound
prefixes are a subset of ASN coverage; this is not a list of every Claude web
or third-party endpoint. Clients route it to `Anthropic` after domain rules and
before broad IP rules, using `no-resolve`.

These sets do not change QUIC or exit selection. Existing higher-priority
private, manual and blocking policies still take precedence.

## Policy aggregates

[`sources/policy-aggregates.toml`](../sources/policy-aggregates.toml) defines the
client-facing unions for rules that share a final policy. The builder combines
the listed source sets, removes exact duplicates, and preserves every other
match condition. `manifest.json` records the policy and source members, and the
verifier requires each aggregate to equal that literal member union.

| Final policy | Mihomo / Stash | Egern |
| --- | --- | --- |
| Asian TV | `Policy/AsianTV` | `NonIP/Policy/Classical/AsianTV` |
| Global TV | `Policy/GlobalTV` | `Policy/Classical/GlobalTV` |
| CN Mainland TV | `Policy/CNMainlandTV` | `NonIP/Policy/Classical/CNMainlandTV` and its later `Address/` partition |
| Steam | `Policy/Steam` | `Policy/Steam` and later `Address/Policy/Classical/Steam` |
| Apple Media | `AppleTV` and `AppleMusic` domain sets | Same two domain sets |

Apple Media uses the two independent domain sources, in order, ahead of
Apple CN. Egern Lite maps both to Apple. The legacy `Policy/Classical/AppleTV`
aggregate stays available for older clients. It includes News and application
conditions that the domain-only media route deliberately omits.

The two families preserve the existing clients' different source membership.
They are not interchangeable domain-only projections of one larger list.
Netflix, YouTube, Spotify and Disney keep their independent policies. Service
IP rules retain their later position; rules targeting the same policy at
different priorities must not be merged across intervening rules.

Every aggregate emits YAML and LIST. Pure-domain aggregates also emit MRS;
mixed aggregates retain classical YAML/LIST rather than dropping keywords, IPs
or other conditions. For example, `Policy/GlobalTV` is domain-only while
`Policy/CNMainlandTV` currently contains mixed rules. Use manifest behavior,
not the directory name, to choose the client provider type.

Retain paths used by previous profiles while clients switch. In particular,
older profiles may still request `Classical/GitHub`, `Classical/Discord`,
`NonIP/Policy/Classical/Steam` and empty address partitions. Do not subscribe
new profiles to empty partitions. Check both active and rollback profiles
before removing a path.

Run the normal unit tests, two builds from one fresh input snapshot, and
`scripts/verify_build.py`. Publish and verify the new `auto-build` assets before
switching client URLs. The private configuration repository prepares and
validates candidate profiles, preserves source hashes, and owns client rollout.

### Egern rule partitions

[`sources/rule-partitions.toml`](../sources/rule-partitions.toml) declares the
Egern sources that also publish `NonIP/<source>` and `Address/<source>` under
both `Surge/` (LIST) and `Mihomo/` (YAML). For example, the China LIST pair is
`Surge/NonIP/Classical/China.list` and `Surge/Address/Classical/China.list`.
The builder partitions each finished source independently, after China domain
inheritance and policy aggregation. Each side preserves its source's
membership. Common service sets can be reused across client families.

`NonIP` retains DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-WILDCARD,
USER-AGENT, PROCESS-NAME and URL-REGEX conditions. `Address` retains IP-CIDR,
IP-CIDR6 and IP-ASN conditions. Each side preserves its source's order and
literal options after the existing stable deduplication. Unknown types and
compound rules fail the build rather than being guessed into `NonIP`.
Client configurations place the non-address side with the corresponding
business rules and the address side in their later address section.

Both sides retain `classical` manifest behavior to preserve flags; ASN and
other address rules are never projected into an IP-only MRS. A nonempty,
pure-domain `NonIP` side additionally receives MRS with `mrs_behavior=domain`.
Empty sides still publish an explicit `payload: []` YAML and a comment-only
LIST, with `rule_count=0` and no MRS. The manifest's `partition` field records
the original `source`, `part` (`non_ip` or `address`) and `clients` (`Egern`).
Verification requires both exact source subsequences and their disjoint union
to equal the full source, including China additions, keywords and user agents.
The declaration, counts and manifest are included in the normal build evidence,
checksums and publication workflow. Publish and verify those assets before
deploying consumer URL changes.

## Sources

- `sources/manual/` contains reviewed classical rule sources such as
  MyDirect, MyDirectSub, MyProxy, Emby, AirportServers, and AirportServersCTC.
  Every `sources/manual/*.yaml` file is discovered automatically by
  `scripts/build_rules.py` and emits `Mihomo/<name>.yaml` plus
  `Surge/<name>.list`; every manual source always provides these YAML/LIST
  artifacts. MRS output follows the builder's existing eligibility logic.
- `sources/manual/GeminiSupplement.yaml` supplies exact-host compatibility
  additions to both `AI` and `AIGlobal`: `www.google.com`,
  `webchannel-robinfrontend-pa.googleapis.com`, and
  `optimizationguide-pa.googleapis.com`. Requests from other features using
  these same hosts also follow the AI policy, including Google Search on
  `www.google.com`; sibling hosts and other Google APIs keep their existing rules.
- `sources/manual/AirportServers.yaml` is the generic airport node-domain
  source. Private provider-sync automation may replace only the text between
  the exact `# BEGIN AUTO-GENERATED PROVIDER DOMAINS` and
  `# END AUTO-GENERATED PROVIDER DOMAINS` markers. Manually protected entries,
  including the OixCloud entries, remain outside that block.
- `sources/manual/AirportServersCTC.yaml` is the CTC-only source. The
  `ctcxianyu.com` and `525536.xyz` suffix rules are protected manual entries;
  any additional CTC provider domains must be emitted inside its marked
  dynamic block. `oss.ctc.lol` is intentionally not pinned and may only be
  supplied dynamically. Both AirportServers sources are DNS-only and accept
  `DOMAIN`/`DOMAIN-SUFFIX` rules; their builder input and generated YAML/LIST
  outputs reject empty inventories, IP-CIDR/IP-CIDR6 and other non-domain rules.
  Percentage changes are advisory for these inventories and other rule sets.
  IP rules remain
  valid in unrelated classical sources such as `MyDirect.yaml`. The private
  synchronizer emits every live hostname as a `DOMAIN-SUFFIX` for its
  registrable root using an offline Public Suffix List, including public and
  private suffixes; provider-specific allowlists are not required.
- `sources/catalog/crypto.toml` is the entity-level Crypto catalog. Its scope
  is trading accounts, custody, wallets, fiat on/off ramps, and Crypto Cards.
- `sources/catalog/banking.toml` is the entity-level Banking catalog with
  mutually exclusive regions.
- `sources/upstreams.toml` is the only registry for permitted remote sources.
  Every set declares its parser and `domain`, `ipcidr` or `classical` behavior.
  `merge_manual` keeps the reviewed union for Emby, Speedtest, SteamCN and GameDownload.
  The two Google Fiber speedtest hosts are exact matches. Preserve Netflix
  priority for `fast.com`. The SteamPipe download host joins the existing
  Steam aggregates without changing the mainland download sets.
  [SteamCN](../sources/manual/SteamCN.yaml) adds only two exact Baishan hosts
  marked Steam in [the upstream game catalog](https://github.com/v2fly/domain-list-community/blob/master/data/category-game-platforms-download).
  Match SteamCN before GameDownloadCN, then MicrosoftCN. GameDownloadCN keeps
  the two exact Xbox asset hosts. Its `microsoft_exact` exclusions leave shared
  Windows delivery with MicrosoftCN. Do not assign all of Xbox Live or all
  Microsoft downloads to a game policy.
- `GitHub` supplements the MetaCubeX list with exact GitHub Actions storage
  hostnames. Review `domains.actions` in the [GitHub Meta API](https://api.github.com/meta)
  and the [storage endpoint announcement](https://github.blog/changelog/2026-10-22-meta-api-endpoints-updated-for-actions-blob-storage/)
  before changing `sets.GitHub.actions_blob_ranges` in `sources/upstreams.toml`.
  The inclusive ranges 0–19, 30–49 and 100–199 generate 140 exact
  `productionresultssa<N>.blob.core.windows.net` entries. The existing
  `Classical/GitHub` provider inherits them. Verification rejects missing
  hosts and broader matches. The reviewed ranges travel with build evidence
  so replays require no additional network input.
- `GoogleFCM` combines the MetaCubeX mtalk list with the exact device endpoints
  from the mixed source already registered for `IP/GoogleFCM`. The address
  provider keeps only its IP entries. Check proposed changes against the
  [FCM device network requirements](https://firebase.google.com/docs/cloud-messaging/network-configuration).
  Keep sender APIs, account login and shared Google API suffixes outside the
  push policy. `GoogleGlobal` remains available for existing clients.
- [Google coverage review](#google-coverage-review) distinguishes the
  limited additions from hostnames still left to client fallback.
- [PT sources](../sources/catalog/pt.toml) publish `PT` (domain YAML, MRS
  and LIST) for reviewed sites and first-party tracker subdomains.
  `Classical/PTDownload` contains only exact local executable names in
  YAML and LIST. Apply this before the site policy where the local process
  is visible. Do not infer peer connections from tracker domains, port
  ranges or a generic HTTP downloader. A gateway cannot see clients'
  process names. Dedicated source addresses belong in private profiles.
- [PublicTracker](#public-tracker-review) keeps exact public announce hosts
  separate from PT site suffixes. Place it after other domain services
  and before address rules, using the existing PT policy.
- [Operator codes](../sources/catalog/epdg.toml) generate `WiFiCalling`
  (domain YAML, MRS and LIST). Each MCC and left-padded MNC identifies one
  exact `epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org` hostname per
  [3GPP TS 23.003](https://www.etsi.org/deliver/etsi_TS/123000_123099/123003/18.05.00_60/ts_123003v180500p.pdf#page=86).
  Exclude mainland MCCs 460 and 461 from the catalog, including future
  allocations. China already covers the MCC 460 suffix. Do not add a new
  China override for MCC 461. Other 3GPP services, emergency
  identifiers and unknown gateways follow normal routing. This inventory
  does not indicate active Wi-Fi calling, eligibility or real DNS answers.
  To refresh, compare the cited ITU code pairs with AOSP mccmnc tuples,
  pad MNCs to three digits, and review changes before amending the catalog.
  New carrier allocations and proprietary gateway names may be absent.
- TikTok automatically follows MetaCubeX `geosite/classical/tiktok.yaml`.
  Its existing `Mihomo/TikTok.yaml` and `Surge/TikTok.list` URLs retain
  classical rule syntax for deployed clients; domain-only data also emits MRS.
  DouYin follows the separate MetaCubeX `geosite/douyin.list` source. Broad
  ByteDance suffixes are not manually merged into the TikTok set.
- `sources/toolchain.toml` pins the Mihomo compiler release and archive
  SHA256.

Large upstream collections are candidate sources only. Unknown components and
unmapped domains are written to
`reports/Crypto-Unmapped-Candidates.txt` on `auto-build`; they are never
promoted automatically.

## Public tracker review

The [catalog](../sources/catalog/public-tracker.toml) pins selected `full:`
entries from [V2Fly](https://github.com/v2fly/domain-list-community/blob/4cd51a28285acfbbc095d6e1d92dd625b9e365f0/data/category-public-tracker)
under the [MIT license](../sources/licenses/V2Fly-MIT.txt). Only this reviewed
host inventory feeds daily builds. `Mihomo/PublicTracker.yaml` and
`Surge/PublicTracker.list` include the notice. Distribute
`reports/PublicTracker-LICENSE.txt` alongside `Mihomo/PublicTracker.mrs`.

The two pinned URL lists in the catalog provide a cross-check. XIU2 uses
ngosang among its sources, so overlap does not establish independent
confirmation or availability. Neither URL list is redistributed. The review
compares hostnames and requires a shared scheme and port on `/announce` for
each accepted host. It never resolves or probes tracker endpoints.

- Of 77 shared hostnames, 48 match V2Fly exact entries outside the bootstrap
  section. Excluding the three existing China and ProxyGlobal matches leaves
  45. Only 25 of those start with `tracker.`.
- Exclude `tracker.playground.ru` and `tracker.qu.ax` conservatively because
  their parent domains also serve unrelated uses. The `uk` suffix in
  `Classical/ProxyGFWlist` is a reference-only warning for
  `tracker.evergarden.uk`. The seven client profiles do not route this host
  through that list. The first inventory therefore contains 22 names.
- The rule covers any connection to a listed hostname if a client can see
  the name. There are no suffix, IP, protocol or port matches. This cannot
  identify peers, DHT, or direct-IP announces. Keep DNS and final fallback
  unchanged. Remove this single consumer to undo the public tracker policy.

To reproduce the review, save the three raw files from the catalog under
`.tmp/tracker-review/` as `v2fly`, `ngosang` and `xiu2`. Run
`python scripts/review_public_trackers.py .tmp/tracker-review`. The
[offline checker](../scripts/review_public_trackers.py) verifies the pinned
digests and compares both admitted and excluded candidates. Review any
changes to licenses, hosts, exclusions and client precedence before updating
the pins and the sorted host digest. Keep the previous catalog on failure.

## Google coverage review

The [Google source](https://github.com/v2fly/domain-list-community/blob/master/data/google)
marks all 19 reviewed residuals `@cn`. This tag alone cannot verify reachability,
current use or the correct policy. The table records routing decisions for
the reviewed names. The categories of deferred names are tentative.

| Scope | Names | Decision |
| --- | --- | --- |
| [Navigation](https://www.265.com/) | `265.com` | China candidate suffix subject to all [existing exclusions](../sources/policies/china-supplement.toml) |
| [reCAPTCHA alternative widget host](https://developers.google.com/recaptcha/docs/faq) | `recaptcha.net`, `www.recaptcha.net` | Two exact hosts in ProxyGlobal via [google_review](../sources/upstreams.toml), independent of DNS and FCM |
| Unverified regional widget names | `recaptcha-cn.net`, `www.recaptcha-cn.net` | No evidence these host the same widget, retain fallback |
| Regional API and static resource candidates | `googleapis-cn.com`, `googleapps-cn.com`, `gstatic-cn.com` | Usage and local connectivity unverified, retain fallback |
| Shared content delivery candidates | `gvt1-cn.com`, `gvt2-cn.com` | Suffixes may affect unrelated subdomains, retain fallback |
| Flight service candidates | `avail.googleflights.net`, `qpx.googleflights.net`, `googleflights-cn.net` | Route by current fallback until the use of each endpoint is established |
| Ad or redirect candidates | `clickserve.cc-dt.com`, `dartsearch-cn.net` | No blanket block or direct exception |
| Unclassified names | `apps5.oingo.com`, `gongyichuangyi.net`, `www.destinationurl.com`, `www.pxcc.com` | Current ownership and use unverified, retain fallback |

`reports/Service-Coverage.json` tracks the residual inventory as upstream
membership changes. Preserve the Google resolver rules independently.

## Published formats

Crypto and Banking are published in all three formats:

```text
Mihomo/Crypto.yaml
Mihomo/Crypto.mrs
Surge/Crypto.list
Mihomo/Banking.yaml
Mihomo/Banking.mrs
Surge/Banking.list
```

Banking is also published as `Global`, `NorthAmerica`, `Europe`,
`HongKongMacau`, `Singapore`, `JapanKorea`, `MiddleEast`, and `Other`
under `Mihomo/Banking/` and `Surge/Banking/`. The aggregate is validated as
the exact union of the eight regions. Place `Banking/HongKongMacau` before
`Banking` when using the regional policy. It includes the regional HSBC,
Citi, Standard Chartered, DBS and Macau bank domains. Its [catalog](../sources/catalog/banking.toml)
also covers independent AlipayHK, WeChat Pay HK, Octopus, Tap & Go and Macau
Pass wallet domains. PayMe inherits `hsbc.com.hk`. The HK/Macau provider
must precede China because `alipay.hk` and `alipayhk.com` are also present
there. Shared mainland payment and messaging domains stay outside Banking.
The international
roots `hsbc.com`, `citi.com`, `sc.com`, `standardchartered.com` and
`dbs.com` stay in Global. Cross-region parent/child conflicts fail the build.

Mainland `worldfirst.com.cn` is excluded from Banking and follows domestic
rules. The global `sc.com` suffix remains in Banking; consumers must route
`cn.sc.com` and its subdomains directly before broad Banking/global proxy
rules. Maintained full/Safe profiles use the earlier `MyDirect` set; Egern
Lite, which does not subscribe to `MyDirect`, carries the same narrow local
exception. Domain-only MRS cannot express a parent suffix minus one child.

Pure-domain sets also receive MRS output. Classical sets retain their existing
YAML/LIST semantics. Service-domain sets are published at
`Mihomo/<Service>.yaml/.mrs` and `Surge/<Service>.list`; service IP sets use
`Mihomo/IP/<Service>.yaml/.mrs` and `Surge/IP/<Service>.list`. IP YAML/MRS files
use `ipcidr` behavior and LIST files use `IP-CIDR`/`IP-CIDR6` with
`no-resolve`.

`IP/Proxy` is the exact address union of MetaCubeX full GeoIP `cloudflare`,
`cloudfront`, `facebook`, `fastly`, `google`, `netflix`, `telegram`, and `twitter`,
minus its CN collection, followed by the existing 666OS Proxy IP supplement.
Each fresh build resolves one immutable MetaCubeX commit for all eight inputs
and CN; later builds resolve a new snapshot. The compatibility supplement is
added after subtraction, so CN filtering never silently removes existing
supplement coverage. Dedicated service IP rules keep their earlier priority.
Shared CDN/cloud addresses may also match unrelated sites.

The `reports/IP/Proxy-selection.json` artifact records the exact input bodies,
URLs, hashes and snapshot commit. Verification recomputes the selection and
requires every IP LIST entry to retain `no-resolve`; Mihomo/Stash consumers
retain it on the calling RULE-SET, and Egern retains the shared LIST flags.
The report is evidence, not a client subscription. Percentage changes are
reported for review; IP selection and routing constraints remain mandatory.

The generated `Emby` set is the normalized, de-duplicated literal union of
`sources/manual/Emby.yaml` and MetaCubeX `category-emby`. Unsupported classical
types found while splitting mixed upstreams are retained for review in
`reports/Unsupported-Upstream-Rules.txt`; they never enter a domain or IP
artifact silently.
