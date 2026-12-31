# Build, validation and evidence

[Repository overview](../README.md) · [Sources and client formats](rule-sources.md)

Run commands from the repository root. The [rule workflow](../.github/workflows/sync-rules.yml)
owns `auto-build`; the [consumer gate](../scripts/verify_consumers.py) checks
downstream subscription paths and behavior. See [migration validation](rule-sources.md#migration-validation)
for client discovery and offline reproduction. Icon checks use the separate [icon guide](../Icons/README.md#local-checks).

## Safety and reproducibility

The `Auto Build Rules` workflow runs for source changes, daily, and manually.
It uses the job's GitHub token to resolve one commit for all MetaCubeX inputs.
The token is scoped to that API request. Rule downloads remain public.

The workflow runs these steps in order.

1. downloads the pinned Mihomo release and verifies its archive SHA256;
2. builds into a temporary directory;
3. checks YAML/LIST equality, MRS round trips, region exclusivity, required
   entities, and forbidden broad domains;
4. loads all MRS files through a minimal Mihomo configuration;
5. repeats the build and requires byte-for-byte identical output;
6. reports changes against the current `auto-build` baseline, emitting advisory
   warnings for shrinkage over 5% or total changes over 20%; percentages do not
   block publication;
7. publishes only changed files without force-pushing.

`reports/Rule-Changes.json` records counts, complete added/removed rules,
whole-set additions/removals, and removed domain rules still covered by a current
suffix. This coverage analysis does not infer equivalence for IP, wildcard,
process or cross-set routing. `reports/Rule-Changes.md` summarizes changed sets
in the Actions job summary. Reports are checksummed and preserved in build evidence.
No percentage exception or manual override is needed for small sets or airports.

The `ip_review` section of the same change report compares the final `IP/*`
and `Address/*` CIDRs with the previous build, including Proxy supplements.
It skips the China reference and its classical address partition, private
ranges in `IP/Private`, and non-CIDR conditions such as ASNs. Each build uses
its own `IP/China`. A change in either set can therefore add a new overlap.
The report also flags new individual prefixes covering at least an IPv4 /16
or IPv6 /32. Splitting existing wide ranges does not trigger another warning.
Without both China snapshots, `ip_review.baseline_available` is false and
no new ranges are inferred. Only additions produce IP warnings. These checks
are advisory and preserve service exceptions and compiled rules.

`reports/Service-Coverage.json` verifies that AI equals the union of
AIGlobal and AppleIntelligence, China covers GeolocationCN and GoogleFCM
covers GoogleGlobal. A covering parent suffix counts for domain inclusion.
An exact host cannot replace a suffix. The report lists the Google rules
left over after comparing the named service sets, with ProxyGFWlist overlap
shown separately for DNS review. These comparisons do not model client
rule order or select an exit. The report is checksummed and archived.

[PublicTracker](rule-sources.md#public-tracker-review) requires domain
YAML and MRS plus an exact-domain LIST. The verifier checks the inventory
against its pinned digest, the MIT notices and potential conflicts with
other generated domain, suffix, keyword and wildcard rules. A collision
requires review even for reference sets. Test actual first matches in clients
separately, including parents, siblings and subdomains as negative cases.

The verifier compares each local service against its source catalog. It
rejects broader reCAPTCHA rules, Xbox suffixes and shared Microsoft updates
in GameDownloadCN. WiFiCalling excludes MCCs 460 and 461. The China set
must retain its existing MCC 460 suffix. The publisher removes retired
artifacts by comparing the previous and current manifest. A superseded
review report can be removed only when its previous published checksum
matches the file.

Download/parse failures, unexpectedly empty sources or non-partition outputs,
required entities, forbidden broad domains, exact aggregate/partition membership,
MRS compilation/loading and reproducibility failures still block the entire
publication. Declared partitions may be empty. Report percentages are
advisory. The [business IP review](rule-sources.md#business-ip-review)
checks registration and routing separately each week. Daily builds verify
the local network policy and every address partition without registry calls.

The published branch also contains `manifest.json`, `SOURCES.json`,
`SHA256SUMS`, the Crypto candidate-review report, and the unsupported-upstream
report. Checksum entries must be unique and well-formed. Windows checkout
line-ending normalization is accepted only for generated text; MRS and other
binary artifacts require an exact byte checksum. The China selection report
hashes its reviewed TOML with Git LF line endings so Windows and Linux
checkouts of one commit can verify each other's builds. Downloaded sources
and the archived input files keep their original byte hashes.

Public sources contain domain/rule data only. They must not include provider
subscription URLs, keys, tokens, or node credentials. BitzNet remains an
ordinary dynamic airport entry here; fake-IP/hosts compatibility is handled by
the private configuration repository’s Provider Compatibility writer rather than this public source.

## Temporary files and build evidence

Use `.tmp/` for local validation output and `.build/` for build/tool caches. Preserve source snapshots needed for reproducing a past run outside the repository before cleanup; a new scheduled update must obtain a fresh source cache.

The build workflow preserves a bounded `public-build-evidence-<run>-<attempt>`
Actions artifact on both successful builds and build failures, for
14 days. It contains public source responses journaled before parsing, their
hashes, source and baseline commit identities, reviewed builder/source files,
the complete baseline LIST inventory and counts, baseline/current source
metadata and change reports when available, and the compiler's actual binary hash plus pinned
version/archive hash. It excludes credentials, arbitrary cache files, raw logs
and compiler binaries. Evidence creation or upload failure blocks publication.
If the baseline journal includes a retired source, evidence records only
the SHA256 of that historical journal in `baseline/SOURCES.json`. Replay
uses the baseline LIST files. The current snapshot and candidate journal
must still pass the full source allowlist.

`scripts/build_evidence.py verify <artifact-directory>` checks the file
inventory, hashes, public-source whitelist, size limits and baseline counts.
`restore <artifact-directory> <new-directory> --compiler <verified-mihomo>`
additionally requires the exact recorded compiler hash, then copies verified
inputs to a new directory. Neither command fetches sources or executes a
compiler/archived script. Inspect artifact provenance and compare its
`source_commit` and archived source hashes with the reviewed source checkout
before executing a replay; internal checksums alone do not establish trust.
Use that checkout's builder with restored `source-snapshot`, restored
`baseline`, the recorded source commit, a new output and `--offline`.
A parsing/fetch failure can leave only a partial input snapshot; the offline
builder must reject any later missing input rather than fetch a replacement.

This artifact is short-term build evidence, not a long-term backup or a
guarantee that a full build can finish. Retain selected incident evidence
separately before expiration.
