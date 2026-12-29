# Legacy source archive migration — deferred, non-destructive

Owner direction (2026-12-08): make future migration possible without delaying product development. The read-only estimator and explicit local staging are implemented; publication and retirement remain separate owner-approved work. Applies initially to existing Ubuntu `installed-source-pairs` sets. Debian/other providers use their own verified provenance.

## Linux 7.0.0-48.48

The [owner's decision in #25](https://github.com/eXPerience83/third-party-sources/issues/25#issuecomment-8177212545) replaces the active `ubuntu-eb3d7eead939` entry with `ubuntu-files-eb3d7eead939`. Retrieve the same three native files from the repository root with `python3 scripts/retrieve_ubuntu.py linux 7.0.0-48.48 ./recovered-linux`. The reader verifies the manifest, file sizes, hashes and descriptor.

The [historical catalog](https://github.com/eXPerience83/third-party-sources/blob/3df2cdbd57eda03018f8d9815e3cabe34590b21d/catalog.json) and the original release's three metadata files remain available. The estimator needs the original catalog and all four assets. After the approved retirement, use the direct reader for this identity. The active catalog must omit the legacy entry because readers check every listed archive for availability. Keep the legacy entry for other sets until their own retirement is approved.

## Preconditions
- Inventory every published legacy catalog entry and the exact binary-digest/source mappings and public links that depend on it. Check the original retention obligations; keep the old public entry and all four release assets, including both checksum manifests.
- Download one legacy set anonymously into a bounded temporary workspace. Confirm the original recorded release digest/size evidence where available, verify `SHA256SUMS`, the catalog-bound `source-pairs.tsv`, and every path in `SOURCE-SHA256SUMS`. Missing/inconsistent evidence stops conversion; do not make a new checksum file stand in for old evidence.
- Inspect tar members before any extraction. Accept only expected regular files (known package/version directory, native filename, no traversal, links or duplicate paths); bound total bytes and member count. Derive exact identity from the .dsc Source/Version, confirm all identities are exactly the catalog set, verify the closure and native names/checksums. Compare with authenticated exact upstream source metadata or preserved acquisition evidence; no substitute latest version.
- Compute per-file size/SHA-256 and match only verified existing direct assets with equal digest and size. Print planned new bytes, reused bytes, existing bytes retained, asset counts, reference changes and expected storage cost. Dry run creates no release, tag or catalog entry.

## Read-only estimator

From a trusted checkout, download the four legacy assets into a dedicated local directory, obtain the SHA-256 of the historical `SHA256SUMS` from independent preserved verification evidence, then run:

```sh
python3 scripts/plan_legacy_migration.py LEGACY_TAG LOCAL_DIRECTORY \
  --checksum-manifest-sha256 PREVIOUSLY_VERIFIED_SHA256
```

The estimator checks the pinned manifest, catalog-bound identities, archive and per-member hashes, native .dsc closure and verified reusable direct locators. It prints a deterministic JSON estimate and does not extract or stage files, write the catalog, create a release or delete anything. Do not derive the required independent pin from the same untrusted download and call it historical proof. If no independent pin is available, recover it from retained evidence or verify against authenticated exact source metadata before trusting the input. The initial operator-created set `ubuntu-2406eb4b31c6` has its own narrowly scoped layout: its SHA256SUMS records the tar only, and the 674 native file paths are `packages/PACKAGE/VERSION/FILENAME`. Its source-pairs manifest is independently catalog-bound; the per-file list must match every regular member of the independently pinned complete tar, including native .dsc closure. No other release can use this single-checksum format. Bounded public inspection in CI 48088344270 confirmed all 208 path identities, one descriptor per identity and the initial logical tar members. Full large-tar validation and recovery of an independent historical checksum pin are still required before real staging of this set. Unsupported layouts fail closed. Batches must respect both the existing identity and byte limits, so the count reported is a lower bound. Local staging requires independent signed-source reauthentication, as described below; publishing still requires provenance/retention approval.

The initial tar also contains root copies of `source-pairs.tsv` and `SOURCE-SHA256SUMS`. When present, both must match the corresponding external files byte for byte. The `ubuntu-7fe494b8b3cf` tar uses the same package path layout with explicit empty directory entries. Only unique ancestors of the declared packages are allowed. Its checksum manifest still binds all three external assets. Neither layout changes the requirements for signed source verification before staging.

## Local staging (no publication)

Add `--stage-output /path/to/new-directory --identity PACKAGE VERSION` to the estimator command (repeat `--identity` for up to five exact identities). Select an official snapshot with `--snapshot YYYYMMDDTHHMMSSZ`, `--pocket` and `--component` when needed. The adapter verifies the entire historical archive first, reauthenticates every selected native filename, size and digest against signed Ubuntu indexes, and stages only digest-addressed new assets and the normal direct-format manifest/plan. The output must be new; errors leave no staged output. No extraction to native paths, remote writes or source execution. An existing direct tag is refused. Reused public locators still require the normal publisher's anonymous exact verification. This deliberately does not automate migration publication; a later owner-approved trusted main workflow must use the existing publisher rather than a second writer.

## Controlled conversion
1. Use the reviewed local staging adapter and existing publisher. Do not bypass identity, hash or .dsc checks. Include provider/build scope in evidence; do not conflate package names across distributions.
2. Prove with a synthetic tar, then a small real historical set in dry-run mode; exercise missing, wrong hash, wrong identity, unsafe member, interrupted transfer, duplicate locator and repeatability.
3. Only after owner approval, publish a direct-format alias/set using the normal main-only publisher; verify anonymous manifest and every distinct public asset byte and complete .dsc closure before catalog admission. Preserve original catalog entries and links. Confirm all current and historical identities remain accessible and each consumer can read both formats.
4. Re-run the historical audit and compare actual storage/network/maintenance cost. The first conversion can increase total storage because old releases remain. It is not a storage saving until reuse justifies it.
5. Any future retirement of a legacy asset needs a separate explicit decision: prove applicable retention/access, all old references and recipient directions, provide durable equivalent access, and establish recovery from verified retained bytes. No automatic deletion, overwrite or destructive migration. Before retirement, roll back by continuing to use the unchanged legacy catalog and assets.

Owning tracker: [Remote Dev #455](https://github.com/eXPerience83/remote-dev-containers/issues/455). Ongoing archive maintenance: #2.
