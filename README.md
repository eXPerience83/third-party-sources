# Third-party source archives

Shared archive for corresponding source files required by distributed eXPerience83 project artifacts. Large source archives are stored as [Release assets](https://github.com/eXPerience83/third-party-sources/releases), not Git objects or runtime container layers.

## Initial archive

The initial [Ubuntu source set `ubuntu-2406eb4b31c6`](https://github.com/eXPerience83/third-party-sources/releases/tag/ubuntu-2406eb4b31c6) is published for Remote Dev Containers. All four assets were downloaded without GitHub authentication and matched the local SHA-256 checksums (maintainer terminal verification, 2026-12-05). It contains 208 exact installed Ubuntu source package/version pairs. See [the source-access tracking issue](https://github.com/eXPerience83/remote-dev-containers/issues/426) for the scope, evidence and remaining work. A draft is not public source delivery.

For the Ubuntu set, verify the downloaded archive with `sha256sum -c SHA256SUMS`, then extract into a dedicated directory and verify `sha256sum -c SOURCE-SHA256SUMS` from that directory.

## Python and Berkeley DB

The [Python and Berkeley DB source set `python-build-standalone-20261026`](https://github.com/eXPerience83/third-party-sources/releases/tag/python-build-standalone-20261026) is published. It contains original CPython 3.14.10 and 3.15.2 and Berkeley DB 6.0.19 source archives, plus the pinned Astral build recipe and patch tree. The maintainer verified all five public download hashes on 2026-12-05, including the checksum manifest. See the [version-specific manifest](manifests/python-build-standalone-20261026.json) for provenance and scope. Download all five assets into a directory and run `sha256sum -c SHA256SUMS`. The Ubuntu catalog remains specific to installed Ubuntu package identities; this non-APT set has its own manifest. Additional linked-module and corresponding-source obligations remain subject to review.

## Scope and retention

- Third-party materials retain their original licenses, copyright notices and rights holders. This archive does not relicense them or grant rights to unrelated material.
- Reuse verified exact source files across projects where appropriate. Preserve applicable source sets for previously distributed artifacts, and record exact binary-to-source mappings. A source-name/version set identifier is not a content hash.
- The archive supplements each project's notices and distribution instructions. It is not a complete license audit, and public Releases alone do not establish every license's access or retention requirements.
- Only reviewed redistributable materials belong here. Private audit logs, credentials, personal data and product data are excluded.
- If a required source is missing or inaccessible, contact the maintainer through the [relevant project issue](https://github.com/eXPerience83/remote-dev-containers/issues/426) or [this archive's issues](https://github.com/eXPerience83/third-party-sources/issues).

## Incremental maintenance

The shared [eXPerience-DEV dependency policy](https://github.com/eXPerience83/eXPerience-DEV/pull/14) defines the adoption boundary. Projects should reuse their exact build inventory and compare it with the union of reviewed, publicly accessible source manifests; no separate archive per project or full download on every update.

1. Identify the actual distributed artifact, distro/origin, exact source versions and applicable build/patch identity. Review changed licenses and non-package components separately.
2. Compare against eligible archived sources, including older versions. Match exact identities and verified content; report missing, changed, inaccessible or unverified entries. A draft or failed catalog lookup cannot count as available.
3. Retrieve only missing sources using authenticated upstream metadata, verify original hashes and redistribution scope, and append a new immutable release asset with manifest and SHA-256 evidence. Keep prior required versions; never overwrite existing assets as a routine update.
4. Verify public retrieval and the applicable equivalent-access mechanism. Record the actual binary digest-to-source mapping in the distributing project. Keep the public availability check separate from licensing approval.
5. Reuse existing CI/build and release checks. No extra workflow, paid storage or AI execution is required by default. Source-only distributions and privately built deployments should adopt only the checks appropriate to their actual delivery boundary.

The initial Ubuntu set is published and its public download is verified. See [catalog.json](catalog.json) for its installed-source-pairs scope and verification record. This does not certify complete corresponding-source coverage of any image or resolve all redistribution obligations. Do not treat this README, a version match or the existence of a release tag as proof of availability. The first implementation and acceptance tests are tracked in [Remote Dev Containers #426](https://github.com/eXPerience83/remote-dev-containers/issues/426).

## Automated incremental Ubuntu archive

The **Archive missing Ubuntu sources** workflow handles exact missing Ubuntu 26.04 source versions for the allowlisted Remote Dev Containers main publication jobs. It polls every two hours and on reviewed changes to the archive implementation. An explicit owner dispatch with both package and version blank runs the same discovery. Anonymous job logs returned HTTP 403, but the live PR probe authenticated successfully with the archive repository's own read-only Actions GITHUB_TOKEN (run 47767104522); no extra secret or consumer write token is needed. The discovery job passes only bounded validated source identities to the separate publication job. It never writes to the consumer repository. For manual recovery, set the exact source package/version (and optionally pocket, component or an official snapshot timestamp). A dry run only discovers and compares identities; it never downloads source payloads or writes. Live indexes use the Ubuntu archive keyring; snapshot indexes remain signature/hash checked. Only main and universe are supported. If an exact source has disappeared from live indexes, select its official snapshot explicitly; no latest-version substitution. Unknown catalog/network errors fail closed. No more than five identities or a 1,800 MiB tar per run. Existing source sets are not overwritten or re-downloaded. A partial draft can be resumed only if existing assets match; a public set not yet cataloged can be admitted after exact verification. Concurrent catalog modifications stop the non-forced push. The next fresh consumer publication can reuse the new set. Stable publication remains owner-dispatched; this workflow does not retry or promote images. See #2.
