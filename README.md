# Third-party source archives

Shared archive for corresponding source files required by distributed eXPerience83 project artifacts. Large source archives are stored as [Release assets](https://github.com/eXPerience83/third-party-sources/releases), not Git objects or runtime container layers.

## Initial archive

The initial Ubuntu source set `ubuntu-2406eb4b31c6` has been uploaded as a draft for Remote Dev Containers; all four remote SHA-256 asset digests match local bytes (maintainer terminal verification, 2026-12-05). Public retrieval and redistribution review remain pending. It contains 208 exact installed Ubuntu source package/version pairs. See [the source-access tracking issue](https://github.com/eXPerience83/remote-dev-containers/issues/426) for the scope, evidence and remaining work. A draft is not public source delivery.

Each published set should include a source-pair manifest, original upstream source files, a per-file SHA-256 manifest and an archive checksum. Verify a downloaded archive with `sha256sum -c SHA256SUMS`, then extract into a dedicated directory and verify `sha256sum -c SOURCE-SHA256SUMS` from that directory.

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

The initial Ubuntu set is staged, not an eligible published source set. Do not treat this README, a version match or the existence of a release tag as proof of availability. The first implementation and acceptance tests are tracked in [Remote Dev Containers #426](https://github.com/eXPerience83/remote-dev-containers/issues/426).
