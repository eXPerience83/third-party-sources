# Third-party source archives

Shared archive for corresponding source files required by distributed eXPerience83 project artifacts. Large source archives are stored as [Release assets](https://github.com/eXPerience83/third-party-sources/releases), not Git objects or runtime container layers.

## Initial archive

The initial Ubuntu source set `ubuntu-2406eb4b31c6` is being prepared for Remote Dev Containers. It contains 208 exact installed Ubuntu source package/version pairs. See [the source-access tracking issue](https://github.com/eXPerience83/remote-dev-containers/issues/426) for the scope, evidence and remaining work. A draft is not public source delivery.

Each published set should include a source-pair manifest, original upstream source files, a per-file SHA-256 manifest and an archive checksum. Verify a downloaded archive with `sha256sum -c SHA256SUMS`, then extract into a dedicated directory and verify `sha256sum -c SOURCE-SHA256SUMS` from that directory.

## Scope and retention

- Third-party materials retain their original licenses, copyright notices and rights holders. This archive does not relicense them or grant rights to unrelated material.
- Reuse verified exact source files across projects where appropriate. Preserve applicable source sets for previously distributed artifacts, and record exact binary-to-source mappings. A source-name/version set identifier is not a content hash.
- The archive supplements each project's notices and distribution instructions. It is not a complete license audit, and public Releases alone do not establish every license's access or retention requirements.
- Only reviewed redistributable materials belong here. Private audit logs, credentials, personal data and product data are excluded.
- If a required source is missing or inaccessible, contact the maintainer through the [relevant project issue](https://github.com/eXPerience83/remote-dev-containers/issues/426) or [this archive's issues](https://github.com/eXPerience83/third-party-sources/issues).
