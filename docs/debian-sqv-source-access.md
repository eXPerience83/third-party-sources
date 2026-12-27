# Debian sqv source-access evidence (2026-12-08)

This record concerns one actually public AMD64 News Bulletin image, `ghcr.io/experience83/news-bulletin-playlist@sha256:da7d53cac8df77ecce14857485170aaba11d6b7496774df0e69886212383507d`, not every current or historical image. It is an evidence/retrieval guide, **not an assertion that upstream links alone satisfy distribution obligations or that these source records constitute complete corresponding-source and relinking coverage**.

On 2026-12-26 the [verified pilot](https://github.com/eXPerience83/third-party-sources/issues/6#issuecomment-8087449364) published the [principal source set](https://github.com/eXPerience83/third-party-sources/releases/tag/debian-trixie-files-3b883eea9080) for `rust-sequoia-sqv 1.3.0-3`. Use the [pinned manifest](https://github.com/eXPerience83/third-party-sources/blob/0e44b423356052230d5da696866c86006c668386/manifests/debian-trixie-files-3b883eea9080.tsv) and the [anonymous reader](#recover-a-cataloged-identity). The [News distribution record](https://github.com/eXPerience83/news-bulletin-playlist/issues/738#issuecomment-8087468233) identifies the later public image. The other 65 identities remain outside this pilot.

## Verified facts

- Installed binary `sqv 1.3.0-3+b2 amd64`, source `rust-sequoia-sqv 1.3.0-3`; source copyright LGPL-2.0-or-later.
- Six distinct exact Built-Using identities, also present in Static-Built-Using; another 59 exclusively Static-Built-Using. The scope is taken from the immutable public image, not a private audit.
- [Real acceptance 48090210701](https://github.com/eXPerience83/third-party-sources/actions/runs/48090210701) acquired all 66 exact native source sets via authenticated official Debian Trixie main/updates/security APT indexes and independently verified file sizes, SHA-256 and .dsc identities/closure. All were available on that date. 87,457,374 bytes for sqv + six Built-Using, 7,715,127 for the other 59; 95,172,501 total. Temporary source files were discarded; no source code was executed.
- Debian keyring version 2025.1, 55,918 bytes, SHA-256 `506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017` matched both the digest-pinned official Python Debian base and the public News image. The pin is a recorded observation, not an independent Debian signing-key trust root or a requirement to freeze that keyring indefinitely.

## Retrieve exact versions

Use a Debian Trixie environment with the official trusted Debian archive keyring and enabled authenticated `deb-src` entries for trixie, trixie-updates and trixie-security (main). Do not disable signature checks or substitute the latest version. Run as an ordinary user in an empty directory, for example:

```sh
apt-get update   # only if authorized to update that environment's indexes
apt-get source --download-only --only-source 'rust-sequoia-sqv=1.3.0-3'
```

If updating the system indexes requires administrator privileges, use the isolated shared archivador's `probe-source` / local `prepare` instead; it does not modify global APT configuration. Repeat with the exact pairs below, separate output per identity. For older versions, use an explicit [official Debian snapshot](https://snapshot.debian.org/) and signed index for that version. A missing version requires investigation. Compare native filenames/sizes/SHA-256 from the signed exact source record and the .dsc component closure. The existing shared local preparation implements these checks. Do not execute or build downloaded code merely to check availability.

### Recover a locally prepared identity

`probe-source` checks the signed record. `prepare` acquires files and may reuse a public original. Its local output holds digest-named assets, a manifest and a plan. To restore native filenames for one identity, point the reader to the trusted output of that preparation. It checks the plan and manifest, verifies each local asset, fetches any reused files anonymously at their recorded release locators and verifies the .dsc closure.

From a trusted checkout of the archive, run this command in the checkout. Adjust the preparation path if needed.

```sh
python3 scripts/archive_ubuntu.py retrieve-debian --distribution debian \
  --package rust-sequoia-sqv --version 1.3.0-3 --prepared ./prepared --output ./sqv-source
```

### Recover a cataloged identity

When `prepare` reports an already archived identity it creates no output. From a trusted checkout of the archive containing the published catalog entry, use the anonymous reader instead. Supply a new directory under a writable parent. For the cataloged sqv source:

```sh
python3 scripts/archive_ubuntu.py retrieve-debian --distribution debian \
  --package rust-sequoia-sqv --version 1.3.0-3 --output ./sqv-source
dpkg-source -x ./sqv-source/*.dsc ./sqv-unpacked
```

The reader checks the public manifest against the catalog SHA-256, selects one exact Trixie main identity and follows each release locator, including reused originals. It restores native filenames only after checking sizes, hashes, the descriptor identity and all component hashes. Missing or ambiguous identities, unavailable assets and inconsistent bytes stop recovery. A successful extraction establishes access to these files. Assess the build, relinking and notice requirements separately.

### sqv and Built-Using (7)

```text
rust-buffered-reader 1.3.1-2
rust-nettle 7.3.0-1
rust-nettle-sys 2.3.1-1
rust-sequoia-openpgp 2.0.0-2+deb13u1
rust-sequoia-policy-config 0.8.0-1
rust-sequoia-sqv 1.3.0-3
rustc 1.85.0+dfsg3-1
```

### Static-Built-Using only (59)

```text
rust-aho-corasick 1.1.3-1
rust-anstream 0.6.15-1
rust-anstyle 1.0.8-1
rust-anstyle-parse 0.2.1-1
rust-anstyle-query 1.0.0-1
rust-anyhow 1.0.95-1
rust-argon2 0.5.3-1
rust-base64 0.22.1-1
rust-base64ct 1.6.0-1
rust-bitflags 2.8.0-1
rust-blake2 0.10.6-3
rust-block-buffer 0.10.4-1
rust-cfg-if 1.0.0-1
rust-chrono 0.4.39-2
rust-clap 4.5.23-1
rust-clap-builder 4.5.23-1
rust-clap-lex 0.7.4-1
rust-colorchoice 1.0.0-1
rust-cpufeatures 0.2.16-1
rust-crypto-common 0.1.6-1
rust-digest 0.10.7-2
rust-dyn-clone 1.0.16-1
rust-generic-array 0.14.7-1
rust-getrandom 0.2.15-1
rust-iana-time-zone 0.1.63-1
rust-idna 1.0.3-2
rust-idna-adapter 1.1.0-1
rust-idna-mapping 1.0.0-1
rust-lalrpop-util 0.20.0-1
rust-lazy-static 1.5.0-1
rust-libc 0.2.169-1
rust-linux-raw-sys 0.4.14-1
rust-memchr 2.7.4-1
rust-memsec 0.7.0-1
rust-num-traits 0.2.19-2
rust-password-hash 0.5.0-1
rust-rand-core 0.6.4-2
rust-regex 1.11.1-2
rust-regex-automata 0.4.9-2
rust-regex-syntax 0.8.5-1
rust-rustix 0.38.37-4
rust-serde 1.0.217-1
rust-sha1collisiondetection 0.3.2-1
rust-smallvec 1.13.2-1
rust-strsim-0.10 0.10.0-4
rust-subtle 2.6.1-1
rust-terminal-size 0.4.1-2
rust-thiserror 2.0.11-1
rust-thiserror-1 1.0.69-1
rust-tinyvec 1.6.0-2
rust-tinyvec-macros 0.1.0-1
rust-toml-0.5 0.5.11-4
rust-typenum 1.17.0-3
rust-unicode-bidi 0.3.17-1
rust-unicode-joining-type 1.0.0-1
rust-unicode-normalization 0.1.24-1
rust-utf8-iter 1.0.4-1
rust-utf8parse 0.2.1-1
rust-xxhash-rust 0.8.15-1
```

## Remaining obligations and boundaries

[Debian Policy section 7.8](https://www.debian.org/doc/debian-policy/ch-relationships.html#additional-source-packages-used-to-build-the-binary-built-using), [Debian sqv source and packaging](https://sources.debian.org/src/rust-sequoia-sqv/1.3.0-3/), and [LGPL terms](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html) inform the review. The availability check covers the declared source identities; it does not establish an independently reproducible binary build, actual embedded file scope, complete attribution or a legally sufficient delivery mechanism. Determine the applicable source/rebuild/relink and notices for the redistributed binary, including static components and build inputs as needed; keep exact versions and a durable access path for the affected image digest. Do not automatically archive every declared identity or automatically exempt static-only identities. Each additional Debian batch needs explicit scope acceptance and owner authorization. [The two records may cover several batches](../README.md#debian-trixie-acquisition-and-manual-publication), with one dispatch and receipt each. Track outstanding decisions in [Sources #6](https://github.com/eXPerience83/third-party-sources/issues/6) and [News #738](https://github.com/eXPerience83/news-bulletin-playlist/issues/738). No private image publication or production authorization.
