# Release signing

Every release carries two extra files: `RELEASE.manifest` (one line per release
file, `<SHA3-256 hex>  <path>`) and `RELEASE.manifest.sig` (an SLH-DSA-SHAKE-256s
signature over the manifest, FIPS 205 context `BDLM/RELEASE/V1`).

`RELEASE_PUBKEY.hex` is the pinned release public key (64 bytes, hex). It is all
zero until the release key ceremony has run; `verify-release` refuses an all-zero
key, so nothing verifies before the ceremony.

```text
cargo run --release --manifest-path xtask/release/Cargo.toml -- keygen <seed-file> <public-key-file>
cargo run --release --manifest-path xtask/release/Cargo.toml -- sign-release <seed-file> <base-dir> <out-dir> <file>...
cargo run --release --manifest-path xtask/release/Cargo.toml -- verify-release release/RELEASE_PUBKEY.hex RELEASE.manifest RELEASE.manifest.sig
```

The seed stays offline. The check runs in `.github/workflows/release-signature.yml`.

A `v*` tag starts `.github/workflows/release.yml`: two clean builds of the
release binaries from the tagged tree at two paths, which must match byte for
byte; the CycloneDX SBOM; `SHA256SUMS`; a Sigstore build-provenance
attestation; this manifest and its signature, made with the seed in the
repository secret `PQ_RELEASE_SEED` and verified against `RELEASE_PUBKEY.hex`
before anything is published. While the pinned key is all zero no tag
publishes. A run started by hand rehearses the same chain with a key made inside
the job and publishes nothing.
Model checkpoint manifests use the same format and context; see
`docs/pq/ASSISTANT_CHECKPOINTS.md`.

Key generation creates both output files exclusively with owner-only permissions.
Existing files, symbolic links, and hard links are rejected, not overwritten.
Use a trusted, owner-controlled parent directory. If writing either output fails,
key generation reports an error and can leave a private partial file or an orphaned
seed. Inspect and recover these files offline before retrying with new paths;
the tool does not remove files after a failed write.
