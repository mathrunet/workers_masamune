# Changelog

All notable changes to `workers_masamune` will be documented in this file.

## 0.2.1

### Added

- `masamune-workers-turso`: `TursoClient::execute_pipeline` for multi-statement and `BEGIN CONCURRENT` / `COMMIT` atomic Hrana pipelines.
- `masamune-workers-purchase-stripe`: `StripeHttpAdapter::with_api_version` and `StripeHttpAdapter::post_form_with_idempotency`.
- `masamune-workers-functions`: `wasm_crypto::verify_rs256_spki` for X.509 SPKI RS256 signature verification via WebCrypto.

## 0.2.0

### Changed

- Renamed repository from `cloudflare_masamune` to `workers_masamune` to align with `workers-rs`.
- Renamed all 26 crate packages and directories from `masamune-cloudflare-*` to `masamune-workers-*`.

## 0.1.0

### Added

- Initial Rust workspace for Masamune Cloudflare Workers crates (`masamune-cloudflare-*`).
- Fork pinning script `scripts/workers-rs-fork.sh` for `mathrunet/workers-rs`.
