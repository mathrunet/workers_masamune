# workers_masamune

<a href="https://github.com/sponsors/mathrunet"><img src="https://img.shields.io/static/v1?label=Sponsor&message=%E2%9D%A4&logo=GitHub&color=ff69b4&link=https://github.com/sponsors/mathrunet" alt="GitHub Sponsor" /></a>

Cloudflare Workers Rust crates for the Masamune framework (`packages/masamune-workers-*`).

All crates use the [`mathrunet/workers-rs`](https://github.com/mathrunet/workers-rs) fork via `[patch.crates-io]`, verified by `scripts/workers-rs-fork.sh check`.

## Crate Catalog

| Crate | Role |
|---|---|
| `masamune-workers-model` | `ModelFieldValue` (`@type` serde), `DynamicMap`, `rules.json` evaluation engine, `DatabaseAdapter` + `RuntimeDatabaseAdapter` |
| `masamune-workers-functions` | `WorkerApp` (`deploy()`), `x-masamune-worker` header, `HttpError`, `HttpClient` + `RuntimeHttpClient` + `WorkerHttpClient`, WebCrypto, Google OAuth2, `RegionSchedule` |
| `masamune-workers-auth` | `AuthAdapter` trait, `AuthContext`, `RuntimeAuthAdapter`, `NoneAuthAdapter`, HMAC-SHA256 `InternalAuthAdapter` |
| `masamune-workers-crypto` | WebCrypto (SubtleCrypto) delegation, HMAC-SHA256, X.509 DER parsing, App Store JWS verification |
| `masamune-workers-auth-firebase` | Firebase ID Token RS256 JWKS verification (`FirebaseAuthAdapter`) and Identity Toolkit user deletion (`DeleteUserHandler`) |
| `masamune-workers-turso` | Turso Hrana HTTP `/v2/pipeline` client, `TursoDatabaseAdapter`, `/turso_token` JWT issuance |
| `masamune-workers-tidb` | TiDB Serverless HTTP SQL client, `SchemaManifest`, `BIGINT`/`DECIMAL` string preservation, `VECTOR(N)` decoding, `TidbDatabaseAdapter` |
| `masamune-workers-firestore` | Firestore REST API v1 client and `FirestoreDatabaseAdapter` |
| `masamune-workers-storage` | `StorageAdapter` trait, `RuntimeStorageAdapter`, `rules.json`-enforced `StorageHandler`, HMAC-signed limited download URLs |
| `masamune-workers-storage-r2` | Cloudflare R2 (`R2Bucket`) implementation of `StorageAdapter` |
| `masamune-workers-storage-firebase` | Google Cloud Storage / Firebase Storage JSON REST implementation of `StorageAdapter` |
| `masamune-workers-notification` | `NotificationAdapter`, `RuntimeNotificationAdapter`, FCM HTTP v1 client, `SendNotificationHandler` |
| `masamune-workers-purchase` | `PurchaseVerifierAdapter`, `RuntimePurchaseVerifier`, App Store JWS & Google Play receipt verification, `PurchaseHandler` |
| `masamune-workers-purchase-stripe` | `StripeAdapter`, `RuntimeStripeAdapter`, Stripe REST v1 client, `Stripe-Signature` HMAC-SHA256 verification |
| `masamune-workers-mail` | `MailAdapter`, `RuntimeMailAdapter`, message validation, `SendMailHandler` |
| `masamune-workers-mail-routing` | Cloudflare Email Sending REST API (`CloudflareEmailApiAdapter`) |
| `masamune-workers-mail-sendgrid` | SendGrid v3 REST API (`SendGridMailAdapter`) |
| `masamune-workers-short-link` | `ShortLinkStoreAdapter`, `RuntimeShortLinkStore`, `allowed_hosts` validation, redirect & admin handlers |
| `masamune-workers-kv` | Cloudflare Workers KV `DatabaseAdapter` and `KvVectorGeneration` tracking |
| `masamune-workers-d1` | Cloudflare D1 Sessions API bookmark client, 100-statement atomic batch chunking, outbox vector sync |
| `masamune-workers-do` | SQLite Durable Object naming, `Storage::transaction_sync` wrapper, WebSocket Hibernation `bootId`/attachment state |
| `masamune-workers-geocoding` | `GeocodingAdapter`, `RuntimeGeocodingAdapter`, `GeocodingHandler` |
| `masamune-workers-geocoding-google` | Google Maps Geocoding REST API implementation |
| `masamune-workers-media` | `MediaAdapter`, `RuntimeMediaAdapter`, OpenAI Audio Transcriptions & GCP Video Intelligence |
| `masamune-workers-token-android` | Android / Google OAuth2 token exchange handler |
| `masamune-workers-token-google` | Google Service Account OAuth2 access token issuance handler |
| `masamune-workers-cli` | Host-native DDL migration & schema diff CLI compatible with `katana migrate` JSON contract |

## Verification

```bash
CARGO_TARGET_DIR=target cargo test --workspace
CARGO_TARGET_DIR=target cargo check --workspace --exclude masamune-workers-cli --target wasm32-unknown-unknown
./scripts/workers-rs-fork.sh check
```

### Continuous integration

Pull requests run the lightweight checks in [`.samurai/ci/ci.yml`](.samurai/ci/ci.yml): the `workers-rs` fork check and the unit tests of `masamune-workers-crypto` and `masamune-workers-model`. Samurai CI manages the runs and prefers GitHub Actions runners (`github_actions: first` in [`.samurai/ci/_config.yml`](.samurai/ci/_config.yml)). Run the full commands above locally before opening a pull request.

## Sponsors

If this project helps you or your team, please consider supporting its ongoing development and maintenance on [GitHub Sponsors](https://github.com/sponsors/mathrunet).

<p>
  <a href="https://github.com/sponsors/mathrunet">
    <img src="https://img.shields.io/badge/Sponsor%20on%20GitHub-%E2%9D%A4-ff69b4?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="Sponsor on GitHub" />
  </a>
</p>

Corporate sponsors (Silver / Gold) receive logo placement across `whisker_masamune`, `workers_masamune`, `rereel`, and [my GitHub profile](https://github.com/mathrunet), priority issue triage, and optional monthly technical advisory.
