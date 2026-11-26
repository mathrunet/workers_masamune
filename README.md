# cloudflare_masamune

Cloudflare Workers Rust crates for the Masamune framework (`packages/masamune-cloudflare-*`).

All crates use the [`mathrunet/workers-rs`](https://github.com/mathrunet/workers-rs) fork via `[patch.crates-io]`, verified by `scripts/workers-rs-fork.sh check`.

## Crate Catalog

| Crate | Role |
|---|---|
| `masamune-cloudflare-model` | `ModelFieldValue` (`@type` serde), `DynamicMap`, `rules.json` evaluation engine, `DatabaseAdapter` + `RuntimeDatabaseAdapter` |
| `masamune-cloudflare-functions` | `WorkerApp` (`deploy()`), `x-masamune-worker` header, `HttpError`, `HttpClient` + `RuntimeHttpClient` + `WorkerHttpClient`, WebCrypto, Google OAuth2, `RegionSchedule` |
| `masamune-cloudflare-auth` | `AuthAdapter` trait, `AuthContext`, `RuntimeAuthAdapter`, `NoneAuthAdapter`, HMAC-SHA256 `InternalAuthAdapter` |
| `masamune-cloudflare-auth-firebase` | Firebase ID Token RS256 JWKS verification (`FirebaseAuthAdapter`) and Identity Toolkit user deletion (`DeleteUserHandler`) |
| `masamune-cloudflare-turso` | Turso Hrana HTTP `/v2/pipeline` client, `TursoDatabaseAdapter`, `/turso_token` JWT issuance |
| `masamune-cloudflare-tidb` | TiDB Serverless HTTP SQL client, `SchemaManifest`, `BIGINT`/`DECIMAL` string preservation, `VECTOR(N)` decoding, `TidbDatabaseAdapter` |
| `masamune-cloudflare-firestore` | Firestore REST API v1 client and `FirestoreDatabaseAdapter` |
| `masamune-cloudflare-storage` | `StorageAdapter` trait, `RuntimeStorageAdapter`, `rules.json`-enforced `StorageHandler`, HMAC-signed limited download URLs |
| `masamune-cloudflare-storage-r2` | Cloudflare R2 (`R2Bucket`) implementation of `StorageAdapter` |
| `masamune-cloudflare-storage-firebase` | Google Cloud Storage / Firebase Storage JSON REST implementation of `StorageAdapter` |
| `masamune-cloudflare-notification` | `NotificationAdapter`, `RuntimeNotificationAdapter`, FCM HTTP v1 client, `SendNotificationHandler` |
| `masamune-cloudflare-purchase` | `PurchaseVerifierAdapter`, `RuntimePurchaseVerifier`, App Store JWS & Google Play receipt verification, `PurchaseHandler` |
| `masamune-cloudflare-purchase-stripe` | `StripeAdapter`, `RuntimeStripeAdapter`, Stripe REST v1 client, `Stripe-Signature` HMAC-SHA256 verification |
| `masamune-cloudflare-mail` | `MailAdapter`, `RuntimeMailAdapter`, message validation, `SendMailHandler` |
| `masamune-cloudflare-mail-routing` | Cloudflare Email Sending REST API (`CloudflareEmailApiAdapter`) |
| `masamune-cloudflare-mail-sendgrid` | SendGrid v3 REST API (`SendGridMailAdapter`) |
| `masamune-cloudflare-short-link` | `ShortLinkStoreAdapter`, `RuntimeShortLinkStore`, `allowed_hosts` validation, redirect & admin handlers |
| `masamune-cloudflare-kv` | Cloudflare Workers KV `DatabaseAdapter` and `KvVectorGeneration` tracking |
| `masamune-cloudflare-d1` | Cloudflare D1 Sessions API bookmark client, 100-statement atomic batch chunking, outbox vector sync |
| `masamune-cloudflare-do` | SQLite Durable Object naming, `Storage::transaction_sync` wrapper, WebSocket Hibernation `bootId`/attachment state |
| `masamune-cloudflare-geocoding` | `GeocodingAdapter`, `RuntimeGeocodingAdapter`, `GeocodingHandler` |
| `masamune-cloudflare-geocoding-google` | Google Maps Geocoding REST API implementation |
| `masamune-cloudflare-media` | `MediaAdapter`, `RuntimeMediaAdapter`, OpenAI Audio Transcriptions & GCP Video Intelligence |
| `masamune-cloudflare-token-android` | Android / Google OAuth2 token exchange handler |
| `masamune-cloudflare-token-google` | Google Service Account OAuth2 access token issuance handler |
| `masamune-cloudflare-cli` | Host-native DDL migration & schema diff CLI compatible with `katana migrate` JSON contract |

## Verification

```bash
CARGO_TARGET_DIR=target cargo test --workspace
CARGO_TARGET_DIR=target cargo check --workspace --exclude masamune-cloudflare-cli --target wasm32-unknown-unknown
./scripts/workers-rs-fork.sh check
```
