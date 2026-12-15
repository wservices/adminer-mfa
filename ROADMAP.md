# Roadmap

Weekly integration roadmap for `adminer-mfa` starting **February 2027 (ISO W05)**.

Every planned authentication mechanism uses the extensible v1 `Authenticator(type, data)` configuration schema introduced in `v0.2.0` (modeled after `django-allauth`), so new factors can be enabled without breaking existing configuration files.

## Shipped (`v0.2.0` — December 2026)

- **`totp`** — Multi-device RFC 6238 TOTP (+ 100% backwards-compatible v0 fallback).
- **`email`** — Password-gated Email OTP with CSPRNG codes, HMAC-SHA256 session storage, TTL expiry, attempt lockout, resend cooldown, and pluggable `mail_sender`.
- **Extensible v1 JSON config schema** — `version: 1`, `settings`, `users` scoped by `driver@server`, `driver`, or `*`, and typed `authenticators[]` entries.

## Planned Weekly Schedule (February – April 2027)

| Week | Dates (2027) | Target Release | Authentication Mechanism / Milestone | Scope & Schema `type` |
|---|---|---|---|---|
| **W05** | Feb 1 – Feb 7 | `v0.3.0-alpha` | **Pluggable State & Replay Store (`state_store`)** | Shared writable backend interface (SQLite / Redis / file-locked JSON / callable) required for one-time code consumption, cross-session TOTP replay protection, WebAuthn `sign_count`, and device-trust revocation. |
| **W06** | Feb 8 – Feb 14 | `v0.3.0` | **Recovery / Backup Codes** (`type: "recovery_codes"`) | `django-allauth`-aligned hashed one-time recovery codes (`sha256` / `argon2id` hashes or derived seed + `used_mask`), single-use consumption via `state_store`, brute-force lockout, and audit callback. |
| **W07** | Feb 15 – Feb 21 | `v0.4.0-alpha` | **WebAuthn / FIDO2 Core Verifier** (`type: "webauthn"`) | Pure-PHP 8.3+ assertion verification: CBOR parser, `clientDataJSON` origin/challenge/type checks, `authenticatorData` RP ID hash & UP/UV flags, COSE `ES256`/`RS256`/`EdDSA` verification, and `sign_count` clone detection. |
| **W08** | Feb 22 – Feb 28 | `v0.4.0` | **WebAuthn / Security Keys UI** (`type: "webauthn"`) | Browser `navigator.credentials.get()` login integration with Adminer CSP nonce support (`Adminer::csp()`), multiple hardware keys per user, and seamless fallback to `totp`/`email`/`recovery_codes`. |
| **W09** | Mar 1 – Mar 7 | `v0.5.0` | **Passkeys / Discoverable Credentials** (`type: "webauthn"`, `passkey: true`) | Resident keys with `userVerification: "required"`, conditional UI (`autocomplete="webauthn"`), and platform authenticator support (Touch ID, Face ID, Windows Hello, Android/iOS). |
| **W10** | Mar 8 – Mar 14 | `v0.6.0` | **Trusted Devices ("Remember Browser")** (`settings.trust`) | Mirrors `django-allauth`'s `MFA_TRUST_ENABLED`: signed, `HttpOnly`/`Secure`/`SameSite=Strict` trust token scoped to `(driver, server, username)` with configurable TTL and server-side revocation via `state_store`. |
| **W11** | Mar 15 – Mar 21 | `v0.7.0` | **Client Certificate / mTLS Factor** (`type: "client_cert"`) | Verifies TLS client certificate SHA-256 fingerprint / SPKI pin / subject DN passed by nginx or Apache (hardware smartcards, YubiKey PIV, internal PKI). |
| **W12** | Mar 22 – Mar 28 | `v0.8.0` | **Webhook / SMS / Push OTP** (`type: "webhook"`, `type: "sms"`) | Pluggable HTTP webhook / SMS / Push transport (e.g. Pushover, Gotify, ntfy, Matrix, Twilio) reusing the hardened CSPRNG + HMAC-SHA256 challenge, cooldown, and attempt-lockout engine from Email OTP. |
| **W13** | Mar 29 – Apr 4 | `v0.9.0` | **OIDC / External IdP Step-Up** (`type: "oidc"`) | Authorization Code + PKCE step-up check against Keycloak, Authentik, Authelia, Okta, or GitHub/Google with `amr`/`acr` claim verification (aligned with `django-allauth` social/OIDC providers). |
| **W14** | Apr 5 – Apr 11 | `v1.0.0-rc1` | **Security Audit, E2E Suite & JSON Schema** | Full security review across all authenticators, Playwright browser E2E suite (virtual WebAuthn + TOTP + Email + Recovery), published `schema/mfa_config.v1.json`, and `phpcs` + PHPStan verification on PHP 8.3/8.4. |
| **W15** | Apr 12 – Apr 18 | `v1.0.0` | **GA Release & `adminer.org/plugins/` Listing** | Public `v1.0.0` release on `github.com/wservices/adminer-mfa`, production hardening guide, and follow-up on `vrana/adminer#1399` for official plugin directory listing. |
