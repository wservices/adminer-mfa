# Changelog

All notable changes to `adminer-mfa` are documented in this file.

## 0.1.0 (2026-12-15)

### Added

- `plugins/login-otp.php` (`AdminerLoginOtp`): drop-in replacement for Adminer's
  built-in `login-otp` plugin with:
  - Multiple TOTP devices per user (e.g. primary authenticator app + backup
    device or control-panel TOTP).
  - Per-user and per-driver secret maps (`pgsql`/`psql`, `server`/`mysql`).
  - Read-only JSON secret file backend with fail-closed error handling on
    unreadable or corrupt JSON.
  - Dynamic callable resolver `fn($driver, $server, $username)` for custom
    backends.
  - RFC 4648 Base32, Base64, and raw binary secret decoding (preserving legacy
    `base64_decode("SECRET")` single-secret compatibility).
  - Constant-time `hash_equals()` comparison, zero-padded OTPs (fixing
    leading-zero codes), per-session timestep replay protection, and
    per-`(driver, server, username)` session verification tracking compatible
    with `AdminerLoginServers` and Post-Redirect-Get.
- Standalone PHP unit test suite (`tests/unit/login_otp.php`), example config
  (`examples/conf.php`), GitHub Actions CI, and GitLab CI.
