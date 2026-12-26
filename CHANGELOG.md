# Changelog

All notable changes to `adminer-mfa` are documented in this file.

## 0.3.5 (2026-12-26)

### Security

- Count invalid codes per user over all sessions and addresses: after 10 in a
  row (`max_failures`), the user's logins are refused for 30 minutes
  (`lockout`). Before, only Adminer's limit per IP address applied, so somebody
  with the database password and many addresses could keep guessing.
- Accept each TOTP code only once over all sessions. Before, a used code worked
  again in another session until its time window ended.
- With `require_all` off, refuse users whose record can't be understood (e.g.
  empty, an authenticator without `type`, `required` as a string) instead of
  letting them in without a code. The same applies to a `$secret` of `false` or
  `null` and to users written beside `users` in the v1 format. `users` and
  `settings` without `version` are read as v1.

### Upgrading

- PHP must be able to write `adminer-mfa-state.json` in its temporary directory,
  or the file set in the new `state_file` option. Set it if other users of the
  server can write to the temporary directory.
- A listed user with an empty device list is refused now. Remove the user, or
  use `{"required": false, "authenticators": []}`.

## 0.3.4 (2026-12-23)

### Security

- Unconditionally strip `$_POST["auth"]["permanent"]` in `__construct()` without
  evaluating `userRequiresOtp()` or `otpValid(..., false)`. Previously, keeping
  `permanent` based on pre-connect OTP checks exposed an unthrottled OTP
  verification oracle (bypassing Email OTP `max_attempts` lockout and Adminer's
  brute-force check), unauthenticated MFA enrollment enumeration via
  `Set-Cookie: adminer_permanent`, and permanent cookies for proxied accounts.
- Fail closed by default on MariaDB expired passwords (`errno 1820`), matching
  MySQL, because MariaDB also supports proxy users; add explicit opt-in
  `$options['allow_mariadb_expired_password']` for non-proxied MariaDB setups.
- Fail closed when a configured `.json` file is missing, unreachable, empty, or
  exceeds the 10 MiB limit (eliminating the `filesize()` TOCTOU window), when
  `version` is any value other than integer `1` (e.g. `"2"`), when `settings`
  or `users` has an invalid type, or when a dynamic callback returns `false`.
- Normalize config scope keys (`mariadb`, `postgresql`, `postgres`, mixed case,
  server host casing, trailing FQDN dots, and default driver ports), query both
  `session_user` and `current_user` on PostgreSQL, and match usernames
  case-insensitively on `mssql`, `oracle`, and `firebird` (or via
  `case_insensitive_usernames`).
- Acquire `Adminer\restart_session()` before reading `$_SESSION` in
  `verifyEmailOtp()`, `issueEmailOtp()`, `login()`, and `otpValid(..., true)`
  (reserving Email OTP cooldown before SMTP I/O and wrapping locks in
  `try`/`finally`) to close same-session TOCTOU race conditions.
- Preserve `$_SESSION["otp_email_cooldown"]` across logout so `POST logout=1`
  cannot reset the Email OTP resend cooldown.
- Guard `$_POST["auth"]` with `is_array()` and scalar string checks to prevent
  uncaught `Cannot unset string offsets` fatal errors and array-to-string
  warnings on malformed requests.
- Scope pending OTP inputs per `(driver, server, username)` slot, clear pending
  OTP for opt-out users too, clear verified state for proxied login aliases on
  re-login, bind verified sessions to an active-authenticator fingerprint (with
  optional `session_ttl`), and call `session_regenerate_id(true)` on MFA
  completion.
- Track TOTP replay slots per authenticator (preventing mixed-`period` devices
  from locking each other out), support `sha1`/`sha256`/`sha512` and reject
  unsupported `algorithm` values, guard negative slots and empty keys in
  `getOtp()`, enforce a minimum 10-byte decoded secret length in v1 configs,
  and treat bare `*.json` strings as JSON file paths rather than raw secrets.
- Tighten recipient/sender email validation (rejecting leading hyphens and
  quoted local-parts), pass headers as an array to `mail()`, strip control
  characters from email body template substitutions, escape the OTP `title`
  attribute with `Adminer\h()`, validate `otp_help` link URL hosts, and widen
  `loginFormField()` digit bounds for per-authenticator v1 overrides.

## 0.3.3 (2026-12-23)

### Security

- With `require_all` off, a MySQL proxy user with an expired password was let
  in without a one-time code even if the account they are proxied to requires
  one, on servers that keep such connections open
  (`disconnect_on_expired_password=OFF`, not the default). The exception for
  expired passwords of 0.3.2 now applies to MariaDB only; MySQL users with an
  expired password are refused, as in 0.3.1. Reported by kta1kri.

## 0.3.2 (2026-12-23)

### Security

- With `require_all` off, a user who must give a one-time code could read data
  without one: `login()` took the driver and server from `$_POST["auth"]`,
  which Adminer ignores when the CSRF token is wrong while it still opens the
  connection of the session. A request naming another server or driver there
  was checked against the wrong MFA settings. `login()` now uses the driver
  and server Adminer has connected to. The database password was still needed,
  and Adminer refuses changes with a wrong token.
- MySQL proxy users who must give a code could skip it by typing their name in
  quotes or with a NUL byte. `login()` now also looks up `USER()`, the name
  the client logged in with.
- PostgreSQL cuts user names to 63 bytes, so a user with a name of that length
  could skip the code by typing more characters. `login()` now looks up
  `session_user`, and fails closed if it can't be read.

### Fixed

- MySQL and MariaDB users with an expired password get in again to set a new
  one (after their one-time code, if they need one) instead of "2FA
  configuration error.", a regression in 0.3.1.

All reported by kta1kri.

## 0.3.1 (2026-12-23)

### Security

- MySQL and MariaDB users who must give a one-time code could log in without
  one by typing their user name in single quotes (`'alice'`) or with a NUL
  byte and anything after it (`alice%00x`): the server logs such a name in as
  `alice`, but the plugin looked up the typed name, found no MFA settings for
  it and, with `require_all` off, asked for no code. The database password was
  still needed. For MySQL and MariaDB, `login()` now looks up the account the
  server logged in (`CURRENT_USER()`), and still the typed name if that is
  the one with MFA; if the account can't be read, the login fails closed. A
  permanent login is no longer kept for such a spelling either. PostgreSQL
  and the other drivers log in the typed name and are unchanged. Reported by
  kta1kri.

## 0.3.0 (2026-12-19)

### Added

- Optional `otp_help` setting (via constructor `$options['otp_help']` or v1
  JSON `settings.otp_help`) to render a short help hint and optional safe
  `http(s)` link directly underneath the OTP input field (`<div class='otp-help'
  id='otp-help'>` with `aria-describedby='otp-help'`).
- Supports plain strings, structured `['text', 'link_text', 'link_url',
  'target_blank']` arrays with `%s` link placement for locale-independent word
  order, and lazy PHP callables via `$options` (never invoked from JSON).

## 0.2.1 (2026-12-15)

### Changed

- Strictly renamed plugin file and class from `plugins/login-otp.php`
  (`AdminerLoginOtp`) to `plugins/login-mfa.php` (`AdminerLoginMfa`) and
  `tests/unit/login_otp.php` to `tests/unit/login_mfa.php` so it coexists
  cleanly alongside Adminer's built-in `login-otp.php` without class or
  filename collisions.
- Updated standalone plugin metadata (`@link`, `@author`, removed inherited
  `login-otp.webp` screenshot URL) and added `examples/adminer-plugins.php`
  following Adminer 5 & 6's `adminer-plugins/` auto-loading convention.

## 0.2.0 (2026-12-15)

### Added

- **Extensible v1 configuration schema (`django-allauth`-style `Authenticator`
  model)** in `plugins/login-otp.php` (`version: 1`, `settings`, `users` scoped
  by `driver@server`, `driver`, or `*`, with typed
  `{type, id, label, active, data}` authenticators) while maintaining 100%
  backwards-compatible fallback for all v0 formats.
- **Email OTP (`type: "email"`)** authentication support:
  - Triggers only after `Driver::connect()` validates the database password.
  - CSPRNG OTP generation (`random_int`), HMAC-SHA256 + 256-bit random nonce
    session storage (never stores plaintext codes in `$_SESSION`), single-use
    consumption, TTL expiry, per-challenge `max_attempts` lockout, and
    `resend_cooldown` enforcement (retained even after challenge exhaustion).
  - Masked email display (`Adminer\h()` escaped), CRLF/header/sendmail `-f`
    injection defenses, `Auto-Submitted: auto-generated` headers, and pluggable
    `mail_sender` callable via constructor `$options`.
  - Seamless dual-factor flow when a user has both `totp` and `email`
    authenticators configured.
- Forward-compatible handling for future authenticator types (`webauthn`,
  `recovery_codes`, etc.) with fail-closed behavior when a user has only
  unsupported authenticators or an unsupported config `version`.
- `examples/mfa_config.json.example` and expanded unit test suite covering v1
  schema, Email OTP lifecycle, and security controls.

### Security & Style

- Clamped TOTP/Email numeric parameters (`digits`, `period`, `window`, `ttl`,
  `max_attempts`, `resend_cooldown`) to prevent overflow and DoS.
- Cached config loading per request with regular-file (`is_file`) and 10 MiB
  size cap to eliminate in-request TOCTOU.
- Cleared pending `$_SESSION["otp"]` on all `login()` exit paths, cleared
  Email OTP session state on logout, and gated logout clearing on CSRF token
  verification when `Adminer\verify_token()` is available.
- Fixed `examples/conf.php` indentation to tabs; verified all PHP files pass
  Adminer's official `conf/phpcs.xml` coding standard with 0 errors and 0
  warnings.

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
