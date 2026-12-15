# adminer-mfa

Multi-factor authentication (MFA) plugins for [Adminer](https://www.adminer.org/) 5 & 6.

Built for single-user and multi-tenant shared hosting environments where a single Adminer instance serves multiple database engines and users, and where individual accounts need flexible, auditable MFA without editing `conf.php` on every change.

## Features (`plugins/login-otp.php`)

Drop-in, backwards-compatible replacement for Adminer's built-in `login-otp` plugin (`AdminerLoginOtp`):

- **Multiple TOTP (RFC 6238) devices per user** — accept codes from any enrolled device (e.g. primary phone authenticator + backup device / control-panel TOTP).
- **Per-user and per-driver maps** — opt-in 2FA per database user and engine (`pgsql`/`psql`, `server`/`mysql`, etc.), or global `requireAll` enforcement.
- **Read-only JSON secrets file** — sync secrets atomically from an external control panel or config management without modifying `conf.php`; **fails closed** on unreadable or corrupt JSON.
- **Dynamic callable resolver** — integrate any external store (Vault/OpenBao, Redis, SQLite, LDAP) via `fn(string $driver, string $server, string $username): array`.
- **Flexible secret encodings** — RFC 4648 Base32 (`base32:...` or uppercase Base32 strings), Base64 (`base64:...`), and raw binary (`base64_decode("SECRET")` legacy format).
- **Security hardening:**
  - Constant-time `hash_equals()` comparison.
  - Zero-padded OTP generation (fixes leading-zero 6-digit codes such as `012345`).
  - Per-`(driver, server, username)` session verification tracking compatible with `AdminerLoginServers` and Post-Redirect-Get (prevents empty-OTP or stale-session bypasses).
  - Strips `permanent` login cookies when OTP is missing/invalid or configuration fails.
  - Per-session timestep replay protection (never echoes submitted OTP values back into the login form HTML).
  - `#[\SensitiveParameter]` annotations on secret-bearing parameters (PHP 8.2+; safely treated as comments on PHP 7.4–8.1).

## Planned MFA Methods

`adminer-mfa` is structured to host additional MFA plugins alongside TOTP:

- **WebAuthn / FIDO2 / Passkeys (`webkey`)** — hardware security keys and platform authenticators.
- **Recovery / backup codes** — one-time recovery codes backed by a writable store.

## Installation

Copy `plugins/login-otp.php` into your Adminer `plugins/` directory and load it in your Adminer bootstrap (`conf.php`).

> **Important:** When using `AdminerLoginServers`, instantiate `AdminerLoginServers` **before** `AdminerLoginOtp` so the selected server's driver is resolved before OTP verification runs.

See [`examples/conf.php`](examples/conf.php) for a complete production-style setup.

## Usage Examples

### 1. Legacy single shared secret (100% backwards-compatible)

```php
new AdminerLoginOtp(base64_decode("SECRET"));
```

### 2. Multiple devices (single-tenant / shared login)

```php
new AdminerLoginOtp(array(
    base64_decode("PRIMARY_DEVICE_SECRET"),
    'base32:JBSWY3DPEHPK3PXP',
));
```

### 3. Per-user, multi-device map (opt-in)

```php
new AdminerLoginOtp(array(
    'alice' => array('base32:JBSWY3DPEHPK3PXP', 'base32:GEZDGNBVGY3TQOJQ'),
    'bob'   => array('base32:MFRGGZDFMZTWQ2LK'),
));
```

Pass `$requireAll = true` as the second constructor argument to block users who have no enrolled secret.

### 4. Per-driver, per-user JSON file (multi-tenant hosting)

```php
new AdminerLoginOtp('/var/lib/adminer/totp_secrets.json');
```

Example `/var/lib/adminer/totp_secrets.json` (recommended permissions: `0440 root:adminer` outside the web root):

```json
{
  "psql": {
    "alice_db": ["JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"]
  },
  "mysql": {
    "bob_db": ["MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK"]
  }
}
```

Driver aliases `psql`/`postgres`/`postgresql` normalize to `pgsql`, and `mysql`/`mariadb` normalize to `server`.

### 5. Dynamic callback resolver

```php
new AdminerLoginOtp(function ($driver, $server, $username) {
    // Return an array of Base32 / Base64 / raw binary secrets for this user,
    // or an empty array if 2FA is not enabled for them.
    return lookup_user_totp_secrets($driver, $server, $username);
});
```

### Constructor Parameters

```php
new AdminerLoginOtp(
    $secret,            // string | array | callable
    $requireAll = null, // bool|null (defaults to true for global secret/list, false for maps/files/callables)
    $digits = 6,        // int >= 6 (default 6)
    $period = 30,       // int seconds (default 30)
    $window = 1         // int +/- time-step skew (default 1)
);
```

## Security Recommendations for Production Deployments

- Store `totp_secrets.json` **outside** the web root in a directory owned by `root:<adminer-pool-group>` (`0750`) with file mode `0440` (read-only for PHP).
- Run Adminer in its own isolated PHP-FPM pool (dedicated OS user, `open_basedir`, private `sys_temp_dir` and `session.save_path`).
- Note that built-in replay tracking (`$_SESSION["otp_last_slot"]`) is per PHP session; preventing cross-session replay within the `±1` time-step window requires external state (e.g. via a callable backend).

## Running Tests

```bash
php tests/unit/login_otp.php
# or
composer test
```

## License

Dual-licensed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) or [GNU General Public License 2.0](https://www.gnu.org/licenses/gpl-2.0.html), matching Adminer.
