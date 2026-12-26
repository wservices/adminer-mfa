# adminer-mfa

Multi-factor authentication (MFA) plugins for [Adminer](https://www.adminer.org/) 5 & 6 (requires **PHP 8.3+**).

Built for single-user and multi-tenant shared hosting environments where a single Adminer instance serves multiple database engines and users, and where individual accounts need flexible, auditable MFA without editing `conf.php` on every change.

## Features (`plugins/login-mfa.php`)

Standalone MFA plugin (`AdminerLoginMfa`) compatible with Adminer 5 & 6's `adminer-plugins/` auto-loading and classic `adminer_object()` setups (and backwards-compatible with all `AdminerLoginOtp` configuration formats):

- **Extensible v1 configuration schema (`django-allauth`-style `Authenticator` model)** — every enrolled factor is a typed `{ "type", "id", "label", "active", "data" }` record (`totp`, `email`, and forward-compatible slots for `webauthn`, `recovery_codes`, etc.) so new authentication methods can be added without breaking the config file format.
- **Multiple TOTP (RFC 6238) devices per user** — accept codes from any enrolled device (e.g. primary phone authenticator + backup device / control-panel TOTP), with optional per-device `digits` and `period`.
- **Email OTP (`type: "email"`)** — sends a cryptographically random one-time code via email **only after** Adminer validates the database password (`Driver::connect()`), with masked recipient display, HMAC-SHA256 session storage, TTL expiry, per-challenge attempt lockout, resend cooldown, and pluggable SMTP/custom mailer callback.
- **Per-user, per-driver, per-server, and wildcard scopes** — lookup order: `driver@server` → `driver` (`pgsql`/`psql`, `server`/`mysql`) → `*` → flat user map.
- **100% backwards-compatible fallback** — supports legacy single shared secret (`base64_decode("SECRET")`), global device list, flat user maps, v0 driver-scoped JSON (`totp_secrets.json`), and dynamic callbacks.
- **Security hardening:**
  - Constant-time `hash_equals()` comparison for both TOTP (SHA-1/SHA-256/SHA-512) and Email OTP.
  - Zero-padded OTP generation (fixes leading-zero 6-digit codes such as `012345`).
  - Email OTP codes generated with `random_int()`, stored in `$_SESSION` as `HMAC-SHA256(code, 256-bit random nonce)` (avoiding plaintext in session dumps/logs), single-use, locked via `restart_session()` before read/write, rate-limited by `resend_cooldown` (retained across exhaustion and logout), and protected against CRLF/sendmail header injection.
  - Codes work once across all sessions, and too many invalid codes lock the user's logins for a while (`max_failures`, `lockout`), whatever address they come from.
  - Fail-closed behavior on user records that can't be understood, on missing, unreachable, empty, oversized, or corrupt JSON files, unsupported or non-integer schema versions, failing dynamic callbacks (`false`), unreadable DB session/account names, mail delivery errors, or accounts configured exclusively with unsupported future authenticator types.
  - Per-`(driver, server, username)` session verification tracking bound to an active-authenticator fingerprint (revoking/rotating authenticators invalidates existing verified sessions) with optional `session_ttl` and session ID regeneration on MFA completion.
  - Unconditionally strips `permanent` login cookies on login POSTs to prevent pre-auth OTP/enumeration oracles and persistent password cookies.
  - Clears per-slot pending OTP on every exit path (including opt-out users) and never echoes submitted OTP values back into HTML.
  - `#[\SensitiveParameter]` annotations on secret-bearing parameters.
  - Conforms to Adminer's official `conf/phpcs.xml` coding standard.

## Planned MFA Methods

Because the v1 configuration schema uses typed `Authenticator` objects (matching `django-allauth`), future methods slot directly into the same config file without schema migration:

- **`recovery_codes`** — one-time backup recovery codes backed by a pluggable state store.
- **`webauthn`** — FIDO2 / Security Keys and Passkeys (hardware keys and platform authenticators).
- **Trusted devices (`settings.trust`)**, **client-certificate mTLS (`client_cert`)**, **Webhook/SMS/Push OTP (`webhook`/`sms`)**, and **OIDC step-up (`oidc`)**.

See [`ROADMAP.md`](ROADMAP.md) for the full weekly integration schedule starting February 2027.

## Installation

### Option 1: Adminer 5 & 6 `adminer-plugins/` auto-loading (recommended)

1. Copy [`plugins/login-mfa.php`](plugins/login-mfa.php) into `adminer-plugins/login-mfa.php` next to `adminer.php`.
2. Create `adminer-plugins.php` next to `adminer.php` returning your configured `AdminerLoginMfa` instance (see [`examples/adminer-plugins.php`](examples/adminer-plugins.php)):

```php
<?php
return array(
	new AdminerLoginMfa('/var/lib/adminer/mfa_config.json', null, null, null, null, array(
		'email_from' => 'adminer@example.com',
	)),
);
```

### Option 2: Custom `adminer_object()` bootstrap (`conf.php`)

Copy `plugins/login-mfa.php` into your Adminer `plugins/` directory and load it in your Adminer bootstrap (see [`examples/conf.php`](examples/conf.php) and [`examples/mfa_config.json.example`](examples/mfa_config.json.example)).

> **Important:**
> - When using `AdminerLoginServers`, instantiate `AdminerLoginServers` **before** `AdminerLoginMfa` so the selected server's driver is resolved before MFA verification runs.
> - Do **not** register any plugin that returns `true` (instead of `null`) from `login()` before `AdminerLoginMfa`, because Adminer's plugin dispatcher stops on the first non-`null` return value and would skip MFA.

## Extensible v1 Configuration Format (Recommended)

```json
{
  "version": 1,
  "settings": {
    "require_all": false,
    "totp": {
      "digits": 6,
      "period": 30,
      "window": 1
    },
    "email": {
      "from": "adminer@example.com",
      "subject": "Adminer verification code",
      "body": "Your Adminer one-time verification code is: {code}\n\nThis code expires in {minutes} minutes.",
      "digits": 6,
      "ttl": 300,
      "max_attempts": 5,
      "resend_cooldown": 60
    }
  },
  "users": {
    "pgsql": {
      "alice_db": {
        "required": true,
        "authenticators": [
          {
            "type": "totp",
            "id": "panel",
            "label": "Control Panel",
            "active": true,
            "data": { "secret": "base32:JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP" }
          },
          {
            "type": "email",
            "id": "work-email",
            "label": "Work Email",
            "active": true,
            "data": { "email": "alice@example.com" }
          }
        ]
      }
    },
    "pgsql@prod-db.internal:5432": {
      "ops_admin": {
        "required": true,
        "authenticators": [
          {
            "type": "totp",
            "id": "ops-totp",
            "active": true,
            "data": { "secret": "base32:MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK" }
          },
          {
            "type": "webauthn",
            "id": "yubikey-5",
            "active": true,
            "data": { "credential_id": "...", "public_key": "..." }
          }
        ]
      }
    },
    "*": {
      "global_dba": {
        "authenticators": [
          {
            "type": "email",
            "active": true,
            "data": { "email": "dba@example.com" }
          }
        ]
      }
    }
  }
}
```

### How Email OTP Login Works

1. User enters their database username and password, leaving the **OTP** field empty, and submits the form.
2. Adminer authenticates against the database (`Driver::connect()`). **No email is sent if the database password is wrong.**
3. `AdminerLoginMfa::login()` generates a 6-digit (configurable `6..9`) CSPRNG code, stores its `HMAC-SHA256` digest in the PHP session, sends the code to the user's configured email address(es), and displays `Verification code sent to al***@example.com.`.
4. User submits their password + emailed OTP code to complete login.
5. If a user has **both** `totp` and `email` authenticators, entering a valid TOTP code on the first login succeeds immediately without sending any email; leaving OTP empty triggers Email OTP as a fallback.

### Custom Mail Transport (`mail_sender`)

By default, Email OTP uses a hardened PHP `mail()` wrapper (strict address validation, CRLF header stripping, RFC 2047 UTF-8 subject encoding, safe `-f` allowlist regex, `Auto-Submitted: auto-generated`). To use SMTP, Symfony Mailer, PHPMailer, or an HTTP API, pass `mail_sender` in `$options`:

```php
new AdminerLoginMfa('/var/lib/adminer/mfa_config.json', null, null, null, null, array(
	'email_from' => 'adminer@example.com',
	'mail_sender' => function ($to, $subject, $body, $headers) {
		return my_smtp_send($to, $subject, $body, $headers);
	},
));
```

### Optional OTP Help Text (`otp_help`)

Display a short hint (and optional `http://`/`https://` link) directly under the OTP input field via `$options['otp_help']` (or `settings.otp_help` in a v1 JSON file). All text and URLs are escaped with `Adminer\h()` and non-`http(s)` links are rejected:

```php
new AdminerLoginMfa('/var/lib/adminer/mfa_config.json', null, null, null, null, array(
	'otp_help' => array(
		'text' => 'Set up or copy your OTP in the %s under "Database users".',
		'link_text' => 'Control Panel',
		'link_url' => 'https://panel.example.com/database',
	),
));
```

Pass a plain string, a structured array (`text`, `link_text`, `link_url`, optional `target_blank`), or a lazy callable returning either (useful for per-request language/brand resolution).

## Backwards-Compatible Usage Examples (v0)

### 1. Legacy single shared secret

```php
new AdminerLoginMfa(base64_decode("SECRET"));
```

### 2. Multiple devices (single-tenant / shared login)

```php
new AdminerLoginMfa(array(
	base64_decode("PRIMARY_DEVICE_SECRET"),
	'base32:JBSWY3DPEHPK3PXP',
));
```

### 3. Per-user, multi-device map (opt-in)

```php
new AdminerLoginMfa(array(
	'alice' => array('base32:JBSWY3DPEHPK3PXP', 'base32:GEZDGNBVGY3TQOJQ'),
	'bob' => array('base32:MFRGGZDFMZTWQ2LK'),
));
```

### 4. Legacy v0 JSON file (`examples/totp_secrets.json.example`)

```php
new AdminerLoginMfa('/var/lib/adminer/totp_secrets.json');
```

### 5. Dynamic callback resolver (v0 secrets or v1 authenticators)

```php
new AdminerLoginMfa(function ($driver, $server, $username) {
	// Return a list of secret strings (v0), a list of authenticator arrays, null or an
	// empty array for a user without MFA, false if the lookup failed (login refused),
	// or array('required' => true, 'authenticators' => array(...)) (v1).
	// Called for each name the user is known by: the typed one and, for MySQL,
	// MariaDB and PostgreSQL, the account the server logged in.
	return lookup_user_mfa($driver, $server, $username);
});
```

### Constructor Parameters

```php
new AdminerLoginMfa(
	$secret,              // string | array | callable
	$requireAll = null,   // bool|null (overrides JSON settings.require_all)
	$digits = null,       // int|null (6..8, defaults to JSON settings.totp.digits or 6)
	$period = null,       // int|null (seconds, defaults to JSON settings.totp.period or 30)
	$window = null,       // int|null (0..10, defaults to JSON settings.totp.window or 1)
	$options = array()    // array: mail_sender, email_from, email_subject, email_body,
	                      //        email_digits, email_ttl, email_max_attempts, email_resend_cooldown,
	                      //        otp_help, session_ttl, case_insensitive_usernames,
	                      //        allow_mariadb_expired_password, state_file, max_failures, lockout
);
```

## Security Recommendations for Production Deployments

- Store `mfa_config.json` **outside** the web root in a directory owned by `root:<adminer-pool-group>` (`0750`) with file mode `0440` (read-only for PHP). Always update it atomically (write temp file + `rename()`), because missing or empty JSON files fail closed.
- Pair `driver@server` scoping with `AdminerLoginServers` (or `require_all: true`) so clients cannot connect via alternative hostnames or IP addresses.
- Run Adminer in its own isolated PHP-FPM pool (dedicated OS user, `open_basedir`, private `sys_temp_dir` and `session.save_path`). Note that if PHP session storage itself is compromised, an attacker can read both Adminer's session DB passwords (`$_SESSION["pwds"]`) and brute-force short Email OTP HMACs offline.
- Configure SPF/DKIM/DMARC for `email.from` and prefer an authenticated SMTP relay via `mail_sender`.
- Used codes and the count of invalid codes are kept in `adminer-mfa-state.json` in PHP's temporary directory (`upload_tmp_dir` or `sys_temp_dir`), shared by all sessions. If other users of the server can write to that directory, set the `state_file` option to a path only PHP can write to: logins that need a code are refused if the file is a symbolic link, belongs to somebody else or can't be written. After `max_failures` (10) invalid codes in a row, a user's logins are refused for `lockout` seconds (1800), and again after each further invalid code, until a valid one or a day without one. Only somebody who knows the database password can lock a user, and sessions already logged in stay so.
- Every listed user needs a readable record: an empty device list, an authenticator without `type` or `required` other than `true`/`false` is a configuration error for that user. To let a listed user in without a code, use `{"required": false, "authenticators": []}`.
- Expired-password logins on MySQL and MariaDB fail closed by default (because `CURRENT_USER()` cannot be queried to detect proxy accounts); only set `'allow_mariadb_expired_password' => true` in `$options` on MariaDB deployments that do not use proxy users.

## Running Tests

```bash
php tests/unit/login_mfa.php
# or
composer test
```

## License

Dual-licensed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) or [GNU General Public License 2.0](https://www.gnu.org/licenses/gpl-2.0.html), matching Adminer.
