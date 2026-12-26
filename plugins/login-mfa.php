<?php

/** Require Multi-Factor Authentication (TOTP RFC 6238 and/or Email OTP) at login
* Supports:
*   - Extensible v1 configuration schema (django-allauth-style Authenticator objects: totp, email,
*     and forward-compatible slots for webauthn, recovery_codes, etc.)
*   - Backwards-compatible v0 formats: single shared secret, multiple TOTP devices per user,
*     per-user or per-driver secret maps, legacy JSON files, or a dynamic callback.
* List this plugin after AdminerLoginServers so the driver is resolved from the selected server.
* Used codes and invalid codes of each user are recorded in a file shared by all sessions
* (option state_file); Adminer refuses logins that need a code if it can't write it.
* Examples:
*   new AdminerLoginMfa(base64_decode("SECRET")) // legacy single shared secret
*   new AdminerLoginMfa(array(base64_decode("PHONE"), base64_decode("BACKUP"))) // multiple devices
*   new AdminerLoginMfa(array('alice' => array('base32:JBSWY3DPEHPK3PXP', 'base32:GEZDGNBVGY3TQOJQ'))) // per-user devices
*   new AdminerLoginMfa(array('pgsql' => array('alice' => array($secret1, $secret2)))) // per-driver, per-user
*   new AdminerLoginMfa('/var/lib/adminer/mfa_config.json') // extensible v1 or legacy v0 JSON file
*   new AdminerLoginMfa('/var/lib/adminer/mfa_config.json', null, null, null, null, array('mail_sender' => $fn))
*   new AdminerLoginMfa(function ($driver, $server, $username) { return array($secret); }) // dynamic lookup
* @link https://github.com/wservices/adminer-mfa
* @author wservices Ltd, https://wservices.ch/ (based on AdminerLoginOtp by Jakub Vrana, https://www.vrana.cz/)
* @license https://www.apache.org/licenses/LICENSE-2.0 Apache License, Version 2.0
* @license https://www.gnu.org/licenses/gpl-2.0.html GNU General Public License, version 2 (one or other)
*/
class AdminerLoginMfa extends Adminer\Plugin {
	protected $secret;
	protected $requireAll;
	protected $digits;
	protected $period;
	protected $window;
	protected $options;
	protected $explicitRequireAll;
	protected $explicitDigits;
	protected $explicitPeriod;
	protected $explicitWindow;
	protected $configLoaded = false;
	protected $loadedConfig = null;
	protected $loadedIsV1 = false;
	protected $loadedSettings = array();
	protected $normalizedScopes = null;

	/** Configure MFA authenticators and verification parameters
	* @param string|array|callable $secret raw/Base32 secret, .json path, device list, v0/v1 map, or callable($driver, $server, $username)
	* @param bool|null $requireAll require MFA for users missing from a per-user map/file/callable (defaults to true for a single secret or device list)
	* @param int|null $digits number of TOTP digits (default 6, range 6..8)
	* @param int|null $period TOTP time step in seconds (default 30)
	* @param int|null $window allowed +/- time-step skew (default 1, range 0..10)
	* @param array<string, mixed> $options optional runtime settings (mail_sender, email_from, email_subject, email_body, email_digits, email_ttl, email_max_attempts, email_resend_cooldown, otp_help, session_ttl, case_insensitive_usernames, allow_mariadb_expired_password, state_file, max_failures, lockout)
	*/
	function __construct(
		#[\SensitiveParameter]
		$secret,
		$requireAll = null,
		$digits = null,
		$period = null,
		$window = null,
		$options = array()
	) {
		$this->secret = $secret;
		$this->options = (is_array($options) ? $options : array());
		$this->explicitRequireAll = ($requireAll !== null);
		$this->explicitDigits = ($digits !== null);
		$this->explicitPeriod = ($period !== null);
		$this->explicitWindow = ($window !== null);

		$isGlobal = (is_string($secret) && !$this->isJsonFilePath($secret)) || (!is_callable($secret) && $this->isSecretList($secret));
		$this->requireAll = ($requireAll !== null ? (bool) $requireAll : $isGlobal);
		$this->digits = self::clampInt(($digits !== null ? $digits : 6), 6, 8);
		$this->period = self::clampInt(($period !== null ? $period : 30), 1, 86400);
		$this->window = self::clampInt(($window !== null ? $window : 1), 0, 10);

		if (!empty($_POST["logout"]) && $this->isLogoutRequestAuthorized()) {
			unset(
				$_SESSION["otp"],
				$_SESSION["otp_pending"],
				$_SESSION["otp_verified"],
				$_SESSION["otp_verified_aliases"],
				$_SESSION["otp_email"]
			);
		}

		if (isset($_POST["auth"]) && is_array($_POST["auth"])) {
			// Always strip permanent login on auth POSTs: evaluating MFA/OTP here (before DB password
			// verification and brute-force throttling) would create an unthrottled OTP/enumeration oracle
			// via Set-Cookie: adminer_permanent and would miss proxied DB accounts.
			unset($_POST["auth"]["permanent"]);

			$otp = trim($this->postAuthString("otp"));
			$driver = $this->postedDriver();
			$server = $this->postedServer();
			$username = $this->postAuthString("username");
			// The account MySQL, MariaDB or PostgreSQL will log in can differ from the typed name; see mfaUsername()
			$serverName = $this->serverSideUsername($driver, $username);
			$typedKey = $this->sessionKey($driver, $server, $username);
			$serverKey = $this->sessionKey($driver, $server, $serverName);

			if (!isset($_SESSION["otp_pending"]) || !is_array($_SESSION["otp_pending"])) {
				$_SESSION["otp_pending"] = array();
			}
			$_SESSION["otp_pending"][$typedKey] = $otp;
			if ($serverKey !== $typedKey) {
				$_SESSION["otp_pending"][$serverKey] = $otp;
			}
			unset($_SESSION["otp"]);

			if (isset($_SESSION["otp_verified"]) && is_array($_SESSION["otp_verified"])) {
				unset($_SESSION["otp_verified"][$typedKey], $_SESSION["otp_verified"][$serverKey]);
				if (isset($_SESSION["otp_verified_aliases"][$typedKey]) && is_string($_SESSION["otp_verified_aliases"][$typedKey])) {
					unset($_SESSION["otp_verified"][$_SESSION["otp_verified_aliases"][$typedKey]]);
					unset($_SESSION["otp_verified_aliases"][$typedKey]);
				}
			}
		}
	}

	function loginFormField($name, $heading, $value) {
		if ($name == 'password') {
			$this->loadConfig();
			$totpDigits = $this->getEffectiveTotpDigits();
			$emailCfg = $this->getEmailSettings();
			$emailDigits = $emailCfg['digits'];
			$minDigits = min($totpDigits, $emailDigits);
			$maxDigits = max($totpDigits, $emailDigits);
			if ($this->loadedIsV1 && is_array($this->loadedConfig) && isset($this->loadedConfig['users']) && is_array($this->loadedConfig['users'])) {
				$this->expandDigitRangeFromV1($this->loadedConfig['users'], $minDigits, $maxDigits);
			}
			$pattern = ($minDigits === $maxDigits ? '\\d{' . $minDigits . '}' : '\\d{' . $minDigits . ',' . $maxDigits . '}');
			$helpHtml = $this->renderOtpHelp();
			return $heading . $value . "\n"
				. "<tr><th><abbr title='" . Adminer\h($this->lang('One Time Password')) . "'>OTP</abbr>"
				. "<td><input type='text' name='auth[otp]' value=''"
				. " size='" . $maxDigits . "' autocomplete='one-time-code' inputmode='numeric'"
				. " maxlength='" . $maxDigits . "' pattern='" . $pattern . "'"
				. ($helpHtml !== '' ? " aria-describedby='otp-help'" : "")
				. ">" . $helpHtml . "\n"
			;
		}
	}

	/** Widen the OTP HTML input digit range to include per-authenticator v1 overrides */
	private function expandDigitRangeFromV1($usersMap, &$minDigits, &$maxDigits) {
		foreach ($usersMap as $entry) {
			if (!is_array($entry)) {
				continue;
			}
			if (isset($entry['authenticators']) && is_array($entry['authenticators'])) {
				foreach ($entry['authenticators'] as $auth) {
					if (!is_array($auth) || (array_key_exists('active', $auth) && !$auth['active'])) {
						continue;
					}
					$type = (isset($auth['type']) && is_string($auth['type']) ? strtolower(trim($auth['type'])) : '');
					if (!isset($auth['data']) || !is_array($auth['data']) || !isset($auth['data']['digits'])) {
						continue;
					}
					if ($type === 'totp') {
						$d = self::clampInt($auth['data']['digits'], 6, 8);
						$minDigits = min($minDigits, $d);
						$maxDigits = max($maxDigits, $d);
					} elseif ($type === 'email') {
						$d = self::clampInt($auth['data']['digits'], 6, 9);
						$minDigits = min($minDigits, $d);
						$maxDigits = max($maxDigits, $d);
					}
				}
			} else {
				$this->expandDigitRangeFromV1($entry, $minDigits, $maxDigits);
			}
		}
	}

	/** Render optional help text (and optional safe http/https link) directly under the OTP input.
	* Accepts a plain string, a structured array ['text' => ..., 'link_text' => ..., 'link_url' => ..., 'target_blank' => true],
	* or (via constructor $options only) a callable returning either of those or null.
	* @return string safe HTML snippet or empty string
	*/
	private function renderOtpHelp() {
		$help = null;
		if (array_key_exists('otp_help', $this->options)) {
			$help = $this->options['otp_help'];
			if (is_callable($help)) {
				$help = call_user_func($help);
			}
		} elseif (isset($this->loadedSettings['otp_help'])) {
			// JSON config may only supply static string or structured array (never callables)
			$candidate = $this->loadedSettings['otp_help'];
			if (is_string($candidate) || is_array($candidate)) {
				$help = $candidate;
			}
		}

		if (is_string($help)) {
			$text = trim($help);
			if ($text === '') {
				return '';
			}
			return "\n<div class='otp-help' id='otp-help'><small>" . Adminer\h($text) . "</small></div>";
		}

		if (!is_array($help)) {
			return '';
		}

		$text = (isset($help['text']) && is_string($help['text']) ? trim($help['text']) : '');
		$linkText = (isset($help['link_text']) && is_string($help['link_text']) ? trim($help['link_text']) : '');
		$linkUrl = (isset($help['link_url']) && is_string($help['link_url']) ? trim($help['link_url']) : '');
		$targetBlank = (array_key_exists('target_blank', $help) ? (bool) $help['target_blank'] : true);

		$linkHtml = '';
		if (
			$linkText !== ''
			&& $linkUrl !== ''
			&& preg_match('~^https?://[^\s\x00-\x1f\x7f]+$~i', $linkUrl)
			&& is_string(parse_url($linkUrl, PHP_URL_HOST))
			&& parse_url($linkUrl, PHP_URL_HOST) !== ''
		) {
			$linkHtml = "<a href='" . Adminer\h($linkUrl) . "'"
				. ($targetBlank ? " target='_blank' rel='noreferrer noopener'" : "")
				. ">" . Adminer\h($linkText) . "</a>";
		}

		$inner = '';
		if ($text !== '') {
			$escapedText = Adminer\h($text);
			if ($linkHtml !== '') {
				$pos = strpos($escapedText, '%s');
				if ($pos !== false) {
					$inner = substr_replace($escapedText, $linkHtml, $pos, 2);
				} else {
					$inner = $escapedText . ' ' . $linkHtml;
				}
			} elseif ($linkText !== '' && strpos($escapedText, '%s') !== false) {
				$pos = strpos($escapedText, '%s');
				$inner = substr_replace($escapedText, Adminer\h($linkText), $pos, 2);
			} else {
				$inner = $escapedText;
			}
		} elseif ($linkHtml !== '') {
			$inner = $linkHtml;
		}

		if ($inner === '') {
			return '';
		}
		return "\n<div class='otp-help' id='otp-help'><small>" . $inner . "</small></div>";
	}

	function login(
		$login,
		#[\SensitiveParameter]
		$password
	) {
		// Adminer's constants name the connection it has opened. $_POST["auth"] does not: with a wrong CSRF
		// token Adminer ignores it, but still connects with the password in the session and calls login().
		$driver = (defined('Adminer\\DRIVER') ? (string) constant('Adminer\\DRIVER') : '');
		$server = (defined('Adminer\\SERVER') ? (string) constant('Adminer\\SERVER') : '');
		$typed = (string) $login;

		$typedKey = $this->sessionKey($driver, $server, $typed);

		$config = $this->loadConfig();
		if ($config === false || $driver === '') {
			$this->clearPendingOtpInput($typedKey, $typedKey, false);
			return $this->lang('2FA configuration error.');
		}

		$username = $this->mfaUsername($driver, $server, $typed);
		if ($username === null) {
			// The logged-in account could not be read, so neither can its MFA settings: fail closed
			$this->clearPendingOtpInput($typedKey, $typedKey, false);
			return $this->lang('2FA configuration error.');
		}
		$slotKey = $this->sessionKey($driver, $server, $username);

		$userConfig = $this->resolveUserConfig($driver, $server, $username);
		if (!empty($userConfig['error'])) {
			$this->clearPendingOtpInput($slotKey, $typedKey, true);
			return $this->lang('2FA configuration error.');
		}
		if (!$this->userConfigRequiresMfa($userConfig)) {
			if ($this->hasPendingOtpInput($slotKey, $typedKey)) {
				$this->clearPendingOtpInput($slotKey, $typedKey, false);
			}
			return;
		}

		$activeAuths = $this->filterActiveAuthenticators($userConfig['authenticators']);
		$authFingerprint = $this->authenticatorFingerprint($activeAuths);
		$hasPendingOtp = $this->hasPendingOtpInput($slotKey, $typedKey);

		if (!$hasPendingOtp && $this->isSessionOtpVerified($slotKey, $authFingerprint)) {
			return;
		}

		$otp = $this->readPendingOtpInput($slotKey, $typedKey);
		$totpAuths = $this->filterAuthenticatorsByType($userConfig['authenticators'], 'totp');
		$emailAuths = $this->filterAuthenticatorsByType($userConfig['authenticators'], 'email');

		if (empty($totpAuths) && empty($emailAuths)) {
			$this->clearPendingOtpInput($slotKey, $typedKey, true);
			if (!empty($activeAuths)) {
				return $this->lang('No supported MFA method configured.');
			}
			return ($otp === "" ? $this->lang('One-Time Password required.') : $this->lang('Invalid OTP.'));
		}

		if ($otp === "") {
			if (!empty($emailAuths)) {
				return $this->issueEmailOtp($slotKey, $typedKey, $driver, $server, $username, $emailAuths);
			}
			$this->clearPendingOtpInput($slotKey, $typedKey, false);
			return $this->lang('One-Time Password required.');
		}

		// Shared by all sessions, and locked until the code is judged, so that parallel requests count too
		$state = $this->openState();
		if ($state === null) {
			$this->clearPendingOtpInput($slotKey, $typedKey, true);
			return $this->lang('2FA configuration error.');
		}
		$account = $this->stateAccount($driver, $username);
		if ($this->isAccountLocked($state['data'], $account)) {
			$this->closeState($state);
			$this->clearPendingOtpInput($slotKey, $typedKey, true);
			return $this->lang('Too many invalid one-time codes for this user. Try again later.');
		}

		$emailStatus = 'none';
		$matched = null;
		if (!empty($totpAuths)) {
			$matched = $this->matchTotpSlot($driver, $server, $username, $otp, null, $totpAuths, $this->usedSlots($state['data'], $account));
		}
		if ($matched === null && !empty($emailAuths)) {
			$emailStatus = $this->verifyEmailOtp($slotKey, $otp, true);
		}
		$valid = ($matched !== null || $emailStatus === 'valid');
		if ($valid) {
			$this->recordValidCode($state['data'], $account, $matched);
		} else {
			$this->recordInvalidCode($state['data'], $account);
		}
		if (!$this->closeState($state, true)) {
			// A code that can't be counted must not be accepted
			$this->clearPendingOtpInput($slotKey, $typedKey, true);
			return $this->lang('2FA configuration error.');
		}

		if ($valid) {
			Adminer\restart_session();
			try {
				$this->unsetPendingOtpKeys($slotKey, $typedKey);
				if (isset($_SESSION["otp_email"]) && is_array($_SESSION["otp_email"])) {
					unset($_SESSION["otp_email"][$slotKey]);
				}
				if (isset($_SESSION["otp_email_cooldown"]) && is_array($_SESSION["otp_email_cooldown"])) {
					unset($_SESSION["otp_email_cooldown"][$slotKey]);
				}
				if ($matched !== null) {
					if (!isset($_SESSION["otp_last_slot"]) || !is_array($_SESSION["otp_last_slot"])) {
						$_SESSION["otp_last_slot"] = array();
					}
					$_SESSION["otp_last_slot"][$matched['key']] = $matched['slot'];
				}
				$this->markSessionOtpVerified($slotKey, $typedKey, $authFingerprint);
			} finally {
				Adminer\stop_session();
			}
			return;
		}

		$this->clearPendingOtpInput($slotKey, $typedKey, true);
		if ($emailStatus === 'expired') {
			return $this->lang('Verification code expired. Submit with an empty OTP to request a new code.');
		}
		if ($emailStatus === 'exhausted') {
			return $this->lang('Too many invalid verification attempts. Submit with an empty OTP to request a new code.');
		}
		return $this->lang('Invalid OTP.');
	}

	/** Check whether the given user requires MFA authentication
	* @param string $driver
	* @param string $server
	* @param string $username
	* @return bool
	*/
	function userRequiresOtp($driver, $server, $username) {
		$config = $this->loadConfig();
		if ($config === false) {
			return true;
		}
		return $this->userConfigRequiresMfa($this->resolveUserConfig($driver, $server, $username));
	}

	/** Check the OTP against all configured TOTP devices and any pending Email OTP challenge
	* @param string $driver
	* @param string $server
	* @param string $username
	* @param string|null $otp
	* @param bool $consume record matched TOTP time slot or consume/increment Email OTP state in session
	* @param int|null $now unix timestamp override for testing
	* @return bool
	*/
	function otpValid($driver = '', $server = '', $username = '', $otp = null, $consume = true, $now = null) {
		$code = ($otp !== null ? trim((string) $otp) : (isset($_SESSION["otp"]) ? trim((string) $_SESSION["otp"]) : ""));
		if ($code === '') {
			return false;
		}

		$config = $this->loadConfig();
		if ($config === false) {
			return false;
		}

		$userConfig = $this->resolveUserConfig($driver, $server, $username);
		if (!empty($userConfig['error'])) {
			return false;
		}
		$totpAuths = $this->filterAuthenticatorsByType($userConfig['authenticators'], 'totp');
		if (!empty($totpAuths)) {
			if ($consume) {
				Adminer\restart_session();
				try {
					$matched = $this->matchTotpSlot($driver, $server, $username, $code, $now, $totpAuths);
					if ($matched !== null) {
						if (!isset($_SESSION["otp_last_slot"]) || !is_array($_SESSION["otp_last_slot"])) {
							$_SESSION["otp_last_slot"] = array();
						}
						$_SESSION["otp_last_slot"][$matched['key']] = $matched['slot'];
						return true;
					}
				} finally {
					Adminer\stop_session();
				}
			} elseif ($this->matchTotpSlot($driver, $server, $username, $code, $now, $totpAuths) !== null) {
				return true;
			}
		}

		$emailAuths = $this->filterAuthenticatorsByType($userConfig['authenticators'], 'email');
		if (!empty($emailAuths)) {
			$slotKey = $this->sessionKey($driver, $server, $username);
			return ($this->verifyEmailOtp($slotKey, $code, $consume, $now) === 'valid');
		}
		return false;
	}

	/** Compute zero-padded TOTP code for a given time slot
	* @param int $timeSlot
	* @param string|null $secret raw binary secret (defaults to legacy single secret)
	* @param int|null $digits number of digits (defaults to configured TOTP digits)
	* @param string $algorithm HMAC hash algorithm ('sha1', 'sha256', or 'sha512')
	* @return string
	*/
	function getOtp(
		$timeSlot,
		#[\SensitiveParameter]
		$secret = null,
		$digits = null,
		$algorithm = 'sha1'
	) {
		if ($secret === null) {
			$secret = (is_string($this->secret) ? $this->decodeSecret($this->secret) : '');
		}
		if (!is_string($secret) || $secret === '' || $timeSlot < 0) {
			return '';
		}
		$algo = strtolower(trim((string) $algorithm));
		if ($algo !== 'sha1' && $algo !== 'sha256' && $algo !== 'sha512') {
			return '';
		}
		$numDigits = ($digits !== null ? self::clampInt($digits, 6, 8) : $this->getEffectiveTotpDigits());
		$high = (PHP_INT_SIZE >= 8 ? (($timeSlot >> 32) & 0xFFFFFFFF) : 0);
		$low = $timeSlot & 0xFFFFFFFF;
		$data = pack('NN', $high, $low);
		$hash = hash_hmac($algo, $data, $secret, true);
		$offset = ord(substr($hash, -1)) & 0xF;
		$unpacked = unpack('N', substr($hash, $offset, 4));
		$code = ($unpacked[1] & 0x7FFFFFFF) % (int) pow(10, $numDigits);
		return str_pad((string) $code, $numDigits, '0', STR_PAD_LEFT);
	}

	/** Decode a Base32 (RFC 4648), Base64, or raw binary secret into raw bytes
	* @param string $secret
	* @return string
	*/
	function decodeSecret(
		#[\SensitiveParameter]
		$secret
	) {
		if (!is_string($secret) || $secret === '') {
			return '';
		}
		if (strncmp($secret, 'base32:', 7) === 0) {
			return self::base32Decode(substr($secret, 7));
		}
		if (strncmp($secret, 'base64:', 7) === 0) {
			$decoded = base64_decode(substr($secret, 7), true);
			return ($decoded === false ? '' : $decoded);
		}
		$cleaned = preg_replace('/[\s-]+/', '', $secret);
		if (strlen($cleaned) >= 16 && preg_match('/^[A-Z2-7]+=*$/', $cleaned)) {
			$decoded = self::base32Decode($cleaned);
			if ($decoded !== '') {
				return $decoded;
			}
		}
		return $secret;
	}

	/** Decode an RFC 4648 Base32 string
	* @param string $input
	* @return string
	*/
	static function base32Decode(
		#[\SensitiveParameter]
		$input
	) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$input = rtrim(strtoupper(preg_replace('/[\s-]+/', '', (string) $input)), '=');
		if ($input === '') {
			return '';
		}
		$buffer = 0;
		$bitsLeft = 0;
		$output = '';
		$len = strlen($input);
		for ($i = 0; $i < $len; $i++) {
			$val = strpos($alphabet, $input[$i]);
			if ($val === false) {
				return '';
			}
			$buffer = ($buffer << 5) | $val;
			$bitsLeft += 5;
			if ($bitsLeft >= 8) {
				$bitsLeft -= 8;
				$output .= chr(($buffer >> $bitsLeft) & 0xFF);
			}
		}
		return $output;
	}

	/** Mask an email address for safe UI display (e.g. al***@example.com)
	* @param string $email
	* @return string
	*/
	static function maskEmail($email) {
		$email = trim((string) $email);
		$at = strrpos($email, '@');
		if ($at === false || $at === 0) {
			return '***';
		}
		$local = substr($email, 0, $at);
		$domain = substr($email, $at + 1);
		$len = strlen($local);
		if ($len <= 1) {
			$prefix = '';
		} elseif ($len === 2) {
			$prefix = substr($local, 0, 1);
		} else {
			$prefix = substr($local, 0, 2);
		}
		return $prefix . '***@' . $domain;
	}

	/** Issue (or rate-limit re-issuance of) an Email OTP challenge after DB password verification
	* @param string $slotKey
	* @param string $typedKey
	* @param string $driver
	* @param string $server
	* @param string $username
	* @param list<array<string, mixed>> $emailAuths
	* @param int|null $now
	* @return string HTML message rendered on Adminer login form
	*/
	private function issueEmailOtp($slotKey, $typedKey, $driver, $server, $username, $emailAuths, $now = null) {
		$now = ($now !== null ? (int) $now : $this->now());
		$emailCfg = $this->getEmailSettings($emailAuths[0]['data']);

		$recipients = array();
		foreach ($emailAuths as $auth) {
			$addr = (isset($auth['data']['email']) ? $this->sanitizeEmailAddress($auth['data']['email']) : '');
			if ($addr !== '' && !in_array($addr, $recipients, true)) {
				$recipients[] = $addr;
				if (count($recipients) >= 5) {
					break;
				}
			}
		}
		if (empty($recipients)) {
			$this->clearPendingOtpInput($slotKey, $typedKey, true);
			return $this->lang('2FA configuration error.');
		}

		$maskedList = array();
		foreach ($recipients as $addr) {
			$maskedList[] = self::maskEmail($addr);
		}
		$maskedDisplay = implode(', ', $maskedList);

		// Lock and inspect session state BEFORE network/SMTP I/O, reserving the cooldown slot to
		// prevent concurrent same-session requests from bypassing resend_cooldown.
		$hadPreviousCooldown = false;
		$previousCooldown = 0;
		Adminer\restart_session();
		try {
			$existing = (isset($_SESSION["otp_email"][$slotKey]) && is_array($_SESSION["otp_email"][$slotKey]) ? $_SESSION["otp_email"][$slotKey] : null);
			$isActive = false;
			$lastSent = (isset($_SESSION["otp_email_cooldown"][$slotKey]) ? (int) $_SESSION["otp_email_cooldown"][$slotKey] : 0);
			if ($existing !== null) {
				$expires = (isset($existing['expires']) ? (int) $existing['expires'] : 0);
				$sentAt = (isset($existing['sent_at']) ? (int) $existing['sent_at'] : 0);
				$attempts = (isset($existing['attempts']) ? (int) $existing['attempts'] : 0);
				$maxAttempts = (isset($existing['max_attempts']) ? (int) $existing['max_attempts'] : $emailCfg['max_attempts']);
				$isActive = ($now <= $expires) && ($attempts < $maxAttempts);
				if ($sentAt > $lastSent) {
					$lastSent = $sentAt;
				}
			}
			if ($lastSent > 0 && $emailCfg['resend_cooldown'] > 0 && ($now - $lastSent) < $emailCfg['resend_cooldown']) {
				$this->unsetPendingOtpKeys($slotKey, $typedKey);
				if ($isActive) {
					return $this->lang('Verification code already sent to %s. Please wait before requesting a new code.', Adminer\h($maskedDisplay));
				}
				return $this->lang('Please wait before requesting a new verification code.');
			}

			if (!isset($_SESSION["otp_email_cooldown"]) || !is_array($_SESSION["otp_email_cooldown"])) {
				$_SESSION["otp_email_cooldown"] = array();
			}
			if (array_key_exists($slotKey, $_SESSION["otp_email_cooldown"])) {
				$hadPreviousCooldown = true;
				$previousCooldown = (int) $_SESSION["otp_email_cooldown"][$slotKey];
			}
			$_SESSION["otp_email_cooldown"][$slotKey] = $now;
		} finally {
			Adminer\stop_session();
		}

		$digits = $emailCfg['digits'];
		$code = str_pad((string) random_int(0, (int) pow(10, $digits) - 1), $digits, '0', STR_PAD_LEFT);
		$nonce = bin2hex(random_bytes(32));
		$hash = hash_hmac('sha256', $code, $nonce);

		$minutes = (int) max(1, ceil($emailCfg['ttl'] / 60));
		$body = strtr($emailCfg['body'], array(
			'{code}' => $code,
			'{minutes}' => (string) $minutes,
			'{ttl}' => (string) $emailCfg['ttl'],
			'{username}' => $this->sanitizeHeaderValue($username),
			'{server}' => $this->sanitizeHeaderValue($server),
			'{driver}' => $this->sanitizeHeaderValue($driver),
		));

		$delivered = 0;
		foreach ($recipients as $addr) {
			if ($this->sendEmailMessage($addr, $emailCfg['subject'], $body, $emailCfg['from'])) {
				$delivered++;
			}
		}

		Adminer\restart_session();
		try {
			$this->unsetPendingOtpKeys($slotKey, $typedKey);
			if ($delivered === 0) {
				if (isset($_SESSION["otp_email_cooldown"][$slotKey]) && (int) $_SESSION["otp_email_cooldown"][$slotKey] === $now) {
					if ($hadPreviousCooldown) {
						$_SESSION["otp_email_cooldown"][$slotKey] = $previousCooldown;
					} else {
						unset($_SESSION["otp_email_cooldown"][$slotKey]);
					}
				}
				return $this->lang('Failed to send verification code.');
			}
			if (!isset($_SESSION["otp_email"]) || !is_array($_SESSION["otp_email"])) {
				$_SESSION["otp_email"] = array();
			}
			if (!isset($_SESSION["otp_email_cooldown"]) || !is_array($_SESSION["otp_email_cooldown"])) {
				$_SESSION["otp_email_cooldown"] = array();
			}
			$_SESSION["otp_email_cooldown"][$slotKey] = $now;
			$_SESSION["otp_email"][$slotKey] = array(
				'hash' => $hash,
				'nonce' => $nonce,
				'digits' => $digits,
				'expires' => $now + $emailCfg['ttl'],
				'sent_at' => $now,
				'attempts' => 0,
				'max_attempts' => $emailCfg['max_attempts'],
				'masked_to' => $maskedDisplay,
			);
		} finally {
			Adminer\stop_session();
		}
		return $this->lang('Verification code sent to %s.', Adminer\h($maskedDisplay));
	}

	/** Verify a submitted OTP against the pending Email OTP challenge in session
	* @param string $slotKey
	* @param string $otp
	* @param bool $consume increment attempt count and delete challenge on success/exhaustion/expiry
	* @param int|null $now
	* @return string 'valid'|'invalid'|'expired'|'exhausted'|'none'
	*/
	private function verifyEmailOtp($slotKey, $otp, $consume = true, $now = null) {
		if ($consume) {
			Adminer\restart_session();
		}
		try {
			if (!isset($_SESSION["otp_email"][$slotKey]) || !is_array($_SESSION["otp_email"][$slotKey])) {
				return 'none';
			}
			$challenge = $_SESSION["otp_email"][$slotKey];
			if (!isset($challenge['hash'], $challenge['nonce'], $challenge['expires'], $challenge['digits'])) {
				if ($consume) {
					unset($_SESSION["otp_email"][$slotKey]);
				}
				return 'none';
			}

			$now = ($now !== null ? (int) $now : $this->now());
			if ($now > (int) $challenge['expires']) {
				if ($consume) {
					unset($_SESSION["otp_email"][$slotKey]);
				}
				return 'expired';
			}

			$attempts = (isset($challenge['attempts']) ? (int) $challenge['attempts'] : 0);
			$maxAttempts = (isset($challenge['max_attempts']) ? max(1, (int) $challenge['max_attempts']) : 5);
			if ($attempts >= $maxAttempts) {
				if ($consume) {
					unset($_SESSION["otp_email"][$slotKey]);
				}
				return 'exhausted';
			}

			$cleanOtp = preg_replace('/\s+/', '', trim((string) $otp));
			$challengeDigits = self::clampInt($challenge['digits'], 6, 9);

			if ($consume) {
				$attempts++;
				$_SESSION["otp_email"][$slotKey]['attempts'] = $attempts;
			}

			$formatValid = (bool) preg_match('/^\d{' . $challengeDigits . '}$/', $cleanOtp);
			$candidateHash = hash_hmac('sha256', $cleanOtp, (string) $challenge['nonce']);
			$matched = $formatValid && hash_equals((string) $challenge['hash'], $candidateHash);

			if ($matched) {
				if ($consume) {
					unset($_SESSION["otp_email"][$slotKey]);
				}
				return 'valid';
			}

			if ($consume && $attempts >= $maxAttempts) {
				unset($_SESSION["otp_email"][$slotKey]);
				return 'exhausted';
			}
			return 'invalid';
		} finally {
			if ($consume) {
				Adminer\stop_session();
			}
		}
	}

	/** Send an Email OTP via configured mail_sender callable or hardened PHP mail()
	* @param string $to
	* @param string $subject
	* @param string $body
	* @param string $from
	* @return bool
	*/
	private function sendEmailMessage($to, $subject, $body, $from = '') {
		$cleanTo = $this->sanitizeEmailAddress($to);
		if ($cleanTo === '') {
			return false;
		}
		$cleanSubject = $this->sanitizeHeaderValue($subject);
		if ($cleanSubject === '') {
			$cleanSubject = 'Adminer verification code';
		}
		$cleanFrom = ($from !== '' ? $this->sanitizeEmailAddress($from) : '');

		$headers = array(
			'MIME-Version' => '1.0',
			'Content-Type' => 'text/plain; charset=UTF-8',
			'Auto-Submitted' => 'auto-generated',
			'X-Auto-Response-Suppress' => 'All',
		);
		if ($cleanFrom !== '') {
			$headers['From'] = $cleanFrom;
		}

		if (isset($this->options['mail_sender']) && is_callable($this->options['mail_sender'])) {
			return (bool) call_user_func($this->options['mail_sender'], $cleanTo, $cleanSubject, (string) $body, $headers);
		}

		$encodedSubject = (preg_match('/[^\x20-\x7E]/', $cleanSubject) ? '=?UTF-8?B?' . base64_encode($cleanSubject) . '?=' : $cleanSubject);
		$cleanHeaders = array();
		foreach ($headers as $k => $v) {
			$cleanHeaders[$k] = $this->sanitizeHeaderValue($v);
		}
		$additionalParams = '';
		if ($cleanFrom !== '' && preg_match('/^[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/', $cleanFrom)) {
			$additionalParams = '-f' . $cleanFrom;
		}
		return (bool) @mail($cleanTo, $encodedSubject, (string) $body, $cleanHeaders, $additionalParams);
	}

	/** Find the first matching non-replayed TOTP time slot across all configured TOTP authenticators
	* @param string $driver
	* @param string $server
	* @param string $username
	* @param string $otp
	* @param int|null $now
	* @param list<array<string, mixed>>|null $totpAuths
	* @return array{slot: int, key: string}|null
	*/
	private function matchTotpSlot($driver, $server, $username, $otp, $now = null, $totpAuths = null, $usedSlots = array()) {
		$otp = preg_replace('/\s+/', '', trim((string) $otp));
		if (!preg_match('/^\d{6,8}$/', $otp)) {
			return null;
		}

		if ($totpAuths === null) {
			$userConfig = $this->resolveUserConfig($driver, $server, $username);
			if (!empty($userConfig['error'])) {
				return null;
			}
			$totpAuths = $this->filterAuthenticatorsByType($userConfig['authenticators'], 'totp');
		}
		if (empty($totpAuths)) {
			return null;
		}

		$timestamp = ($now !== null ? (int) $now : $this->now());
		$slotKey = $this->sessionKey($driver, $server, $username);
		$defaultDigits = $this->getEffectiveTotpDigits();
		$defaultPeriod = $this->getEffectiveTotpPeriod();
		$window = $this->getEffectiveTotpWindow();

		$skews = array(0);
		for ($i = 1; $i <= $window; $i++) {
			$skews[] = -$i;
			$skews[] = $i;
		}

		foreach ($totpAuths as $idx => $auth) {
			$data = (isset($auth['data']) && is_array($auth['data']) ? $auth['data'] : array());
			$rawSecret = (isset($data['secret']) && is_string($data['secret']) ? $data['secret'] : '');
			$binarySecret = $this->decodeSecret($rawSecret);
			if ($binarySecret === '') {
				continue;
			}
			// Enforce minimum 80-bit (10-byte) secret length for v1 TOTP authenticators
			if ($this->loadedIsV1 && strlen($binarySecret) < 10) {
				continue;
			}
			$algorithm = 'sha1';
			if (isset($data['algorithm'])) {
				if (!is_string($data['algorithm'])) {
					continue;
				}
				$algorithm = strtolower(trim($data['algorithm']));
				if ($algorithm !== 'sha1' && $algorithm !== 'sha256' && $algorithm !== 'sha512') {
					continue;
				}
			}
			$authDigits = (isset($data['digits']) ? self::clampInt($data['digits'], 6, 8) : $defaultDigits);
			if (strlen($otp) !== $authDigits) {
				continue;
			}
			$authPeriod = (isset($data['period']) ? self::clampInt($data['period'], 1, 86400) : $defaultPeriod);
			$authId = (isset($auth['id']) && is_string($auth['id']) && $auth['id'] !== '' ? 'id:' . $auth['id'] : 'idx:' . $idx . ':' . $authPeriod);
			$replayKey = $slotKey . "\0" . $authId;
			$lastSlot = (isset($_SESSION["otp_last_slot"][$replayKey]) ? (int) $_SESSION["otp_last_slot"][$replayKey] : null);
			$usedKey = hash_hmac('sha256', $algorithm . ' ' . $authPeriod, $binarySecret);
			if (isset($usedSlots[$usedKey]) && ($lastSlot === null || $usedSlots[$usedKey] > $lastSlot)) {
				$lastSlot = $usedSlots[$usedKey];
			}
			$timeSlot = (int) floor($timestamp / $authPeriod);
			foreach ($skews as $skew) {
				$candidateSlot = $timeSlot + $skew;
				if ($candidateSlot < 0) {
					continue;
				}
				if ($lastSlot !== null && $candidateSlot <= $lastSlot) {
					continue;
				}
				$expected = $this->getOtp($candidateSlot, $binarySecret, $authDigits, $algorithm);
				if ($expected !== '' && hash_equals($expected, $otp)) {
					return array(
						'slot' => $candidateSlot,
						'key' => $replayKey,
						'used' => $usedKey,
						'expires' => ($candidateSlot + $window + 1) * $authPeriod,
					);
				}
			}
		}
		return null;
	}

	/** Open and lock the file that counts invalid codes and remembers used ones for all sessions
	* @return array{fp: resource, data: array<string, mixed>}|null null if it can't be used safely
	*/
	private function openState() {
		$filename = $this->stateFile();
		if (is_link($filename)) {
			error_log("AdminerLoginMfa: the state file is a symbolic link: $filename");
			return null;
		}
		$fp = @fopen($filename, 'c+');
		if (!$fp) {
			error_log("AdminerLoginMfa: can't open the state file: $filename");
			return null;
		}
		@chmod($filename, 0600);
		$stat = fstat($fp);
		if (function_exists('posix_geteuid') && (!$stat || $stat['uid'] !== posix_geteuid())) {
			error_log("AdminerLoginMfa: the state file belongs to another user: $filename");
			fclose($fp);
			return null;
		}
		for ($i = 0; !flock($fp, LOCK_EX | LOCK_NB); $i++) { // no endless wait, the session may be locked meanwhile
			if ($i >= 100) {
				error_log("AdminerLoginMfa: can't lock the state file: $filename");
				fclose($fp);
				return null;
			}
			usleep(50000);
		}
		$data = json_decode((string) stream_get_contents($fp), true);
		return array('fp' => $fp, 'data' => (is_array($data) ? $data : array()));
	}

	/** Unlock the state file, after writing it if $write
	* @param array{fp: resource, data: array<string, mixed>} $state
	* @param bool $write
	* @return bool false if it couldn't be written
	*/
	private function closeState($state, $write = false) {
		$return = true;
		if ($write) {
			$now = $this->now();
			$data = array();
			foreach ($state['data'] as $account => $entry) {
				$entry = $this->pruneStateEntry($entry, $now);
				if ($entry) {
					$data[$account] = $entry;
				}
			}
			$json = (string) json_encode($data, JSON_FORCE_OBJECT);
			$return = rewind($state['fp'])
				&& fwrite($state['fp'], $json) === strlen($json)
				&& ftruncate($state['fp'], strlen($json))
				&& fflush($state['fp'])
			;
			if (!$return) {
				error_log("AdminerLoginMfa: can't write the state file: " . $this->stateFile());
			}
		}
		flock($state['fp'], LOCK_UN);
		fclose($state['fp']);
		return $return;
	}

	private function pruneStateEntry($entry, $now) {
		$return = array();
		if (!is_array($entry)) {
			return $return;
		}
		// The count is forgotten a day after the last invalid code
		if (!empty($entry['failures']) && isset($entry['failed_at']) && $entry['failed_at'] > $now - 86400) {
			$return['failures'] = (int) $entry['failures'];
			$return['failed_at'] = (int) $entry['failed_at'];
		}
		if (isset($entry['used']) && is_array($entry['used'])) {
			foreach ($entry['used'] as $key => $used) {
				if (is_array($used) && isset($used['slot'], $used['expires']) && $used['expires'] >= $now) {
					$return['used'][$key] = $used;
				}
			}
		}
		return $return;
	}

	private function stateFile() {
		if (isset($this->options['state_file']) && is_string($this->options['state_file']) && $this->options['state_file'] !== '') {
			return $this->options['state_file'];
		}
		return (function_exists('Adminer\\get_temp_dir') ? Adminer\get_temp_dir() : sys_get_temp_dir()) . '/adminer-mfa-state.json';
	}

	/** Key of a user in the state file; without the server, which can be typed in several ways */
	private function stateAccount($driver, $username) {
		$driver = $this->normalizeDriver($driver);
		if ($this->isCaseInsensitiveUsernameDriver($driver)) {
			$username = strtolower($username);
		}
		return hash('sha256', $driver . "\0" . $username);
	}

	private function isAccountLocked($data, $account) {
		$entry = (isset($data[$account]) ? $this->pruneStateEntry($data[$account], $this->now()) : array());
		return isset($entry['failures'])
			&& $entry['failures'] >= $this->intOption('max_failures', 10, 1, 1000)
			&& $entry['failed_at'] > $this->now() - $this->intOption('lockout', 1800, 1, 86400)
		;
	}

	private function recordInvalidCode(&$data, $account) {
		$entry = (isset($data[$account]) ? $this->pruneStateEntry($data[$account], $this->now()) : array());
		$entry['failures'] = (isset($entry['failures']) ? $entry['failures'] : 0) + 1;
		$entry['failed_at'] = $this->now();
		$data[$account] = $entry;
	}

	private function recordValidCode(&$data, $account, $matched) {
		$entry = (isset($data[$account]) && is_array($data[$account]) ? $data[$account] : array());
		unset($entry['failures'], $entry['failed_at']);
		if ($matched !== null) {
			$entry['used'][$matched['used']] = array('slot' => $matched['slot'], 'expires' => $matched['expires']);
		}
		$data[$account] = $entry;
	}

	/** @return array<string, int> last used time slot of each secret */
	private function usedSlots($data, $account) {
		$return = array();
		if (isset($data[$account]['used']) && is_array($data[$account]['used'])) {
			foreach ($data[$account]['used'] as $key => $used) {
				if (isset($used['slot'])) {
					$return[$key] = (int) $used['slot'];
				}
			}
		}
		return $return;
	}

	private function intOption($name, $default, $min, $max) {
		if (isset($this->options[$name])) {
			return self::clampInt($this->options[$name], $min, $max);
		}
		if ($this->loadedIsV1 && isset($this->loadedSettings[$name])) {
			return self::clampInt($this->loadedSettings[$name], $min, $max);
		}
		return $default;
	}

	private function hasPendingOtpInput($slotKey, $typedKey) {
		if (isset($_SESSION["otp_pending"]) && is_array($_SESSION["otp_pending"])) {
			if (array_key_exists($slotKey, $_SESSION["otp_pending"]) || array_key_exists($typedKey, $_SESSION["otp_pending"])) {
				return true;
			}
		}
		return isset($_SESSION["otp"]);
	}

	private function readPendingOtpInput($slotKey, $typedKey) {
		if (isset($_SESSION["otp_pending"]) && is_array($_SESSION["otp_pending"])) {
			if (isset($_SESSION["otp_pending"][$slotKey]) && is_string($_SESSION["otp_pending"][$slotKey])) {
				return trim($_SESSION["otp_pending"][$slotKey]);
			}
			if (isset($_SESSION["otp_pending"][$typedKey]) && is_string($_SESSION["otp_pending"][$typedKey])) {
				return trim($_SESSION["otp_pending"][$typedKey]);
			}
		}
		return (isset($_SESSION["otp"]) && is_string($_SESSION["otp"]) ? trim($_SESSION["otp"]) : "");
	}

	private function unsetPendingOtpKeys($slotKey, $typedKey) {
		unset($_SESSION["otp"]);
		if (isset($_SESSION["otp_pending"]) && is_array($_SESSION["otp_pending"])) {
			unset($_SESSION["otp_pending"][$slotKey], $_SESSION["otp_pending"][$typedKey]);
			if (empty($_SESSION["otp_pending"])) {
				unset($_SESSION["otp_pending"]);
			}
		}
	}

	private function clearPendingOtpInput($slotKey, $typedKey, $clearVerified) {
		Adminer\restart_session();
		try {
			$this->unsetPendingOtpKeys($slotKey, $typedKey);
			if ($clearVerified && isset($_SESSION["otp_verified"]) && is_array($_SESSION["otp_verified"])) {
				unset($_SESSION["otp_verified"][$slotKey]);
			}
		} finally {
			Adminer\stop_session();
		}
	}

	/** Fingerprint of active authenticators so rotating/revoking MFA invalidates existing verified sessions
	* @param list<array<string, mixed>> $activeAuths
	* @return string
	*/
	private function authenticatorFingerprint($activeAuths) {
		$encoded = json_encode($activeAuths);
		return hash('sha256', ($encoded !== false ? $encoded : ''));
	}

	private function isSessionOtpVerified($slotKey, $authFingerprint) {
		if (!isset($_SESSION["otp_verified"][$slotKey])) {
			return false;
		}
		$entry = $_SESSION["otp_verified"][$slotKey];
		if (!is_array($entry) || !isset($entry['fp']) || !is_string($entry['fp'])) {
			return false;
		}
		if (!hash_equals($authFingerprint, $entry['fp'])) {
			return false;
		}
		$ttl = $this->getEffectiveSessionTtl();
		if ($ttl > 0) {
			$verifiedAt = (isset($entry['at']) ? (int) $entry['at'] : 0);
			if ($verifiedAt <= 0 || ($this->now() - $verifiedAt) > $ttl) {
				return false;
			}
		}
		return true;
	}

	private function markSessionOtpVerified($slotKey, $typedKey, $authFingerprint) {
		if (!isset($_SESSION["otp_verified"]) || !is_array($_SESSION["otp_verified"])) {
			$_SESSION["otp_verified"] = array();
		}
		$_SESSION["otp_verified"][$slotKey] = array(
			'at' => $this->now(),
			'fp' => $authFingerprint,
		);
		if ($typedKey !== $slotKey) {
			if (!isset($_SESSION["otp_verified_aliases"]) || !is_array($_SESSION["otp_verified_aliases"])) {
				$_SESSION["otp_verified_aliases"] = array();
			}
			$_SESSION["otp_verified_aliases"][$typedKey] = $slotKey;
		}
		if (session_status() === PHP_SESSION_ACTIVE && !headers_sent()) {
			@session_regenerate_id(true);
		}
	}

	private function getEffectiveSessionTtl() {
		if (isset($this->options['session_ttl'])) {
			return self::clampInt($this->options['session_ttl'], 0, 86400 * 30);
		}
		if ($this->loadedIsV1 && isset($this->loadedSettings['session_ttl'])) {
			return self::clampInt($this->loadedSettings['session_ttl'], 0, 86400 * 30);
		}
		return 0;
	}

	private function postAuthString($key) {
		if (isset($_POST["auth"]) && is_array($_POST["auth"]) && isset($_POST["auth"][$key]) && is_string($_POST["auth"][$key])) {
			return $_POST["auth"][$key];
		}
		return '';
	}

	private function isLogoutRequestAuthorized() {
		if (!isset($_SESSION["token"]) || !function_exists('Adminer\\verify_token')) {
			return true;
		}
		return (bool) Adminer\verify_token();
	}

	private function getEffectiveRequireAll() {
		if ($this->explicitRequireAll) {
			return $this->requireAll;
		}
		if ($this->loadedIsV1 && isset($this->loadedSettings['require_all'])) {
			return (bool) $this->loadedSettings['require_all'];
		}
		return $this->requireAll;
	}

	private function getEffectiveTotpDigits() {
		if (!$this->explicitDigits && $this->loadedIsV1 && isset($this->loadedSettings['totp']['digits'])) {
			return self::clampInt($this->loadedSettings['totp']['digits'], 6, 8);
		}
		return $this->digits;
	}

	private function getEffectiveTotpPeriod() {
		if (!$this->explicitPeriod && $this->loadedIsV1 && isset($this->loadedSettings['totp']['period'])) {
			return self::clampInt($this->loadedSettings['totp']['period'], 1, 86400);
		}
		return $this->period;
	}

	private function getEffectiveTotpWindow() {
		if (!$this->explicitWindow && $this->loadedIsV1 && isset($this->loadedSettings['totp']['window'])) {
			return self::clampInt($this->loadedSettings['totp']['window'], 0, 10);
		}
		return $this->window;
	}

	/** Merge Email OTP settings from defaults, JSON settings.email, constructor $options, and per-authenticator overrides
	* @param array<string, mixed> $authData
	* @return array<string, mixed>
	*/
	private function getEmailSettings($authData = array()) {
		$jsonEmail = ($this->loadedIsV1 && isset($this->loadedSettings['email']) && is_array($this->loadedSettings['email']) ? $this->loadedSettings['email'] : array());
		$from = (isset($jsonEmail['from']) && is_string($jsonEmail['from']) ? $jsonEmail['from'] : '');
		if (isset($this->options['email_from']) && is_string($this->options['email_from'])) {
			$from = $this->options['email_from'];
		}
		$subject = (isset($jsonEmail['subject']) && is_string($jsonEmail['subject']) ? $jsonEmail['subject'] : 'Adminer verification code');
		if (isset($this->options['email_subject']) && is_string($this->options['email_subject'])) {
			$subject = $this->options['email_subject'];
		}
		if (isset($authData['subject']) && is_string($authData['subject']) && trim($authData['subject']) !== '') {
			$subject = $authData['subject'];
		}
		$body = (isset($jsonEmail['body']) && is_string($jsonEmail['body'])
			? $jsonEmail['body']
			: "Your Adminer one-time verification code is: {code}\n\nThis code expires in {minutes} minutes."
		);
		if (isset($this->options['email_body']) && is_string($this->options['email_body'])) {
			$body = $this->options['email_body'];
		}

		$digits = (isset($jsonEmail['digits']) ? $jsonEmail['digits'] : 6);
		if (isset($this->options['email_digits'])) {
			$digits = $this->options['email_digits'];
		}
		if (isset($authData['digits'])) {
			$digits = $authData['digits'];
		}

		$ttl = (isset($jsonEmail['ttl']) ? $jsonEmail['ttl'] : 300);
		if (isset($this->options['email_ttl'])) {
			$ttl = $this->options['email_ttl'];
		}
		if (isset($authData['ttl'])) {
			$ttl = $authData['ttl'];
		}

		$maxAttempts = (isset($jsonEmail['max_attempts']) ? $jsonEmail['max_attempts'] : 5);
		if (isset($this->options['email_max_attempts'])) {
			$maxAttempts = $this->options['email_max_attempts'];
		}
		if (isset($authData['max_attempts'])) {
			$maxAttempts = $authData['max_attempts'];
		}

		$resendCooldown = (isset($jsonEmail['resend_cooldown']) ? $jsonEmail['resend_cooldown'] : 60);
		if (isset($this->options['email_resend_cooldown'])) {
			$resendCooldown = $this->options['email_resend_cooldown'];
		}
		if (isset($authData['resend_cooldown'])) {
			$resendCooldown = $authData['resend_cooldown'];
		}

		return array(
			'from' => $from,
			'subject' => $subject,
			'body' => $body,
			'digits' => self::clampInt($digits, 6, 9),
			'ttl' => self::clampInt($ttl, 30, 3600),
			'max_attempts' => self::clampInt($maxAttempts, 1, 20),
			'resend_cooldown' => self::clampInt($resendCooldown, 0, 600),
		);
	}

	private function sanitizeEmailAddress($email) {
		if (!is_string($email)) {
			return '';
		}
		$email = trim($email);
		if ($email === '' || preg_match('/[\r\n\0]/', $email)) {
			return '';
		}
		if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
			return '';
		}
		// Reject leading hyphens, quoted local-parts, spaces, commas, or shell-special characters
		if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/', $email)) {
			return '';
		}
		return $email;
	}

	private function sanitizeHeaderValue($value) {
		return trim(str_replace(array("\r", "\n", "\0"), '', (string) $value));
	}

	private static function clampInt($value, $min, $max) {
		return max($min, min($max, (int) $value));
	}

	private function now() {
		if (isset($this->options['clock']) && is_callable($this->options['clock'])) {
			return (int) call_user_func($this->options['clock']);
		}
		return time();
	}

	/** The driver the login form asks for, before Adminer connects; login() must not trust it */
	private function postedDriver() {
		$posted = $this->postAuthString("driver");
		if ($posted !== '') {
			return $posted;
		}
		if (defined('Adminer\\DRIVER')) {
			return (string) constant('Adminer\\DRIVER');
		}
		if (defined('DRIVER')) {
			return (string) constant('DRIVER');
		}
		foreach (array('pgsql', 'server', 'sqlite', 'sqlite2', 'oracle', 'mssql', 'firebird', 'mongo', 'elastic', 'clickhouse') as $drv) {
			if (isset($_GET[$drv])) {
				return $drv;
			}
		}
		$postedServer = $this->postAuthString("server");
		if ($postedServer !== '') {
			$srv = strtolower(trim($postedServer));
			if (strpos($srv, 'postgres') !== false || strpos($srv, 'pgsql') !== false || strpos($srv, ':5432') !== false) {
				return 'pgsql';
			}
			if (strpos($srv, 'mysql') !== false || strpos($srv, 'mariadb') !== false || strpos($srv, ':3306') !== false) {
				return 'server';
			}
		}
		return '';
	}

	/** The server the login form asks for, before Adminer connects; login() must not trust it */
	private function postedServer() {
		if (isset($_POST["auth"]) && is_array($_POST["auth"]) && array_key_exists("server", $_POST["auth"])) {
			return $this->postAuthString("server");
		}
		if (defined('Adminer\\SERVER')) {
			return (string) constant('Adminer\\SERVER');
		}
		if (defined('SERVER')) {
			return (string) constant('SERVER');
		}
		return '';
	}

	/** The user name whose MFA settings apply to the login that has just connected
	* The server can log a client in under a name other than the typed one: MySQL and MariaDB strip
	* enclosing single quotes ('alice' logs in alice) and end the name at a NUL byte, a proxy user
	* gets another account, and PostgreSQL cuts names to 63 bytes or applies ALTER ROLE ... SET role.
	* So the names the server reports decide, and the typed one too: the first that requires MFA,
	* or else the logged-in account.
	* @param string $driver
	* @param string $server
	* @param string $typed
	* @return string|null null if the logged-in account can't be read
	*/
	private function mfaUsername($driver, $server, $typed) {
		$names = $this->databaseUsers($driver, $typed);
		if ($names === null) {
			return null;
		}
		$names[] = $typed;
		foreach (array_unique($names) as $name) {
			$cfg = $this->resolveUserConfig($driver, $server, $name);
			if (!empty($cfg['error']) || $this->userConfigRequiresMfa($cfg)) {
				return $name;
			}
		}
		return $names[0];
	}

	/** The names the server knows the connection Adminer has just opened by, the logged-in account first
	* @param string $driver
	* @param string $typed
	* @return list<string>|null null if they can't be read
	*/
	private function databaseUsers($driver, $typed) {
		$driver = $this->normalizeDriver($driver);
		if ($driver === 'pgsql') {
			$sessionUser = $this->queryName("SELECT session_user");
			if ($sessionUser === null) {
				return null;
			}
			$names = array($sessionUser);
			$currentUser = $this->queryName("SELECT current_user");
			if ($currentUser !== null && $currentUser !== $sessionUser) {
				$names[] = $currentUser;
			}
			return $names;
		}
		if ($driver !== 'server') {
			return array();
		}
		$names = array();
		// USER() is the name the client logged in with, which differs from the account for a proxy user
		foreach (array("SELECT CURRENT_USER()", "SELECT USER()") as $query) {
			$name = $this->queryName($query);
			if ($name === null) {
				// Both MySQL and MariaDB support proxy users, so fail closed on expired passwords (1820)
				// unless the administrator explicitly opts in for non-proxied MariaDB deployments.
				$allowMariaExpired = !empty($this->options['allow_mariadb_expired_password']);
				$expired = ($allowMariaExpired && $this->lastErrorNumber() === 1820 && $this->isMariaDb());
				return ($expired && preg_match('~^[\w.-]{1,32}$~D', $typed) ? array() : null);
			}
			$names[] = (string) preg_replace('~@[^@]*$~D', '', $name);
		}
		return $names;
	}

	/** @return string|null */
	private function queryName($query) {
		$name = (function_exists('Adminer\\get_val') ? Adminer\get_val($query) : null);
		return (is_string($name) && $name !== '' ? $name : null);
	}

	/** Error number of the last query, 0 if unknown */
	private function lastErrorNumber() {
		$connection = (function_exists('Adminer\\connection') ? Adminer\connection() : null);
		return (is_object($connection) && isset($connection->errno) ? (int) $connection->errno : 0);
	}

	private function isMariaDb() {
		$connection = (function_exists('Adminer\\connection') ? Adminer\connection() : null);
		return (is_object($connection) && isset($connection->flavor) && $connection->flavor === 'maria');
	}

	/** The name the server will log in for a typed one, before connecting
	* Used where there is no connection yet (the login form's POST); login() asks the server.
	* MySQL and MariaDB end the name at a NUL byte and strip one pair of enclosing single quotes;
	* PostgreSQL cuts it to 63 bytes.
	* @param string $driver
	* @param string $username
	* @return string
	*/
	private function serverSideUsername($driver, $username) {
		if ($this->normalizeDriver($driver) === 'pgsql') {
			return substr($username, 0, 63);
		}
		if ($this->normalizeDriver($driver) !== 'server') {
			return $username;
		}
		$pos = strpos($username, "\0");
		if ($pos !== false) {
			$username = substr($username, 0, $pos);
		}
		if (strlen($username) > 1 && $username[0] === "'" && substr($username, -1) === "'") {
			$username = substr($username, 1, -1);
		}
		return $username;
	}

	private function sessionKey($driver, $server, $username) {
		return $this->normalizeDriver($driver) . "\0" . (string) $server . "\0" . (string) $username;
	}

	private function isJsonFilePath($value) {
		return is_string($value)
			&& strlen($value) > 5
			&& substr_compare($value, '.json', -5, 5, true) === 0
			&& !preg_match('/[\x00-\x1f\x7f]/', $value);
	}

	/** Check whether $value is a sequential list of raw/Base32 secret strings (global multi-device mode) */
	private function isSecretList($value) {
		if (!is_array($value) || empty($value)) {
			return false;
		}
		if (array_values($value) !== $value) {
			return false;
		}
		foreach ($value as $item) {
			if (!is_string($item) || $item === '') {
				return false;
			}
		}
		return true;
	}

	private function normalizeDriver($driver) {
		$d = strtolower(trim((string) $driver));
		if ($d === 'mysql' || $d === 'mariadb' || $d === '') {
			return 'server';
		}
		if ($d === 'psql' || $d === 'postgres' || $d === 'postgresql') {
			return 'pgsql';
		}
		return $d;
	}

	/** Normalize server host/port strings so equivalent forms (case, trailing FQDN dot, default port) match */
	private function normalizeServer($server, $normDriver = '') {
		$s = strtolower(trim((string) $server));
		if ($s === '') {
			return '';
		}
		$defaultPorts = array(
			'pgsql' => '5432',
			'server' => '3306',
			'mssql' => '1433',
			'oracle' => '1521',
			'firebird' => '3050',
			'mongo' => '27017',
		);
		$host = $s;
		$port = '';
		if ($s[0] === '[') {
			$close = strpos($s, ']');
			if ($close !== false) {
				$host = substr($s, 0, $close + 1);
				$rest = substr($s, $close + 1);
				if (strlen($rest) > 1 && $rest[0] === ':') {
					$port = substr($rest, 1);
				}
			}
		} else {
			$colon = strrpos($s, ':');
			if ($colon !== false && substr_count($s, ':') === 1) {
				$portPart = substr($s, $colon + 1);
				if (ctype_digit($portPart)) {
					$host = substr($s, 0, $colon);
					$port = $portPart;
				}
			}
		}
		if ($host !== '' && $host[0] !== '[') {
			$host = rtrim($host, '.');
		}
		if ($port !== '' && isset($defaultPorts[$normDriver]) && $port === $defaultPorts[$normDriver]) {
			$port = '';
		}
		return ($port !== '' ? $host . ':' . $port : $host);
	}

	private function isCaseInsensitiveUsernameDriver($normDriver) {
		if (isset($this->options['case_insensitive_usernames'])) {
			return (bool) $this->options['case_insensitive_usernames'];
		}
		if ($this->loadedIsV1 && isset($this->loadedSettings['case_insensitive_usernames'])) {
			return (bool) $this->loadedSettings['case_insensitive_usernames'];
		}
		return ($normDriver === 'mssql' || $normDriver === 'oracle' || $normDriver === 'firebird');
	}

	/** Load and cache configuration once per request; returns array (map), null (global secret/list or callable), or false (error) */
	private function loadConfig() {
		if ($this->configLoaded) {
			return $this->loadedConfig;
		}
		$this->configLoaded = true;
		$this->loadedIsV1 = false;
		$this->loadedSettings = array();
		$this->normalizedScopes = null;

		if (is_callable($this->secret) || $this->isSecretList($this->secret)) {
			$this->loadedConfig = null;
			return null;
		}

		$decoded = null;
		if (is_array($this->secret)) {
			$decoded = $this->secret;
		} elseif ($this->isJsonFilePath($this->secret)) {
			// Fail closed if the configured JSON file is missing, unreachable, empty, oversized, or corrupt
			if (!is_file($this->secret) || !is_readable($this->secret)) {
				$this->loadedConfig = false;
				return false;
			}
			$raw = @file_get_contents($this->secret, false, null, 0, 10485761);
			if ($raw === false || strlen($raw) > 10485760) {
				$this->loadedConfig = false;
				return false;
			}
			$rawTrimmed = trim($raw);
			if ($rawTrimmed === '') {
				$this->loadedConfig = false;
				return false;
			}
			$decoded = json_decode($rawTrimmed, true);
			if (!is_array($decoded) || json_last_error() !== JSON_ERROR_NONE) {
				$this->loadedConfig = false;
				return false;
			}
		} elseif (is_string($this->secret)) {
			$this->loadedConfig = null;
			return null;
		} else {
			// e.g. false from getenv() or from base64_decode() in strict mode
			$this->loadedConfig = false;
			return false;
		}

		if (!empty($decoded) && array_values($decoded) === $decoded) {
			// A list instead of a map: secrets with an empty one among them, or a list in a JSON file
			$this->loadedConfig = false;
			return false;
		}

		if ($this->detectV1Config($decoded)) {
			foreach ($decoded as $key => $value) {
				if (is_array($value) && !in_array((string) $key, array('version', 'settings', 'users'), true)) {
					// Users outside "users" would be ignored
					$this->loadedConfig = false;
					return false;
				}
			}
			if (array_key_exists('version', $decoded)) {
				if (!is_int($decoded['version']) || $decoded['version'] !== 1) {
					$this->loadedConfig = false;
					return false;
				}
			}
			if (array_key_exists('users', $decoded) && !is_array($decoded['users'])) {
				$this->loadedConfig = false;
				return false;
			}
			if (array_key_exists('settings', $decoded) && !is_array($decoded['settings'])) {
				$this->loadedConfig = false;
				return false;
			}
			$this->loadedIsV1 = true;
			$this->loadedSettings = (isset($decoded['settings']) && is_array($decoded['settings']) ? $decoded['settings'] : array());
		}

		$this->loadedConfig = $decoded;
		return $decoded;
	}

	/** Detect whether an associative config array uses the extensible v1 schema */
	private function detectV1Config($map) {
		if (!is_array($map)) {
			return false;
		}
		// Any top-level 'version' key triggers schema version validation (so e.g. "2" fails closed)
		if (array_key_exists('version', $map)) {
			return true;
		}
		// A list is the devices of a user with that name in the v0 format
		foreach (array('users', 'settings') as $key) {
			if (isset($map[$key]) && is_array($map[$key]) && array_values($map[$key]) !== $map[$key]) {
				return true;
			}
		}
		return false;
	}

	/** Build a normalized index of driver@server, driver, wildcard, and flat user scopes */
	private function getNormalizedScopes($scopes) {
		if ($this->normalizedScopes !== null) {
			return $this->normalizedScopes;
		}
		$scoped = array();
		$drivers = array();
		$wildcard = array();
		$direct = array();

		foreach ($scopes as $rawKey => $entry) {
			if ($this->isDirectUserEntry($entry)) {
				$direct[(string) $rawKey] = $entry;
				continue;
			}
			if (!is_array($entry) || (isset($entry['required']) && is_bool($entry['required']))) {
				$direct[(string) $rawKey] = $entry; // a user; normalizeUserRecord() judges the entry
				continue;
			}
			$keyStr = (string) $rawKey;
			if ($keyStr === '*') {
				foreach ($entry as $u => $uVal) {
					$wildcard[(string) $u] = $uVal;
				}
				continue;
			}
			$atPos = strpos($keyStr, '@');
			if ($atPos !== false) {
				$dPart = $this->normalizeDriver(substr($keyStr, 0, $atPos));
				$sPart = $this->normalizeServer(substr($keyStr, $atPos + 1), $dPart);
				if ($dPart !== '' && $sPart !== '') {
					$normKey = $dPart . '@' . $sPart;
					if (!isset($scoped[$normKey])) {
						$scoped[$normKey] = array();
					}
					foreach ($entry as $u => $uVal) {
						$scoped[$normKey][(string) $u] = $uVal;
					}
				}
			} else {
				$dPart = $this->normalizeDriver($keyStr);
				if ($dPart !== '') {
					if (!isset($drivers[$dPart])) {
						$drivers[$dPart] = array();
					}
					foreach ($entry as $u => $uVal) {
						$drivers[$dPart][(string) $u] = $uVal;
					}
				}
			}
		}

		$this->normalizedScopes = array(
			'scoped' => $scoped,
			'drivers' => $drivers,
			'wildcard' => $wildcard,
			'direct' => $direct,
		);
		return $this->normalizedScopes;
	}

	/** Look up a user inside a single scope map, optionally matching case-insensitively */
	private function findUserInScope($scopeMap, $username, $caseInsensitive) {
		if (array_key_exists($username, $scopeMap)) {
			return array(true, $scopeMap[$username]);
		}
		if ($caseInsensitive) {
			$lower = strtolower($username);
			foreach ($scopeMap as $k => $v) {
				if (strtolower((string) $k) === $lower) {
					return array(true, $v);
				}
			}
		}
		return array(false, null);
	}

	/** Resolve normalized MFA user record for (driver, server, username)
	* @param string $driver
	* @param string $server
	* @param string $username
	* @return array{required: bool|null, authenticators: list<array<string, mixed>>, error?: bool}
	*/
	private function resolveUserConfig($driver, $server, $username) {
		if (is_callable($this->secret)) {
			$res = call_user_func($this->secret, (string) $driver, (string) $server, (string) $username);
			if ($res === false) {
				return array('required' => true, 'authenticators' => array(), 'error' => true);
			}
			// null and an empty array mean that the user has no MFA
			return ($res === null || $res === array() ? array('required' => null, 'authenticators' => array()) : $this->normalizeUserRecord($res));
		}

		if ($this->isSecretList($this->secret)) {
			return $this->normalizeUserRecord($this->secret);
		}

		$map = $this->loadConfig();
		if ($map === false) {
			return array('required' => true, 'authenticators' => array(), 'error' => true);
		}
		if ($map === null) {
			return $this->normalizeUserRecord(is_string($this->secret) && $this->secret !== '' ? array($this->secret) : array());
		}

		$scopes = ($this->loadedIsV1 ? (isset($map['users']) && is_array($map['users']) ? $map['users'] : array()) : $map);
		$indexed = $this->getNormalizedScopes($scopes);
		$normDriver = $this->normalizeDriver($driver);
		$normServer = $this->normalizeServer($server, $normDriver);
		$ciUser = $this->isCaseInsensitiveUsernameDriver($normDriver);

		if ($normServer !== '') {
			$scopedKey = $normDriver . '@' . $normServer;
			if (isset($indexed['scoped'][$scopedKey])) {
				list($found, $entry) = $this->findUserInScope($indexed['scoped'][$scopedKey], $username, $ciUser);
				if ($found) {
					return $this->normalizeUserRecord($entry);
				}
			}
		}

		if (isset($indexed['drivers'][$normDriver])) {
			list($found, $entry) = $this->findUserInScope($indexed['drivers'][$normDriver], $username, $ciUser);
			if ($found) {
				return $this->normalizeUserRecord($entry);
			}
		}

		if (!empty($indexed['wildcard'])) {
			list($found, $entry) = $this->findUserInScope($indexed['wildcard'], $username, $ciUser);
			if ($found) {
				return $this->normalizeUserRecord($entry);
			}
		}

		if (!empty($indexed['direct'])) {
			list($found, $entry) = $this->findUserInScope($indexed['direct'], $username, $ciUser);
			if ($found) {
				return $this->normalizeUserRecord($entry);
			}
		}
		return array('required' => null, 'authenticators' => array());
	}

	/** Check whether a top-level map entry directly represents a user (not a driver scope) */
	private function isDirectUserEntry($entry) {
		if (is_string($entry) && $entry !== '') {
			return true;
		}
		if (!is_array($entry)) {
			return false;
		}
		if (array_key_exists('authenticators', $entry) && is_array($entry['authenticators'])) {
			return true;
		}
		return (array_values($entry) === $entry);
	}

	/** Normalize v0 secret strings, authenticator lists, or v1 user records into a canonical structure
	* @param mixed $entry
	* @return array{required: bool|null, authenticators: list<array<string, mixed>>, error?: bool} error if a listed user's entry can't be understood
	*/
	private function normalizeUserRecord($entry) {
		$required = null;
		$rawList = array();
		$error = false;

		if (is_string($entry) && $entry !== '') {
			$rawList = array($entry);
		} elseif (is_array($entry)) {
			if (array_key_exists('authenticators', $entry) && is_array($entry['authenticators'])) {
				if (array_key_exists('required', $entry)) {
					$required = $entry['required'];
				}
				$rawList = array_values($entry['authenticators']);
			} elseif (isset($entry['required']) && is_bool($entry['required']) && !array_key_exists('authenticators', $entry)) {
				$required = $entry['required'];
			} elseif (isset($entry['type']) && is_string($entry['type'])) {
				$rawList = array($entry);
			} elseif (array_values($entry) === $entry) {
				$rawList = $entry;
			} else {
				$error = true;
			}
		} else {
			$error = true;
		}
		if ($required !== null && !is_bool($required)) {
			$error = true;
		}
		if (!$rawList && $required === null) {
			$error = true; // listed, but without devices; "required": false says that this is on purpose
		}

		$authenticators = array();
		foreach ($rawList as $item) {
			if (is_string($item) && $item !== '') {
				$authenticators[] = array(
					'type' => 'totp',
					'active' => true,
					'data' => array('secret' => $item),
				);
			} elseif (is_array($item) && isset($item['type']) && is_string($item['type']) && trim($item['type']) !== '') {
				$active = (array_key_exists('active', $item) ? (bool) $item['active'] : true);
				$data = (isset($item['data']) && is_array($item['data']) ? $item['data'] : array());
				$authenticators[] = array(
					'type' => strtolower(trim($item['type'])),
					'id' => (isset($item['id']) && is_string($item['id']) ? $item['id'] : ''),
					'label' => (isset($item['label']) && is_string($item['label']) ? $item['label'] : ''),
					'active' => $active,
					'data' => $data,
				);
			} else {
				$error = true;
			}
		}

		if ($error) {
			return array('required' => true, 'authenticators' => array(), 'error' => true);
		}
		return array(
			'required' => $required,
			'authenticators' => $authenticators,
		);
	}

	/** Check whether a normalized user config requires MFA
	* @param array{required: bool|null, authenticators: list<array<string, mixed>>} $userConfig
	* @return bool
	*/
	private function userConfigRequiresMfa($userConfig) {
		if ($userConfig['required'] === true) {
			return true;
		}
		if (!empty($this->filterActiveAuthenticators($userConfig['authenticators']))) {
			return true;
		}
		if ($userConfig['required'] === false) {
			return false;
		}
		return $this->getEffectiveRequireAll();
	}

	/** Return all active authenticators (regardless of type, so unknown future types fail closed)
	* @param list<array<string, mixed>> $authenticators
	* @return list<array<string, mixed>>
	*/
	private function filterActiveAuthenticators($authenticators) {
		$out = array();
		foreach ($authenticators as $auth) {
			if (!empty($auth['active'])) {
				$out[] = $auth;
			}
		}
		return $out;
	}

	/** Return active authenticators matching the given type
	* @param list<array<string, mixed>> $authenticators
	* @param string $type
	* @return list<array<string, mixed>>
	*/
	private function filterAuthenticatorsByType($authenticators, $type) {
		$out = array();
		foreach ($authenticators as $auth) {
			if (!empty($auth['active']) && isset($auth['type']) && $auth['type'] === $type) {
				$out[] = $auth;
			}
		}
		return $out;
	}

	protected $translations = array(
		'cs' => array(
			'' => 'Při přihlášení vyžaduje vícefaktorové ověření (TOTP / e-mail OTP)',
			'One Time Password' => 'Jednorázové heslo',
			'One-Time Password required.' => 'Je vyžadováno jednorázové heslo.',
			'Invalid OTP.' => 'Neplatné jednorázové heslo.',
			'2FA configuration error.' => 'Chyba konfigurace 2FA.',
			'No supported MFA method configured.' => 'Není nakonfigurována žádná podporovaná metoda MFA.',
			'Verification code sent to %s.' => 'Ověřovací kód byl odeslán na %s.',
			'Verification code already sent to %s. Please wait before requesting a new code.' => 'Ověřovací kód již byl odeslán na %s. Před vyžádáním nového kódu prosím vyčkejte.',
			'Please wait before requesting a new verification code.' => 'Před vyžádáním nového ověřovacího kódu prosím vyčkejte.',
			'Failed to send verification code.' => 'Nepodařilo se odeslat ověřovací kód.',
			'Verification code expired. Submit with an empty OTP to request a new code.' =>
				'Platnost ověřovacího kódu vypršela. Odešlete formulář s prázdným polem OTP pro vyžádání nového kódu.',
			'Too many invalid one-time codes for this user. Try again later.' => 'Příliš mnoho neplatných jednorázových hesel tohoto uživatele. Zkuste to později.',
			'Too many invalid verification attempts. Submit with an empty OTP to request a new code.' =>
				'Příliš mnoho neplatných pokusů o ověření. Odešlete formulář s prázdným polem OTP pro vyžádání nového kódu.',
		),
		'de' => array(
			'' => 'Bei der Anmeldung ist eine Multi-Faktor-Authentifizierung (TOTP / E-Mail-OTP) erforderlich',
			'One Time Password' => 'Einmal-Passwort',
			'One-Time Password required.' => 'Einmal-Passwort erforderlich.',
			'Invalid OTP.' => 'Ungültiger OTP.',
			'2FA configuration error.' => '2FA-Konfigurationsfehler.',
			'No supported MFA method configured.' => 'Keine unterstützte MFA-Methode konfiguriert.',
			'Verification code sent to %s.' => 'Bestätigungscode wurde an %s gesendet.',
			'Verification code already sent to %s. Please wait before requesting a new code.' =>
				'Bestätigungscode wurde bereits an %s gesendet. Bitte warten Sie, bevor Sie einen neuen Code anfordern.',
			'Please wait before requesting a new verification code.' => 'Bitte warten Sie, bevor Sie einen neuen Bestätigungscode anfordern.',
			'Failed to send verification code.' => 'Bestätigungscode konnte nicht gesendet werden.',
			'Verification code expired. Submit with an empty OTP to request a new code.' =>
				'Bestätigungscode abgelaufen. Senden Sie das Formular mit leerem OTP-Feld ab, um einen neuen Code anzufordern.',
			'Too many invalid one-time codes for this user. Try again later.' => 'Zu viele ungültige Einmal-Passwörter für diesen Benutzer. Versuchen Sie es später erneut.',
			'Too many invalid verification attempts. Submit with an empty OTP to request a new code.' =>
				'Zu viele ungültige Versuche. Senden Sie das Formular mit leerem OTP-Feld ab, um einen neuen Code anzufordern.',
		),
		'hr' => array(
			'' => 'Jednokratna lozinka (dvofaktorska autentifikacija) potrebna pri prijavi',
			'One Time Password' => 'Jednokratna lozinka',
			'Invalid OTP.' => 'Nevažeća jednokratna lozinka.',
		),
		'ja' => array(
			'' => 'ログイン時にワンタイムパスワード (二要素認証) が必要',
		),
		'pl' => array(
			'' => 'Wymagaj jednorazowego hasła przy logowaniu',
		),
		'ro' => array(
			'' => 'Cereți o parolă unică la autentificare',
		),
		'sk' => array(
			'' => 'Pri prihlásení vyžaduje jednorázové heslo', // Claude Opus 5
		),
		'zh' => array(
			'' => '登录时要求一次性密码', // Claude Opus 5
			'One Time Password' => '一次性密码', // Claude Opus 5
			'One-Time Password required.' => '需要一次性密码。', // Claude Opus 5
			'Invalid OTP.' => '一次性密码无效。', // Claude Opus 5
			'2FA configuration error.' => '2FA 配置错误。', // Claude Opus 5
		),
	);
}
