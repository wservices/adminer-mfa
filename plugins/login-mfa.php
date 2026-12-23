<?php

/** Require Multi-Factor Authentication (TOTP RFC 6238 and/or Email OTP) at login
* Supports:
*   - Extensible v1 configuration schema (django-allauth-style Authenticator objects: totp, email,
*     and forward-compatible slots for webauthn, recovery_codes, etc.)
*   - Backwards-compatible v0 formats: single shared secret, multiple TOTP devices per user,
*     per-user or per-driver secret maps, legacy JSON files, or a dynamic callback.
* List this plugin after AdminerLoginServers so the driver is resolved from the selected server.
* Note: TOTP replay protection tracks the last used time slot per PHP session; preventing
* cross-session replay within the time window requires external state (e.g. via a callable).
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

	/** Configure MFA authenticators and verification parameters
	* @param string|array|callable $secret raw/Base32 secret, .json path, device list, v0/v1 map, or callable($driver, $server, $username)
	* @param bool|null $requireAll require MFA for users missing from a per-user map/file/callable (defaults to true for a single secret or device list)
	* @param int|null $digits number of TOTP digits (default 6, range 6..8)
	* @param int|null $period TOTP time step in seconds (default 30)
	* @param int|null $window allowed +/- time-step skew (default 1, range 0..10)
	* @param array<string, mixed> $options optional runtime settings (mail_sender, email_from, email_subject, email_body, email_digits, email_ttl, email_max_attempts, email_resend_cooldown, otp_help)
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
			unset($_SESSION["otp"], $_SESSION["otp_verified"], $_SESSION["otp_email"], $_SESSION["otp_email_cooldown"]);
		}

		if (!empty($_POST["auth"])) {
			$otp = (isset($_POST["auth"]["otp"]) ? trim((string) $_POST["auth"]["otp"]) : "");
			$_SESSION["otp"] = $otp;
			$driver = $this->postedDriver();
			$server = $this->postedServer();
			$username = (isset($_POST["auth"]["username"]) ? (string) $_POST["auth"]["username"] : "");
			// The account MySQL or MariaDB will log in can differ from the typed name; see mfaUsername()
			$serverName = $this->serverSideUsername($driver, $username);
			if (isset($_SESSION["otp_verified"]) && is_array($_SESSION["otp_verified"])) {
				unset($_SESSION["otp_verified"][$this->sessionKey($driver, $server, $username)]);
				unset($_SESSION["otp_verified"][$this->sessionKey($driver, $server, $serverName)]);
			}
			$config = $this->loadConfig();
			$mustStripPermanent = ($config === false);
			foreach (array_unique(array($username, $serverName)) as $name) {
				if ($this->userRequiresOtp($driver, $server, $name) && !$this->otpValid($driver, $server, $name, $otp, false)) {
					$mustStripPermanent = true;
				}
			}
			if ($mustStripPermanent) {
				unset($_POST["auth"]["permanent"]); // the permanent login is created before verifying the OTP and it would skip it forever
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
			$pattern = ($minDigits === $maxDigits ? '\\d{' . $minDigits . '}' : '\\d{' . $minDigits . ',' . $maxDigits . '}');
			$helpHtml = $this->renderOtpHelp();
			return $heading . $value . "\n"
				. "<tr><th><abbr title='" . $this->lang('One Time Password') . "'>OTP</abbr>"
				. "<td><input type='text' name='auth[otp]' value=''"
				. " size='" . $maxDigits . "' autocomplete='one-time-code' inputmode='numeric'"
				. " maxlength='" . $maxDigits . "' pattern='" . $pattern . "'"
				. ($helpHtml !== '' ? " aria-describedby='otp-help'" : "")
				. ">" . $helpHtml . "\n"
			;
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
		if ($linkText !== '' && $linkUrl !== '' && preg_match('~^https?://[^\s\x00-\x1f\x7f]+$~i', $linkUrl)) {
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

		$config = $this->loadConfig();
		if ($config === false || $driver === '') {
			$this->clearPendingOtpInput($this->sessionKey($driver, $server, $typed), false);
			return $this->lang('2FA configuration error.');
		}

		$username = $this->mfaUsername($driver, $server, $typed);
		if ($username === null) {
			// The logged-in account could not be read, so neither can its MFA settings: fail closed
			$this->clearPendingOtpInput($this->sessionKey($driver, $server, $typed), false);
			return $this->lang('2FA configuration error.');
		}
		$slotKey = $this->sessionKey($driver, $server, $username);

		$userConfig = $this->resolveUserConfig($driver, $server, $username);
		if (!$this->userConfigRequiresMfa($userConfig)) {
			return;
		}

		if (!isset($_SESSION["otp"]) && !empty($_SESSION["otp_verified"][$slotKey])) {
			return;
		}

		$otp = (isset($_SESSION["otp"]) ? trim((string) $_SESSION["otp"]) : "");
		$totpAuths = $this->filterAuthenticatorsByType($userConfig['authenticators'], 'totp');
		$emailAuths = $this->filterAuthenticatorsByType($userConfig['authenticators'], 'email');
		$activeAuths = $this->filterActiveAuthenticators($userConfig['authenticators']);

		if (empty($totpAuths) && empty($emailAuths)) {
			$this->clearPendingOtpInput($slotKey, true);
			if (!empty($activeAuths)) {
				return $this->lang('No supported MFA method configured.');
			}
			return ($otp === "" ? $this->lang('One-Time Password required.') : $this->lang('Invalid OTP.'));
		}

		if ($otp === "") {
			if (!empty($emailAuths)) {
				return $this->issueEmailOtp($slotKey, $driver, $server, $username, $emailAuths);
			}
			$this->clearPendingOtpInput($slotKey, false);
			return $this->lang('One-Time Password required.');
		}

		$matchedSlot = $this->matchTotpSlot($driver, $server, $username, $otp, null, $totpAuths);
		if ($matchedSlot !== null) {
			Adminer\restart_session();
			unset($_SESSION["otp"]);
			if (isset($_SESSION["otp_email"]) && is_array($_SESSION["otp_email"])) {
				unset($_SESSION["otp_email"][$slotKey]);
			}
			if (isset($_SESSION["otp_email_cooldown"]) && is_array($_SESSION["otp_email_cooldown"])) {
				unset($_SESSION["otp_email_cooldown"][$slotKey]);
			}
			if (!isset($_SESSION["otp_last_slot"]) || !is_array($_SESSION["otp_last_slot"])) {
				$_SESSION["otp_last_slot"] = array();
			}
			$_SESSION["otp_last_slot"][$slotKey] = $matchedSlot;
			if (!isset($_SESSION["otp_verified"]) || !is_array($_SESSION["otp_verified"])) {
				$_SESSION["otp_verified"] = array();
			}
			$_SESSION["otp_verified"][$slotKey] = true;
			Adminer\stop_session();
			return;
		}

		$emailStatus = 'none';
		if (!empty($emailAuths)) {
			$emailStatus = $this->verifyEmailOtp($slotKey, $otp, true);
			if ($emailStatus === 'valid') {
				Adminer\restart_session();
				unset($_SESSION["otp"]);
				if (isset($_SESSION["otp_email_cooldown"]) && is_array($_SESSION["otp_email_cooldown"])) {
					unset($_SESSION["otp_email_cooldown"][$slotKey]);
				}
				if (!isset($_SESSION["otp_verified"]) || !is_array($_SESSION["otp_verified"])) {
					$_SESSION["otp_verified"] = array();
				}
				$_SESSION["otp_verified"][$slotKey] = true;
				Adminer\stop_session();
				return;
			}
		}

		$this->clearPendingOtpInput($slotKey, true);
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
		$totpAuths = $this->filterAuthenticatorsByType($userConfig['authenticators'], 'totp');
		$matchedSlot = $this->matchTotpSlot($driver, $server, $username, $code, $now, $totpAuths);
		if ($matchedSlot !== null) {
			if ($consume) {
				$slotKey = $this->sessionKey($driver, $server, $username);
				if (!isset($_SESSION["otp_last_slot"]) || !is_array($_SESSION["otp_last_slot"])) {
					$_SESSION["otp_last_slot"] = array();
				}
				$_SESSION["otp_last_slot"][$slotKey] = $matchedSlot;
			}
			return true;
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
	* @return string
	*/
	function getOtp(
		$timeSlot,
		#[\SensitiveParameter]
		$secret = null,
		$digits = null
	) {
		if ($secret === null) {
			$secret = (is_string($this->secret) ? $this->decodeSecret($this->secret) : '');
		}
		$numDigits = ($digits !== null ? self::clampInt($digits, 6, 8) : $this->getEffectiveTotpDigits());
		$high = ($timeSlot >> 32) & 0xFFFFFFFF;
		$low = $timeSlot & 0xFFFFFFFF;
		$data = pack('NN', $high, $low);
		$hash = hash_hmac('sha1', $data, $secret, true);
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
	* @param string $driver
	* @param string $server
	* @param string $username
	* @param list<array<string, mixed>> $emailAuths
	* @param int|null $now
	* @return string HTML message rendered on Adminer login form
	*/
	private function issueEmailOtp($slotKey, $driver, $server, $username, $emailAuths, $now = null) {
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
			$this->clearPendingOtpInput($slotKey, true);
			return $this->lang('2FA configuration error.');
		}

		$maskedList = array();
		foreach ($recipients as $addr) {
			$maskedList[] = self::maskEmail($addr);
		}
		$maskedDisplay = implode(', ', $maskedList);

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
			$this->clearPendingOtpInput($slotKey, false);
			if ($isActive) {
				return $this->lang('Verification code already sent to %s. Please wait before requesting a new code.', Adminer\h($maskedDisplay));
			}
			return $this->lang('Please wait before requesting a new verification code.');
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
			'{username}' => $username,
			'{server}' => $server,
			'{driver}' => $driver,
		));

		$delivered = 0;
		foreach ($recipients as $addr) {
			if ($this->sendEmailMessage($addr, $emailCfg['subject'], $body, $emailCfg['from'])) {
				$delivered++;
			}
		}

		Adminer\restart_session();
		unset($_SESSION["otp"]);
		if ($delivered === 0) {
			Adminer\stop_session();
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
		Adminer\stop_session();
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
		if (!isset($_SESSION["otp_email"][$slotKey]) || !is_array($_SESSION["otp_email"][$slotKey])) {
			return 'none';
		}
		$challenge = $_SESSION["otp_email"][$slotKey];
		if (!isset($challenge['hash'], $challenge['nonce'], $challenge['expires'], $challenge['digits'])) {
			if ($consume) {
				Adminer\restart_session();
				unset($_SESSION["otp_email"][$slotKey]);
				Adminer\stop_session();
			}
			return 'none';
		}

		$now = ($now !== null ? (int) $now : $this->now());
		if ($now > (int) $challenge['expires']) {
			if ($consume) {
				Adminer\restart_session();
				unset($_SESSION["otp_email"][$slotKey]);
				Adminer\stop_session();
			}
			return 'expired';
		}

		$attempts = (isset($challenge['attempts']) ? (int) $challenge['attempts'] : 0);
		$maxAttempts = (isset($challenge['max_attempts']) ? max(1, (int) $challenge['max_attempts']) : 5);
		if ($attempts >= $maxAttempts) {
			if ($consume) {
				Adminer\restart_session();
				unset($_SESSION["otp_email"][$slotKey]);
				Adminer\stop_session();
			}
			return 'exhausted';
		}

		$cleanOtp = preg_replace('/\s+/', '', trim((string) $otp));
		$challengeDigits = self::clampInt($challenge['digits'], 6, 9);

		if ($consume) {
			Adminer\restart_session();
			$attempts++;
			$_SESSION["otp_email"][$slotKey]['attempts'] = $attempts;
		}

		$formatValid = (bool) preg_match('/^\d{' . $challengeDigits . '}$/', $cleanOtp);
		$candidateHash = hash_hmac('sha256', $cleanOtp, (string) $challenge['nonce']);
		$matched = $formatValid && hash_equals((string) $challenge['hash'], $candidateHash);

		if ($matched) {
			if ($consume) {
				unset($_SESSION["otp_email"][$slotKey]);
				Adminer\stop_session();
			}
			return 'valid';
		}

		if ($consume) {
			if ($attempts >= $maxAttempts) {
				unset($_SESSION["otp_email"][$slotKey]);
				Adminer\stop_session();
				return 'exhausted';
			}
			Adminer\stop_session();
		}
		return 'invalid';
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
		$headerLines = array();
		foreach ($headers as $k => $v) {
			$headerLines[] = $k . ': ' . $this->sanitizeHeaderValue($v);
		}
		$additionalParams = '';
		if ($cleanFrom !== '' && preg_match('/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/', $cleanFrom)) {
			$additionalParams = '-f' . $cleanFrom;
		}
		return (bool) @mail($cleanTo, $encodedSubject, (string) $body, implode("\r\n", $headerLines), $additionalParams);
	}

	/** Find the first matching non-replayed TOTP time slot across all configured TOTP authenticators
	* @param string $driver
	* @param string $server
	* @param string $username
	* @param string $otp
	* @param int|null $now
	* @param list<array<string, mixed>>|null $totpAuths
	* @return int|null
	*/
	private function matchTotpSlot($driver, $server, $username, $otp, $now = null, $totpAuths = null) {
		$otp = preg_replace('/\s+/', '', trim((string) $otp));
		if (!preg_match('/^\d{6,8}$/', $otp)) {
			return null;
		}

		if ($totpAuths === null) {
			$userConfig = $this->resolveUserConfig($driver, $server, $username);
			$totpAuths = $this->filterAuthenticatorsByType($userConfig['authenticators'], 'totp');
		}
		if (empty($totpAuths)) {
			return null;
		}

		$timestamp = ($now !== null ? (int) $now : $this->now());
		$slotKey = $this->sessionKey($driver, $server, $username);
		$lastSlot = (isset($_SESSION["otp_last_slot"][$slotKey]) ? (int) $_SESSION["otp_last_slot"][$slotKey] : null);
		$defaultDigits = $this->getEffectiveTotpDigits();
		$defaultPeriod = $this->getEffectiveTotpPeriod();
		$window = $this->getEffectiveTotpWindow();

		$skews = array(0);
		for ($i = 1; $i <= $window; $i++) {
			$skews[] = -$i;
			$skews[] = $i;
		}

		foreach ($totpAuths as $auth) {
			$data = (isset($auth['data']) && is_array($auth['data']) ? $auth['data'] : array());
			$rawSecret = (isset($data['secret']) && is_string($data['secret']) ? $data['secret'] : '');
			$binarySecret = $this->decodeSecret($rawSecret);
			if ($binarySecret === '') {
				continue;
			}
			$authDigits = (isset($data['digits']) ? self::clampInt($data['digits'], 6, 8) : $defaultDigits);
			if (strlen($otp) !== $authDigits) {
				continue;
			}
			$authPeriod = (isset($data['period']) ? self::clampInt($data['period'], 1, 86400) : $defaultPeriod);
			$timeSlot = (int) floor($timestamp / $authPeriod);
			foreach ($skews as $skew) {
				$candidateSlot = $timeSlot + $skew;
				if ($lastSlot !== null && $candidateSlot <= $lastSlot) {
					continue;
				}
				$expected = $this->getOtp($candidateSlot, $binarySecret, $authDigits);
				if (hash_equals($expected, $otp)) {
					return $candidateSlot;
				}
			}
		}
		return null;
	}

	private function clearPendingOtpInput($slotKey, $clearVerified) {
		Adminer\restart_session();
		unset($_SESSION["otp"]);
		if ($clearVerified && isset($_SESSION["otp_verified"]) && is_array($_SESSION["otp_verified"])) {
			unset($_SESSION["otp_verified"][$slotKey]);
		}
		Adminer\stop_session();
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
		return (filter_var($email, FILTER_VALIDATE_EMAIL) !== false ? $email : '');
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
		if (!empty($_POST["auth"]["driver"])) {
			return (string) $_POST["auth"]["driver"];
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
		if (!empty($_POST["auth"]["server"])) {
			$srv = strtolower(trim((string) $_POST["auth"]["server"]));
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
		if (isset($_POST["auth"]["server"])) {
			return (string) $_POST["auth"]["server"];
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
	* gets another account, and PostgreSQL cuts names to 63 bytes. So the names the server reports
	* decide, and the typed one too: the first that requires MFA, or else the logged-in account.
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
		foreach ($names as $name) {
			if ($this->userConfigRequiresMfa($this->resolveUserConfig($driver, $server, $name))) {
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
			$name = $this->queryName("SELECT session_user");
			return ($name === null ? null : array($name));
		}
		if ($driver !== 'server') {
			return array();
		}
		$names = array();
		// USER() is the name the client logged in with, which differs from the account for a proxy user
		foreach (array("SELECT CURRENT_USER()", "SELECT USER()") as $query) {
			$name = $this->queryName($query);
			if ($name === null) {
				// With an expired password the server only allows setting a new one. Let the user do that if
				// the typed name can't be another spelling: no quotes or NUL byte, nor long enough to be cut.
				// Only on MariaDB: a MySQL proxy user gets another account, which can't be read here.
				$expired = ($this->lastErrorNumber() === 1820 && $this->isMariaDb());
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
			&& substr($value, -5) === '.json'
			&& strpos($value, "\0") === false
			&& (strpos($value, '/') !== false || strpos($value, '\\') !== false);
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

	/** Load and cache configuration once per request; returns array (map), null (global secret/list or callable), or false (error) */
	private function loadConfig() {
		if ($this->configLoaded) {
			return $this->loadedConfig;
		}
		$this->configLoaded = true;
		$this->loadedIsV1 = false;
		$this->loadedSettings = array();

		if (is_callable($this->secret) || $this->isSecretList($this->secret)) {
			$this->loadedConfig = null;
			return null;
		}

		$decoded = null;
		if (is_array($this->secret)) {
			$decoded = $this->secret;
		} elseif ($this->isJsonFilePath($this->secret)) {
			if (!file_exists($this->secret)) {
				$this->loadedConfig = array();
				return array();
			}
			if (!is_file($this->secret) || !is_readable($this->secret)) {
				$this->loadedConfig = false;
				return false;
			}
			$size = @filesize($this->secret);
			if ($size === false || $size > 10485760) {
				$this->loadedConfig = false;
				return false;
			}
			$raw = @file_get_contents($this->secret);
			if ($raw === false) {
				$this->loadedConfig = false;
				return false;
			}
			$rawTrimmed = trim($raw);
			if ($rawTrimmed === '') {
				$this->loadedConfig = array();
				return array();
			}
			$decoded = json_decode($rawTrimmed, true);
			if (!is_array($decoded) || json_last_error() !== JSON_ERROR_NONE) {
				$this->loadedConfig = false;
				return false;
			}
		} else {
			$this->loadedConfig = null;
			return null;
		}

		if ($this->detectV1Config($decoded)) {
			if (array_key_exists('version', $decoded)) {
				if (!is_int($decoded['version']) || $decoded['version'] !== 1) {
					$this->loadedConfig = false;
					return false;
				}
			}
			if (isset($decoded['users']) && !is_array($decoded['users'])) {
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
		if (array_key_exists('version', $map) && (is_int($map['version']) || is_float($map['version']))) {
			return true;
		}
		if (isset($map['users']) && is_array($map['users']) && !$this->isSecretList($map['users'])) {
			if (isset($map['settings']) && is_array($map['settings'])) {
				return true;
			}
			foreach ($map['users'] as $scopeVal) {
				if (is_array($scopeVal)) {
					if (isset($scopeVal['authenticators']) && is_array($scopeVal['authenticators'])) {
						return true;
					}
					foreach ($scopeVal as $userVal) {
						if (is_array($userVal) && isset($userVal['authenticators']) && is_array($userVal['authenticators'])) {
							return true;
						}
					}
				}
			}
		}
		return false;
	}

	/** Resolve normalized MFA user record for (driver, server, username)
	* @param string $driver
	* @param string $server
	* @param string $username
	* @return array{required: bool|null, authenticators: list<array<string, mixed>>}
	*/
	private function resolveUserConfig($driver, $server, $username) {
		if (is_callable($this->secret)) {
			$res = call_user_func($this->secret, (string) $driver, (string) $server, (string) $username);
			return $this->normalizeUserRecord($res);
		}

		if ($this->isSecretList($this->secret)) {
			return $this->normalizeUserRecord($this->secret);
		}

		$map = $this->loadConfig();
		if ($map === false) {
			return array('required' => true, 'authenticators' => array());
		}
		if ($map === null) {
			return $this->normalizeUserRecord(is_string($this->secret) && $this->secret !== '' ? array($this->secret) : array());
		}

		$scopes = ($this->loadedIsV1 ? (isset($map['users']) && is_array($map['users']) ? $map['users'] : array()) : $map);
		$normDriver = $this->normalizeDriver($driver);
		$driverAliases = array($normDriver, strtolower((string) $driver));
		if ($normDriver === 'server') {
			$driverAliases[] = 'mysql';
		} elseif ($normDriver === 'pgsql') {
			$driverAliases[] = 'psql';
		}
		$driverAliases = array_unique($driverAliases);

		$serverStr = (string) $server;
		if ($serverStr !== '') {
			foreach ($driverAliases as $dKey) {
				$scopedKey = $dKey . '@' . $serverStr;
				if ($dKey !== '' && isset($scopes[$scopedKey]) && is_array($scopes[$scopedKey]) && array_key_exists($username, $scopes[$scopedKey])) {
					return $this->normalizeUserRecord($scopes[$scopedKey][$username]);
				}
			}
		}

		foreach ($driverAliases as $dKey) {
			if ($dKey !== '' && isset($scopes[$dKey]) && is_array($scopes[$dKey]) && array_key_exists($username, $scopes[$dKey])) {
				return $this->normalizeUserRecord($scopes[$dKey][$username]);
			}
		}

		if (isset($scopes['*']) && is_array($scopes['*']) && array_key_exists($username, $scopes['*'])) {
			return $this->normalizeUserRecord($scopes['*'][$username]);
		}

		if (array_key_exists($username, $scopes)) {
			$entry = $scopes[$username];
			if ($this->isDirectUserEntry($entry)) {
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
	* @return array{required: bool|null, authenticators: list<array<string, mixed>>}
	*/
	private function normalizeUserRecord($entry) {
		$required = null;
		$rawList = array();

		if (is_string($entry) && $entry !== '') {
			$rawList = array($entry);
		} elseif (is_array($entry)) {
			if (array_key_exists('authenticators', $entry) && is_array($entry['authenticators'])) {
				if (array_key_exists('required', $entry) && is_bool($entry['required'])) {
					$required = $entry['required'];
				}
				$rawList = array_values($entry['authenticators']);
			} elseif (isset($entry['type']) && is_string($entry['type'])) {
				$rawList = array($entry);
			} elseif (array_values($entry) === $entry) {
				$rawList = $entry;
			}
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
			}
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
