#!/usr/bin/env php
<?php
// Test AdminerLoginMfa (legacy v0 formats, extensible v1 django-allauth schema, TOTP, Email OTP, security checks).
// Prints found errors, prints nothing and exits with 0 if everything is OK.
// login() takes the driver and server from Adminer's constants, so the MySQL tests (section 11)
// run in a second process, which this one starts with the argument "server".

namespace Adminer {
	define('Adminer\\DRIVER', (isset($argv[1]) ? $argv[1] : 'pgsql'));
	define('Adminer\\SERVER', (DRIVER === 'server' ? 'MySQL' : 'PostgreSQL'));

	class Plugin {
		protected $translations = array();

		function lang($text, $arg = null) {
			if ($arg !== null) {
				return str_replace('%s', (string) $arg, (string) $text);
			}
			return (string) $text;
		}
	}

	function h($string) {
		return htmlspecialchars((string) $string, ENT_QUOTES, 'UTF-8');
	}

	function restart_session() {
		if (isset($GLOBALS['adminer_mfa_on_restart_session']) && is_callable($GLOBALS['adminer_mfa_on_restart_session'])) {
			call_user_func($GLOBALS['adminer_mfa_on_restart_session']);
		}
	}

	function stop_session() {
	}

	// The queries login() sends on the open connection; tests set the names the server returns.
	// By default PostgreSQL logs in the typed name, and USER() is the same as CURRENT_USER().
	function get_val($query, $field = 0, $conn = null) {
		$GLOBALS['adminer_mfa_queries'][] = $query;
		if ($query === "SELECT session_user") {
			return (array_key_exists('adminer_mfa_session_user', $GLOBALS) ? $GLOBALS['adminer_mfa_session_user'] : $GLOBALS['adminer_mfa_typed']);
		}
		if ($query === "SELECT current_user") {
			if (array_key_exists('adminer_mfa_pg_current_user', $GLOBALS)) {
				return $GLOBALS['adminer_mfa_pg_current_user'];
			}
			return (array_key_exists('adminer_mfa_session_user', $GLOBALS) ? $GLOBALS['adminer_mfa_session_user'] : $GLOBALS['adminer_mfa_typed']);
		}
		if ($query === "SELECT USER()" && isset($GLOBALS['adminer_mfa_client_user'])) {
			return $GLOBALS['adminer_mfa_client_user'];
		}
		return (array_key_exists('adminer_mfa_current_user', $GLOBALS) ? $GLOBALS['adminer_mfa_current_user'] : false);
	}

	function connection() {
		return (object) array(
			'errno' => (isset($GLOBALS['adminer_mfa_errno']) ? $GLOBALS['adminer_mfa_errno'] : 0),
			'flavor' => (isset($GLOBALS['adminer_mfa_flavor']) ? $GLOBALS['adminer_mfa_flavor'] : 'mysql'),
		);
	}
}

namespace {
	require __DIR__ . "/../../plugins/login-mfa.php";

	function test_state_file() {
		static $n = 0;
		$filename = sys_get_temp_dir() . '/adminer_mfa_state_' . getmypid() . '_' . (++$n) . '.json';
		register_shutdown_function(function () use ($filename) {
			@unlink($filename);
		});
		return $filename;
	}

	// Remembers the name typed at login for the get_val() stub
	class TestLoginMfa extends AdminerLoginMfa {
		// A state file for each instance, unless the test shares one: most tests repeat logins of the same users
		function __construct(#[\SensitiveParameter] $secret, $requireAll = null, $digits = null, $period = null, $window = null, $options = array()) {
			$options += array('state_file' => test_state_file());
			parent::__construct($secret, $requireAll, $digits, $period, $window, $options);
		}

		function login($login, #[\SensitiveParameter] $password) {
			$GLOBALS['adminer_mfa_typed'] = $login;
			return parent::login($login, $password);
		}
	}

	$errors = 0;

	function check_otp($cond, $msg) {
		global $errors;
		if (!$cond) {
			echo "FAIL: $msg\n";
			$errors++;
		}
	}

	$_SESSION = array();
	$_POST = array();
	$_GET = array();

	// 1. RFC 6238 / RFC 4226 Base32 decoding & single-secret backwards compatibility
	$rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
	check_otp(AdminerLoginMfa::base32Decode($rfcSecret) === '12345678901234567890', 'Base32 decode matches RFC vector');

	$legacy = new TestLoginMfa('12345678901234567890');
	check_otp($legacy->getOtp(1) === '287082', 'RFC 6238 T=59 6-digit code matches 287082');
	check_otp($legacy->otpValid('pgsql', '', 'anyone', '287082', false, 59), 'Legacy single secret accepts valid OTP');
	check_otp(!$legacy->otpValid('pgsql', '', 'anyone', '000000', false, 59), 'Legacy single secret rejects wrong OTP');

	// Legacy base64_decode() binary secret, lowercase raw secret, 0-arg otpValid(), and flat user=>secret map
	$legacyBin = new TestLoginMfa(base64_decode('MTIzNDU2Nzg5MDEyMzQ1Njc4OTA='));
	check_otp($legacyBin->getOtp(1) === '287082', 'Legacy base64_decode() secret matches RFC vector');
	$legacyLower = new TestLoginMfa('abcdefghijklmnop');
	check_otp($legacyLower->decodeSecret('abcdefghijklmnop') === 'abcdefghijklmnop', 'Lowercase raw secret is not misdetected as Base32');
	$_SESSION = array('otp' => $legacyBin->getOtp((int) floor(time() / 30)));
	check_otp($legacyBin->otpValid(), 'Legacy 0-argument otpValid() validates $_SESSION[otp]');
	$flatSingle = new TestLoginMfa(array('alice_db' => $rfcSecret));
	check_otp($flatSingle->otpValid('pgsql', '', 'alice_db', '287082', false, 59), 'Flat per-user single-secret map validates');
	$_SESSION = array();

	// Verify leading-zero padding (find first slot producing a leading zero)
	$leadingZeroSlot = null;
	for ($s = 0; $s < 200; $s++) {
		$code = $legacy->getOtp($s);
		if ($code[0] === '0') {
			$leadingZeroSlot = $s;
			break;
		}
	}
	check_otp($leadingZeroSlot !== null && strlen($legacy->getOtp($leadingZeroSlot)) === 6, 'Leading-zero OTP is zero-padded to 6 digits');
	check_otp($legacy->otpValid('pgsql', '', 'anyone', $legacy->getOtp($leadingZeroSlot), false, $leadingZeroSlot * 30), 'Leading-zero OTP validates');

	// 2. Global multi-device list (single-tenant setup with phone + backup device)
	$phoneRaw = '12345678901234567890';
	$backupSecret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
	$multiDevice = new TestLoginMfa(array($phoneRaw, 'base32:' . $backupSecret));
	$now = 1700000000;
	$slot = (int) floor($now / 30);
	$phoneCode = $multiDevice->getOtp($slot, $phoneRaw);
	$backupCode = $multiDevice->getOtp($slot, AdminerLoginMfa::base32Decode($backupSecret));

	check_otp($multiDevice->userRequiresOtp('pgsql', '', 'anyone'), 'Multi-device list requires OTP for all users by default');
	$_SESSION = array();
	check_otp($multiDevice->otpValid('pgsql', '', 'anyone', $phoneCode, true, $now), 'Primary device code accepted');
	check_otp(!$multiDevice->otpValid('pgsql', '', 'anyone', $phoneCode, true, $now), 'Replay in same time step rejected');
	$_SESSION = array();
	check_otp($multiDevice->otpValid('pgsql', '', 'anyone', $backupCode, true, $now), 'Backup device code accepted');

	// 3. Per-driver & per-user legacy v0 JSON secrets file with multiple devices
	$tmp = tempnam(sys_get_temp_dir(), 'adminer_otp_') . '.json';
	file_put_contents($tmp, json_encode(array(
		'psql' => array(
			'alice_db' => array($backupSecret, $rfcSecret),
		),
		'mysql' => array(
			'bob_db' => array($backupSecret),
		),
	)));

	$plugin = new TestLoginMfa($tmp);
	check_otp(!$plugin->userRequiresOtp('pgsql', '', 'charlie_db'), 'Opt-out user does not require OTP');
	check_otp($plugin->userRequiresOtp('pgsql', '', 'alice_db'), '2FA user requires OTP on pgsql');
	check_otp(!$plugin->userRequiresOtp('server', '', 'alice_db'), 'alice_db is not 2FA on mysql/server');
	check_otp($plugin->userRequiresOtp('server', '', 'bob_db'), 'bob_db requires OTP on mysql/server');

	if (Adminer\DRIVER === 'server') {
		// 11. MySQL and MariaDB log in a name other than the typed one: 'bob_db' and bob_db\0x log in
		// bob_db. MFA must follow the account the server logged in (CURRENT_USER()).
		$mysqlPost = function ($username, $otp = '', $permanent = false) {
			$_POST = array('auth' => array('driver' => 'server', 'server' => 'MySQL', 'username' => $username, 'otp' => $otp));
			if ($permanent) {
				$_POST['auth']['permanent'] = '1';
			}
		};
		foreach (array("'bob_db'", "bob_db\0x") as $spelling) {
			$label = addcslashes($spelling, "\0");
			$_SESSION = array();
			$GLOBALS['adminer_mfa_current_user'] = 'bob_db@%';
			$mysqlPost($spelling, '', true);
			$pSpelled = new TestLoginMfa($tmp);
			check_otp(!isset($_POST['auth']['permanent']), "MySQL user name $label of a 2FA user drops the permanent login");
			check_otp($pSpelled->login($spelling, 'pass') === 'One-Time Password required.', "MySQL user name $label of a 2FA user asks for the OTP");
			$mysqlPost($spelling, '000000');
			$pSpelledWrong = new TestLoginMfa($tmp);
			check_otp($pSpelledWrong->login($spelling, 'pass') === 'Invalid OTP.', "MySQL user name $label with a wrong OTP is refused");
		}

		// The typed spelling with bob_db's code logs in, verified as bob_db
		$_SESSION = array();
		$GLOBALS['adminer_mfa_current_user'] = 'bob_db@localhost';
		$bobCode = $plugin->getOtp((int) floor(time() / 30), AdminerLoginMfa::base32Decode($backupSecret));
		$mysqlPost("'bob_db'", $bobCode);
		$pSpelledOk = new TestLoginMfa($tmp);
		check_otp($pSpelledOk->login("'bob_db'", 'pass') === null, "MySQL user name 'bob_db' with bob_db's OTP logs in");
		check_otp(!empty($_SESSION['otp_verified']["server\0MySQL\0bob_db"]), 'The verified session is the account the server logged in');

		// A user without MFA still logs in under any spelling, and the plain name is unchanged
		$_SESSION = array();
		$GLOBALS['adminer_mfa_current_user'] = 'charlie_db@%';
		$mysqlPost("'charlie_db'");
		$pOptOut = new TestLoginMfa($tmp);
		check_otp($pOptOut->login("'charlie_db'", 'pass') === null, 'MySQL user without MFA logs in under a quoted name');
		$_SESSION = array();
		$GLOBALS['adminer_mfa_current_user'] = 'bob_db@%';
		$mysqlPost('bob_db');
		$pPlain = new TestLoginMfa($tmp);
		check_otp($pPlain->login('bob_db', 'pass') === 'One-Time Password required.', 'Plain MySQL 2FA user name still asks for the OTP');

		// A typed name that requires MFA still does if the server logs in another account (proxy user)
		$_SESSION = array();
		$GLOBALS['adminer_mfa_current_user'] = 'proxied_db@%';
		$mysqlPost('bob_db');
		$pProxy = new TestLoginMfa($tmp);
		check_otp($pProxy->login('bob_db', 'pass') === 'One-Time Password required.', 'Typed 2FA user logged in as a proxied account still asks for the OTP');

		// If the logged-in account can't be read, the login fails closed
		$_SESSION = array();
		unset($GLOBALS['adminer_mfa_current_user']);
		$mysqlPost('charlie_db');
		$pUnknown = new TestLoginMfa($tmp);
		check_otp($pUnknown->login('charlie_db', 'pass') === '2FA configuration error.', 'Unreadable CURRENT_USER() fails closed');

		// The reporter's v1 configuration: per-user required, require_all off
		$v1Quoted = tempnam(sys_get_temp_dir(), 'adminer_mfa_quoted_') . '.json';
		file_put_contents($v1Quoted, json_encode(array(
			'version' => 1,
			'settings' => array('require_all' => false),
			'users' => array('mysql' => array('alice' => array(
				'required' => true,
				'authenticators' => array(array('type' => 'totp', 'id' => 'panel', 'active' => true, 'data' => array('secret' => 'base32:JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'))),
			))),
		)));
		$_SESSION = array();
		$GLOBALS['adminer_mfa_current_user'] = 'alice@%';
		$mysqlPost("'alice'");
		$pV1Quoted = new TestLoginMfa($v1Quoted);
		check_otp($pV1Quoted->login("'alice'", 'pass') === 'One-Time Password required.', "v1 required user typed as 'alice' asks for the OTP");
		@unlink($v1Quoted);

		// A proxy user typed in another spelling: only USER() still names the one that requires MFA
		$_SESSION = array();
		$GLOBALS['adminer_mfa_current_user'] = 'proxied_db@%';
		$GLOBALS['adminer_mfa_client_user'] = 'bob_db@localhost';
		$mysqlPost("'bob_db'");
		$pProxyQuoted = new TestLoginMfa($tmp);
		check_otp($pProxyQuoted->login("'bob_db'", 'pass') === 'One-Time Password required.', "Proxy 2FA user typed as 'bob_db' asks for the OTP");
		unset($GLOBALS['adminer_mfa_client_user']);

		// An expired password (error 1820) hides CURRENT_USER(); both MySQL and MariaDB fail closed by default
		// because both support proxy users.
		foreach (array('maria', 'mysql') as $flavor) {
			$GLOBALS['adminer_mfa_flavor'] = $flavor;
			unset($GLOBALS['adminer_mfa_current_user']);
			$GLOBALS['adminer_mfa_errno'] = 1820;
			foreach (array('charlie_db', 'bob_db') as $name) {
				$_SESSION = array();
				$mysqlPost($name);
				$pExpired = new TestLoginMfa($tmp);
				check_otp($pExpired->login($name, 'pass') === '2FA configuration error.', "$flavor user $name with an expired password fails closed by default");
			}
		}
		// With explicit allow_mariadb_expired_password opt-in, plain MariaDB users may log in to set a new password
		$GLOBALS['adminer_mfa_flavor'] = 'maria';
		unset($GLOBALS['adminer_mfa_current_user']);
		$GLOBALS['adminer_mfa_errno'] = 1820;
		$mariaExpiredOpts = array('allow_mariadb_expired_password' => true);
		foreach (array('charlie_db' => null, 'bob_db' => 'One-Time Password required.', "'bob_db'" => '2FA configuration error.', "bob_db\0x" => '2FA configuration error.', str_repeat('b', 33) => '2FA configuration error.') as $name => $expected) {
			$_SESSION = array();
			$mysqlPost($name);
			$pExpiredOptIn = new TestLoginMfa($tmp, null, null, null, null, $mariaExpiredOpts);
			check_otp($pExpiredOptIn->login($name, 'pass') === $expected, 'MariaDB opt-in user ' . addcslashes($name, "\0") . ' with an expired password gets ' . json_encode($expected));
		}
		// Even with allow_mariadb_expired_password, MySQL still fails closed
		$GLOBALS['adminer_mfa_flavor'] = 'mysql';
		$_SESSION = array();
		$mysqlPost('charlie_db');
		$pMysqlExpiredOptIn = new TestLoginMfa($tmp, null, null, null, null, $mariaExpiredOpts);
		check_otp($pMysqlExpiredOptIn->login('charlie_db', 'pass') === '2FA configuration error.', 'MySQL user with expired password stays refused even with MariaDB opt-in');
		unset($GLOBALS['adminer_mfa_errno'], $GLOBALS['adminer_mfa_flavor']);

		// Re-login as a proxy user clears the verified session of the proxied account and strips permanent cookie
		$_SESSION = array();
		$GLOBALS['adminer_mfa_current_user'] = 'bob_db@%';
		$bobLiveCode = $plugin->getOtp((int) floor(time() / 30), AdminerLoginMfa::base32Decode($backupSecret));
		$mysqlPost('proxy_bob', $bobLiveCode, true);
		$pProxyVerify = new TestLoginMfa($tmp);
		check_otp(!isset($_POST['auth']['permanent']), 'Permanent login stripped unconditionally even for proxy user with valid OTP');
		$_POST = array();
		check_otp($pProxyVerify->login('proxy_bob', 'pass') === null, 'Proxy user authenticates using proxied bob_db OTP');
		check_otp(!empty($_SESSION['otp_verified']["server\0MySQL\0bob_db"]), 'Proxied bob_db session marked verified');
		$mysqlPost('proxy_bob', '', true);
		new TestLoginMfa($tmp);
		check_otp(empty($_SESSION['otp_verified']["server\0MySQL\0bob_db"]), 'Re-login POST as proxy_bob clears verified state of proxied bob_db');

		// $_POST["auth"] with a wrong CSRF token must not choose whose MFA settings apply
		foreach (array(array('server' => 'PostgreSQL', 'driver' => 'pgsql'), array('server' => 'nosuch', 'driver' => null), array('driver' => 'sqlite')) as $forged) {
			$_SESSION = array();
			$GLOBALS['adminer_mfa_current_user'] = 'bob_db@%';
			$_POST = array('token' => '0:0', 'auth' => $forged + array('username' => 'bob_db'));
			$pForged = new TestLoginMfa($tmp);
			check_otp($pForged->login('bob_db', 'pass') === 'One-Time Password required.', 'MySQL: forged auth ' . json_encode($forged) . ' still asks for the OTP');
		}

		@unlink($tmp);
		exit($errors ? 1 : 0);
	}

	// 4. Dynamic callable resolver (legacy secret list + v1 authenticator objects)
	$cbPlugin = new TestLoginMfa(function ($driver, $server, $username) use ($backupSecret) {
		return ($driver === 'pgsql' && $username === 'alice_db' ? array($backupSecret) : array());
	});
	check_otp($cbPlugin->userRequiresOtp('pgsql', 'PostgreSQL', 'alice_db'), 'Callable enables OTP for matching user');
	check_otp(!$cbPlugin->userRequiresOtp('pgsql', 'PostgreSQL', 'other'), 'Callable skips OTP for non-matching user');
	$_SESSION = array();
	check_otp($cbPlugin->otpValid('pgsql', 'PostgreSQL', 'alice_db', $backupCode, true, $now), 'Callable validates device OTP');

	$cbV1 = new TestLoginMfa(function ($driver, $server, $username) use ($rfcSecret) {
		if ($username === 'v1_user') {
			return array(
				'required' => true,
				'authenticators' => array(
					array('type' => 'totp', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret, 'digits' => 8)),
				),
			);
		}
		return array();
	});
	check_otp($cbV1->otpValid('pgsql', 'PostgreSQL', 'v1_user', $cbV1->getOtp(1, '12345678901234567890', 8), false, 59), 'Callable v1 8-digit TOTP validates');

	// 5. Real Adminer Post-Redirect-Get lifecycle with AdminerLoginServers
	$_SESSION = array();
	$_GET = array('pgsql' => 'PostgreSQL', 'username' => 'alice_db');
	$_POST = array('auth' => array('server' => 'PostgreSQL', 'username' => 'alice_db', 'otp' => '', 'permanent' => '1'));
	new TestLoginMfa($tmp);
	check_otp(!isset($_POST['auth']['permanent']), 'Permanent login stripped when OTP is empty');
	$_POST = array();
	$pGetEmpty = new TestLoginMfa($tmp);
	check_otp($pGetEmpty->login('alice_db', 'pass') === 'One-Time Password required.', 'Redirected GET with empty OTP is rejected');
	check_otp(!isset($_SESSION['otp']), 'Session OTP cleared even on empty OTP rejection');

	// Wrong OTP rejected
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'alice_db', 'otp' => '000000', 'permanent' => '1'));
	new TestLoginMfa($tmp);
	check_otp(!isset($_POST['auth']['permanent']), 'Permanent login stripped when OTP is wrong');
	$_POST = array();
	$pGetWrong = new TestLoginMfa($tmp);
	check_otp($pGetWrong->login('alice_db', 'pass') === 'Invalid OTP.', 'Redirected GET with wrong OTP returns Invalid OTP');
	check_otp(empty($_SESSION['otp_verified']["pgsql\0PostgreSQL\0alice_db"]), 'Failed OTP does not mark session verified');

	// loginFormField never echoes submitted/failed OTP back into HTML
	$_SESSION['otp'] = '123456';
	$fieldHtml = $pGetWrong->loginFormField('password', '<tr><th>Password<td>', '<input type="password">');
	check_otp(strpos($fieldHtml, "value=''") !== false && strpos($fieldHtml, '123456') === false, 'loginFormField does not echo OTP back into HTML');
	unset($_SESSION['otp']);

	// Valid OTP allows login and marks session verified for subsequent GET clicks
	$liveSlot = (int) floor(time() / 30);
	$liveCode = $plugin->getOtp($liveSlot, AdminerLoginMfa::base32Decode($rfcSecret));
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'alice_db', 'otp' => $liveCode));
	new TestLoginMfa($tmp);
	$_POST = array();
	$pGetValid = new TestLoginMfa($tmp);
	check_otp($pGetValid->login('alice_db', 'pass') === null, 'Valid OTP on redirected GET allows login');
	check_otp(!isset($_SESSION['otp']), 'Session OTP cleared after verification');
	check_otp(!empty($_SESSION['otp_verified']["pgsql\0PostgreSQL\0alice_db"]), 'Session marked OTP-verified for driver+server+user');

	$pNextClick = new TestLoginMfa($tmp);
	check_otp($pNextClick->login('alice_db', 'pass') === null, 'Subsequent GET in verified session succeeds');

	// Logout clears otp_verified and otp_email, but preserves otp_email_cooldown to prevent cooldown reset
	$_SESSION['otp_email'] = array('x' => array('hash' => 'y'));
	$_SESSION['otp_email_cooldown'] = array('x' => 123);
	$_POST = array('logout' => '1');
	new TestLoginMfa($tmp);
	$_POST = array();
	check_otp(!isset($_SESSION['otp_email']) && isset($_SESSION['otp_email_cooldown']['x']), 'Logout clears Email OTP challenge while preserving resend cooldown');
	$pAfterLogout = new TestLoginMfa($tmp);
	check_otp($pAfterLogout->login('alice_db', 'pass') === 'One-Time Password required.', 'Logout requires fresh OTP on next login');

	// Fresh session without OTP (e.g. pre-2FA permanent cookie) is blocked
	$_SESSION = array();
	$_POST = array();
	$pFresh = new TestLoginMfa($tmp);
	check_otp($pFresh->login('alice_db', 'pass') === 'One-Time Password required.', 'Fresh session without OTP is blocked');
	check_otp($pFresh->login('charlie_db', 'pass') === null, 'Opt-out user still logs in without OTP');

	// Cross-server isolation: verifying on server A must not verify server B for same driver & username
	$_SESSION = array();
	$_POST = array();
	$multiServer = new TestLoginMfa(function ($driver, $server, $username) use ($backupSecret, $rfcSecret) {
		if ($server === 'server-a') {
			return array($backupSecret);
		}
		if ($server === 'server-b') {
			return array($rfcSecret);
		}
		return array();
	});
	check_otp($multiServer->otpValid('pgsql', 'server-a', 'alice_db', $backupCode, true, $now), 'Server A OTP validates');
	$_SESSION['otp_verified']["pgsql\0server-a\0alice_db"] = true;
	check_otp(empty($_SESSION['otp_verified']["pgsql\0server-b\0alice_db"]), 'Server A verification does not grant Server B');
	$serverBCode = $multiServer->getOtp($slot, AdminerLoginMfa::base32Decode($rfcSecret));
	check_otp($multiServer->otpValid('pgsql', 'server-b', 'alice_db', $serverBCode, true, $now), 'Server B replay slot is isolated from Server A');

	// 6. Corrupt JSON and unsupported schema version fail closed
	$corrupt = tempnam(sys_get_temp_dir(), 'adminer_otp_bad_') . '.json';
	file_put_contents($corrupt, '{invalid-json');
	$_SESSION = array();
	$_POST = array();
	$pCorrupt = new TestLoginMfa($corrupt);
	check_otp($pCorrupt->login('alice_db', 'pass') === '2FA configuration error.', 'Corrupt JSON secrets file fails closed');

	$futureVer = tempnam(sys_get_temp_dir(), 'adminer_otp_v99_') . '.json';
	file_put_contents($futureVer, json_encode(array('version' => 99, 'users' => array())));
	$pFutureVer = new TestLoginMfa($futureVer);
	check_otp($pFutureVer->login('alice_db', 'pass') === '2FA configuration error.', 'Unsupported config version fails closed');

	// 7. Extensible v1 (django-allauth-style) JSON schema: scopes, inactive authenticators, future types
	$v1File = tempnam(sys_get_temp_dir(), 'adminer_mfa_v1_') . '.json';
	file_put_contents($v1File, json_encode(array(
		'version' => 1,
		'settings' => array(
			'require_all' => false,
			'totp' => array('digits' => 6, 'period' => 30, 'window' => 1),
			'email' => array(
				'from' => 'mfa@example.com',
				'subject' => 'Your DB login code',
				'digits' => 6,
				'ttl' => 300,
				'max_attempts' => 3,
				'resend_cooldown' => 60,
			),
		),
		'users' => array(
			'pgsql@PostgreSQL' => array(
				'scoped_user' => array(
					'required' => true,
					'authenticators' => array(
						array('type' => 'totp', 'id' => 'disabled-dev', 'active' => false, 'data' => array('secret' => 'base32:' . $backupSecret)),
						array('type' => 'totp', 'id' => 'active-dev', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret)),
						array('type' => 'webauthn', 'id' => 'yubikey', 'active' => true, 'data' => array('credential_id' => 'abc')),
					),
				),
			),
			'pgsql' => array(
				'email_only' => array(
					'authenticators' => array(
						array('type' => 'email', 'id' => 'work', 'active' => true, 'data' => array('email' => 'alice@example.com')),
					),
				),
				'dual_user' => array(
					'authenticators' => array(
						array('type' => 'totp', 'id' => 'app', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret)),
						array('type' => 'email', 'id' => 'fallback', 'active' => true, 'data' => array('email' => 'dual@example.com')),
					),
				),
				'webauthn_only' => array(
					'authenticators' => array(
						array('type' => 'webauthn', 'id' => 'key1', 'active' => true, 'data' => array('credential_id' => 'xyz')),
					),
				),
				'inactive_only' => array(
					'authenticators' => array(
						array('type' => 'totp', 'id' => 'old', 'active' => false, 'data' => array('secret' => 'base32:' . $rfcSecret)),
					),
				),
				'bad_email_user' => array(
					'authenticators' => array(
						array('type' => 'email', 'id' => 'inject', 'active' => true, 'data' => array('email' => "evil@example.com\r\nBcc: attacker@evil.test")),
					),
				),
			),
			'*' => array(
				'wildcard_dba' => array(
					'authenticators' => array(
						array('type' => 'totp', 'id' => 'global', 'active' => true, 'data' => array('secret' => 'base32:' . $backupSecret)),
					),
				),
			),
		),
	)));

	$_SESSION = array();
	$_POST = array();
	$pV1 = new TestLoginMfa($v1File);
	check_otp($pV1->userRequiresOtp('pgsql', 'PostgreSQL', 'scoped_user'), 'v1 driver@server scoped user requires MFA');
	check_otp(!$pV1->otpValid('pgsql', 'PostgreSQL', 'scoped_user', $backupCode, false, $now), 'v1 inactive TOTP authenticator is rejected');
	check_otp($pV1->otpValid('pgsql', 'PostgreSQL', 'scoped_user', $phoneCode, false, $now), 'v1 active TOTP authenticator succeeds alongside webauthn slot');
	check_otp($pV1->userRequiresOtp('server', 'MySQL', 'wildcard_dba'), 'v1 wildcard * scope applies to any driver');
	check_otp($pV1->otpValid('server', 'MySQL', 'wildcard_dba', $backupCode, false, $now), 'v1 wildcard * TOTP validates');
	check_otp(!$pV1->userRequiresOtp('pgsql', 'PostgreSQL', 'inactive_only'), 'v1 user with only inactive authenticators does not require MFA');
	check_otp($pV1->userRequiresOtp('pgsql', 'PostgreSQL', 'webauthn_only'), 'v1 user with only unsupported future authenticator requires MFA');
	check_otp($pV1->login('webauthn_only', 'pass') === 'No supported MFA method configured.', 'v1 user with only future webauthn authenticator fails closed');

	// 8. Email OTP lifecycle: masking, HMAC storage, resend cooldown, max attempts, cooldown after exhaustion, expiry, single-use, fail-closed
	check_otp(AdminerLoginMfa::maskEmail('alice@example.com') === 'al***@example.com', 'maskEmail masks standard address');
	check_otp(AdminerLoginMfa::maskEmail('ab@example.com') === 'a***@example.com', 'maskEmail masks 2-char local-part');
	check_otp(AdminerLoginMfa::maskEmail('a@example.com') === '***@example.com', 'maskEmail masks 1-char local-part');

	$fakeTime = 1700001000;
	$sentEmails = array();
	$sendShouldSucceed = true;
	$emailOptions = array(
		'clock' => function () use (&$fakeTime) {
			return $fakeTime;
		},
		'mail_sender' => function ($to, $subject, $body, $headers) use (&$sentEmails, &$sendShouldSucceed) {
			$sentEmails[] = array('to' => $to, 'subject' => $subject, 'body' => $body, 'headers' => $headers);
			return $sendShouldSucceed;
		},
	);

	// 8a. Header injection in recipient email fails closed and never invokes mail_sender
	$_SESSION = array();
	$_POST = array();
	$pEmail = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp($pEmail->login('bad_email_user', 'pass') === '2FA configuration error.', 'CRLF-injected email address fails closed');
	check_otp(count($sentEmails) === 0, 'CRLF-injected email never invokes mail_sender');

	// 8b. Mail send failure fails closed and stores no challenge
	$sendShouldSucceed = false;
	$_SESSION = array();
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => ''));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pFailSend = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp($pFailSend->login('email_only', 'pass') === 'Failed to send verification code.', 'Mail delivery failure fails closed');
	check_otp(empty($_SESSION['otp_email']), 'Failed email delivery stores no challenge in session');

	// 8c. Empty OTP triggers Email OTP send, stores HMAC (never plaintext), respects resend_cooldown
	$sendShouldSucceed = true;
	$sentEmails = array();
	$_SESSION = array();
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => '', 'permanent' => '1'));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp(!isset($_POST['auth']['permanent']), 'Permanent login stripped when Email OTP is empty');
	$_POST = array();
	$pEmailSend = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$sendMsg = $pEmailSend->login('email_only', 'pass');
	check_otp($sendMsg === 'Verification code sent to al***@example.com.', 'Empty OTP sends verification code with masked recipient');
	check_otp(count($sentEmails) === 1 && $sentEmails[0]['to'] === 'alice@example.com', 'Exactly one email sent to alice@example.com');
	check_otp($sentEmails[0]['headers']['From'] === 'mfa@example.com', 'Email From header loaded from v1 settings.email');
	check_otp($sentEmails[0]['headers']['Auto-Submitted'] === 'auto-generated', 'Email sets Auto-Submitted header');
	$matchedCode = preg_match('/\b(\d{6})\b/', $sentEmails[0]['body'], $m) ? $m[1] : '';
	check_otp(strlen($matchedCode) === 6, 'Email body contains 6-digit verification code');
	check_otp(strpos(json_encode($_SESSION), $matchedCode) === false, 'Plaintext Email OTP is never stored in $_SESSION');

	// Immediate second empty submit blocked by resend_cooldown (60s)
	$fakeTime += 20;
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => ''));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pCooldown = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$cooldownMsg = $pCooldown->login('email_only', 'pass');
	check_otp(strpos($cooldownMsg, 'already sent to al***@example.com') !== false, 'Resend within cooldown is rate-limited');
	check_otp(count($sentEmails) === 1, 'No duplicate email sent during cooldown');

	// 8d. Wrong attempts increment counter & exhaust challenge at max_attempts (3)
	for ($attempt = 1; $attempt <= 2; $attempt++) {
		$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => '999999'));
		new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
		$_POST = array();
		$pBad = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
		check_otp($pBad->login('email_only', 'pass') === 'Invalid OTP.', "Wrong Email OTP attempt $attempt returns Invalid OTP");
	}
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => '999999'));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pExhaust = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp(strpos($pExhaust->login('email_only', 'pass'), 'Too many invalid verification attempts') !== false, '3rd wrong attempt exhausts Email OTP challenge');
	check_otp(empty($_SESSION['otp_email']["pgsql\0PostgreSQL\0email_only"]), 'Exhausted Email OTP challenge is deleted from session');

	// Exhausting challenge must NOT bypass resend_cooldown
	$fakeTime += 10; // still 30s < 60s cooldown
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => ''));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pCooldownAfterExhaust = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp(strpos($pCooldownAfterExhaust->login('email_only', 'pass'), 'Please wait before requesting a new verification code') !== false, 'Cooldown still enforced after challenge exhaustion');
	check_otp(count($sentEmails) === 1, 'No email sent after exhaustion within cooldown');

	// 8e. After cooldown elapses, new code is sent; expiry rejects it after TTL (300s)
	$fakeTime += 40; // 70s > 60s cooldown
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => ''));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pResend = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp($pResend->login('email_only', 'pass') === 'Verification code sent to al***@example.com.', 'New Email OTP sent after cooldown');
	check_otp(count($sentEmails) === 2, 'Second email sent after cooldown');
	$code2 = preg_match('/\b(\d{6})\b/', $sentEmails[1]['body'], $m2) ? $m2[1] : '';

	$fakeTime += 301; // > 300s TTL
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => $code2));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pExpired = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp(strpos($pExpired->login('email_only', 'pass'), 'Verification code expired') !== false, 'Expired Email OTP is rejected');

	// 8f. Valid Email OTP logs in, deletes challenge (single-use), and allows subsequent GET clicks
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => ''));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pSend3 = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp($pSend3->login('email_only', 'pass') === 'Verification code sent to al***@example.com.', 'Third Email OTP sent after expiry');
	$code3 = preg_match('/\b(\d{6})\b/', $sentEmails[2]['body'], $m3) ? $m3[1] : '';

	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => $code3));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pVerify3 = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp($pVerify3->login('email_only', 'pass') === null, 'Valid Email OTP allows login');
	check_otp(empty($_SESSION['otp_email']["pgsql\0PostgreSQL\0email_only"]), 'Email OTP challenge deleted on success (single-use)');
	check_otp(!empty($_SESSION['otp_verified']["pgsql\0PostgreSQL\0email_only"]), 'Session marked verified after Email OTP');

	// Replay of same Email OTP after logout fails
	$_POST = array('logout' => '1');
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'email_only', 'otp' => $code3));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pReplay = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp($pReplay->login('email_only', 'pass') === 'Invalid OTP.', 'Used Email OTP cannot be replayed');

	// 8g. Dual TOTP + Email user: submitting valid TOTP logs in directly WITHOUT sending an email
	$sentEmails = array();
	$_SESSION = array();
	$dualTotpCode = $pV1->getOtp((int) floor($fakeTime / 30), '12345678901234567890');
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'dual_user', 'otp' => $dualTotpCode));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pDualTotp = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp($pDualTotp->login('dual_user', 'pass') === null, 'Dual TOTP+Email user logs in with TOTP immediately');
	check_otp(count($sentEmails) === 0, 'Dual user authenticating with TOTP triggers zero emails');

	// Dual user submitting empty OTP receives email code instead
	$_SESSION = array();
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'dual_user', 'otp' => ''));
	new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	$_POST = array();
	$pDualEmail = new TestLoginMfa($v1File, null, null, null, null, $emailOptions);
	check_otp($pDualEmail->login('dual_user', 'pass') === 'Verification code sent to du***@example.com.', 'Dual user with empty OTP receives Email OTP');
	check_otp(count($sentEmails) === 1, 'Dual user empty OTP sends one email');

	// 9. Dynamic loginFormField digits range when email digits differ from TOTP digits
	$p8Digits = new TestLoginMfa($v1File, null, 6, null, null, array('email_digits' => 8));
	$html8 = $p8Digits->loginFormField('password', '<tr><th>Password<td>', '<input type="password">');
	check_otp(strpos($html8, "maxlength='8'") !== false && strpos($html8, "pattern='\\d{6,8}'") !== false, 'loginFormField adapts maxlength and pattern to TOTP+Email digit range');
	check_otp(strpos($html8, 'otp-help') === false && strpos($html8, 'aria-describedby') === false, 'No otp-help markup rendered when otp_help is unset');

	// 10. Optional otp_help text & safe link directly under OTP input
	$pHelpStr = new TestLoginMfa($v1File, null, null, null, null, array('otp_help' => 'Use <b>app</b> code'));
	$htmlHelpStr = $pHelpStr->loginFormField('password', '<tr><th>Password<td>', '<input type="password">');
	check_otp(
		strpos($htmlHelpStr, "aria-describedby='otp-help'") !== false
		&& strpos($htmlHelpStr, "<div class='otp-help' id='otp-help'><small>Use &lt;b&gt;app&lt;/b&gt; code</small></div>") !== false,
		'Plain string otp_help is HTML-escaped and linked via aria-describedby'
	);

	$pHelpArr = new TestLoginMfa($v1File, null, null, null, null, array(
		'otp_help' => array(
			'text' => 'Manage OTP in the %s under "Database users".',
			'link_text' => 'Control Panel',
			'link_url' => 'https://panel.djangoeurope.com/database',
		),
	));
	$htmlHelpArr = $pHelpArr->loginFormField('password', '<tr><th>Password<td>', '<input type="password">');
	check_otp(
		strpos($htmlHelpArr, "<div class='otp-help' id='otp-help'><small>Manage OTP in the <a href='https://panel.djangoeurope.com/database' target='_blank' rel='noreferrer noopener'>Control Panel</a> under &quot;Database users&quot;.</small></div>") !== false,
		'Structured otp_help inserts safe link at %s placeholder'
	);

	$pHelpAppend = new TestLoginMfa($v1File, null, null, null, null, array(
		'otp_help' => array(
			'text' => 'Need a code?',
			'link_text' => 'Open Panel',
			'link_url' => 'https://panel.djangoviet.com/database',
			'target_blank' => false,
		),
	));
	$htmlHelpAppend = $pHelpAppend->loginFormField('password', '<tr><th>Password<td>', '<input type="password">');
	check_otp(
		strpos($htmlHelpAppend, "<small>Need a code? <a href='https://panel.djangoviet.com/database'>Open Panel</a></small>") !== false,
		'Structured otp_help without %s appends link and honors target_blank=false'
	);

	$pHelpUnsafe = new TestLoginMfa($v1File, null, null, null, null, array(
		'otp_help' => array(
			'text' => 'Open %s for OTP.',
			'link_text' => 'Panel',
			'link_url' => 'javascript:alert(1)',
		),
	));
	$htmlHelpUnsafe = $pHelpUnsafe->loginFormField('password', '<tr><th>Password<td>', '<input type="password">');
	check_otp(
		strpos($htmlHelpUnsafe, '<a ') === false
		&& strpos($htmlHelpUnsafe, '<small>Open Panel for OTP.</small>') !== false,
		'Unsafe non-http(s) link_url is blocked and replaced with plain link_text'
	);

	$helpCalls = 0;
	$pHelpCallable = new TestLoginMfa($v1File, null, null, null, null, array(
		'otp_help' => function () use (&$helpCalls) {
			$helpCalls++;
			return array(
				'text' => 'OTP in %s.',
				'link_text' => 'Control Panel',
				'link_url' => 'https://panel.djangoeurope.com/database',
			);
		},
	));
	check_otp($helpCalls === 0, 'otp_help callable is evaluated lazily at render time');
	$htmlHelpCallable = $pHelpCallable->loginFormField('password', '<tr><th>Password<td>', '<input type="password">');
	check_otp($helpCalls === 1 && strpos($htmlHelpCallable, 'https://panel.djangoeurope.com/database') !== false, 'otp_help callable renders on loginFormField');

	$v1HelpFile = tempnam(sys_get_temp_dir(), 'adminer_mfa_help_') . '.json';
	file_put_contents($v1HelpFile, json_encode(array(
		'version' => 1,
		'settings' => array(
			'otp_help' => 'phpinfo', // must NOT be invoked as a callable from JSON
		),
		'users' => array(),
	)));
	$pJsonHelp = new TestLoginMfa($v1HelpFile);
	$htmlJsonHelp = $pJsonHelp->loginFormField('password', '<tr><th>Password<td>', '<input type="password">');
	check_otp(strpos($htmlJsonHelp, '<small>phpinfo</small>') !== false, 'JSON settings.otp_help renders safely as text and never invokes PHP callables');
	@unlink($v1HelpFile);

	// 11. MySQL and MariaDB, in a process of their own
	passthru(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' server', $serverStatus);
	check_otp($serverStatus === 0, 'The tests for MySQL and MariaDB pass');

	// 12. PostgreSQL cuts names to 63 bytes: the account the server logged in, session_user, decides
	$longName = str_repeat('p', 63);
	$pLong = new TestLoginMfa(array('pgsql' => array($longName => array($rfcSecret))));
	$_SESSION = array();
	$_POST = array();
	$GLOBALS['adminer_mfa_session_user'] = $longName;
	check_otp($pLong->login($longName . 'zz', 'pass') === 'One-Time Password required.', 'PostgreSQL 2FA user name typed longer than 63 bytes asks for the OTP');
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => $longName . 'zz', 'otp' => '', 'permanent' => '1'));
	new TestLoginMfa(array('pgsql' => array($longName => array($rfcSecret))));
	check_otp(!isset($_POST['auth']['permanent']), 'PostgreSQL 2FA user name typed longer than 63 bytes drops the permanent login');
	$GLOBALS['adminer_mfa_session_user'] = false;
	$_POST = array();
	check_otp($pLong->login('charlie_db', 'pass') === '2FA configuration error.', 'Unreadable session_user fails closed');
	unset($GLOBALS['adminer_mfa_session_user']);

	// 13. $_POST["auth"] with a wrong CSRF token must not choose whose MFA settings apply
	foreach (array(array('server' => 'MySQL', 'driver' => 'server'), array('server' => 'nosuch', 'driver' => null), array('driver' => 'sqlite')) as $forged) {
		$_SESSION = array();
		$GLOBALS['adminer_mfa_current_user'] = 'alice_db@%';
		$_POST = array('token' => '0:0', 'auth' => $forged + array('username' => 'alice_db'));
		$pForged = new TestLoginMfa($tmp);
		check_otp($pForged->login('alice_db', 'pass') === 'One-Time Password required.', 'Forged auth ' . json_encode($forged) . ' still asks for the OTP');
	}
	$_SESSION = array();
	$_POST = array('auth' => array('server' => 'nosuch', 'username' => 'scoped'));
	$pScoped = new TestLoginMfa(array('version' => 1, 'users' => array('pgsql@PostgreSQL' => array('scoped' => array(
		'required' => true,
		'authenticators' => array(array('type' => 'totp', 'id' => 'a', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret))),
	)))));
	check_otp($pScoped->login('scoped', 'pass') === 'One-Time Password required.', 'Forged server does not skip a record scoped to the real server');
	$_POST = array();
	$_SESSION = array();
	unset($GLOBALS['adminer_mfa_current_user']);

	@unlink($tmp);
	@unlink($corrupt);
	@unlink($futureVer);
	@unlink($v1File);

	// 14. Security audit regression suite (v0.3.4)

	// 14a. Permanent login stripped unconditionally (no OTP oracle / no MFA user enumeration)
	$_SESSION = array();
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'charlie_db', 'otp' => '', 'permanent' => '1'));
	new TestLoginMfa(array('pgsql' => array('alice_db' => array($rfcSecret))));
	check_otp(!isset($_POST['auth']['permanent']), 'Permanent login stripped even for opt-out user (no enumeration oracle)');
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'alice_db', 'otp' => $legacy->getOtp((int) floor(time() / 30)), 'permanent' => '1'));
	new TestLoginMfa(array('pgsql' => array('alice_db' => array($rfcSecret))));
	check_otp(!isset($_POST['auth']['permanent']), 'Permanent login stripped even with valid TOTP (no pre-auth OTP oracle)');

	// 14b. Malformed $_POST['auth'] (scalar string or nested arrays) does not fatal or warn
	$_SESSION = array();
	$_POST = array('auth' => 'not-an-array');
	new TestLoginMfa(array('pgsql' => array('alice_db' => array($rfcSecret))));
	check_otp($_POST['auth'] === 'not-an-array', 'Scalar $_POST[auth] does not trigger fatal error');
	$_POST = array('auth' => array('driver' => array('pgsql'), 'server' => array('PostgreSQL'), 'username' => array('alice_db'), 'otp' => array('123456'), 'permanent' => '1'));
	new TestLoginMfa(array('pgsql' => array('alice_db' => array($rfcSecret))));
	check_otp(!isset($_POST['auth']['permanent']), 'Nested array $_POST[auth] subfields handled without warnings');
	$_POST = array();

	// 14c. Fail-closed on missing JSON file, empty JSON file, bare .json path, non-integer version, bad settings, failing callback
	$missingFile = sys_get_temp_dir() . '/adminer_mfa_does_not_exist_' . bin2hex(random_bytes(6)) . '.json';
	$_SESSION = array();
	$pMissing = new TestLoginMfa($missingFile);
	check_otp($pMissing->login('charlie_db', 'pass') === '2FA configuration error.', 'Missing JSON config file fails closed');

	$emptyFile = tempnam(sys_get_temp_dir(), 'adminer_mfa_empty_') . '.json';
	file_put_contents($emptyFile, "   \n");
	$pEmpty = new TestLoginMfa($emptyFile);
	check_otp($pEmpty->login('charlie_db', 'pass') === '2FA configuration error.', 'Empty/0-byte JSON config file fails closed');
	@unlink($emptyFile);

	$pBareJson = new TestLoginMfa('nonexistent_relative_mfa_config.json');
	check_otp($pBareJson->login('charlie_db', 'pass') === '2FA configuration error.', 'Bare relative .json string is treated as config path and fails closed');

	$strVerFile = tempnam(sys_get_temp_dir(), 'adminer_mfa_strver_') . '.json';
	file_put_contents($strVerFile, json_encode(array('version' => '2', 'accounts' => array())));
	$pStrVer = new TestLoginMfa($strVerFile);
	check_otp($pStrVer->login('charlie_db', 'pass') === '2FA configuration error.', 'String schema version "2" fails closed');
	@unlink($strVerFile);

	$badSettingsFile = tempnam(sys_get_temp_dir(), 'adminer_mfa_badset_') . '.json';
	file_put_contents($badSettingsFile, json_encode(array('version' => 1, 'settings' => 'invalid', 'users' => array())));
	$pBadSet = new TestLoginMfa($badSettingsFile);
	check_otp($pBadSet->login('charlie_db', 'pass') === '2FA configuration error.', 'Non-array v1 settings fails closed');
	@unlink($badSettingsFile);

	$pCbFail = new TestLoginMfa(function ($driver, $server, $username) {
		return false;
	});
	check_otp($pCbFail->userRequiresOtp('pgsql', 'PostgreSQL', 'charlie_db'), 'Callback returning false requires OTP (fails closed)');
	check_otp(!$pCbFail->otpValid('pgsql', 'PostgreSQL', 'charlie_db', '287082', false, 59), 'Callback returning false rejects OTP');
	check_otp($pCbFail->login('charlie_db', 'pass') === '2FA configuration error.', 'Callback returning false returns 2FA configuration error');

	// 14d. Scope normalization: driver aliases, server case/trailing-dot/default-port, case-insensitive drivers, PgSQL current_user
	$normConfig = array(
		'version' => 1,
		'settings' => array('require_all' => false),
		'users' => array(
			'PGSQL@prod-db.internal:5432' => array(
				'ops_admin' => array('authenticators' => array(array('type' => 'totp', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret)))),
			),
			'postgresql' => array(
				'pg_alias_user' => array('authenticators' => array(array('type' => 'totp', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret)))),
				'elevated_role' => array('authenticators' => array(array('type' => 'totp', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret)))),
			),
			'mariadb' => array(
				'maria_user' => array('authenticators' => array(array('type' => 'totp', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret)))),
			),
			'mssql' => array(
				'sa' => array('authenticators' => array(array('type' => 'totp', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret)))),
			),
		),
	);
	$pNorm = new TestLoginMfa($normConfig);
	check_otp($pNorm->userRequiresOtp('pgsql', 'PROD-DB.INTERNAL:5432', 'ops_admin'), 'driver@server matches uppercase DNS hostname');
	check_otp($pNorm->userRequiresOtp('pgsql', 'prod-db.internal.:5432', 'ops_admin'), 'driver@server matches trailing FQDN dot');
	check_otp($pNorm->userRequiresOtp('pgsql', 'prod-db.internal', 'ops_admin'), 'driver@server matches omitted default pgsql port 5432');
	check_otp(!$pNorm->userRequiresOtp('pgsql', 'prod-db.internal:5433', 'ops_admin'), 'driver@server distinguishes non-default port 5433');
	check_otp($pNorm->userRequiresOtp('pgsql', 'PostgreSQL', 'pg_alias_user'), 'Config key "postgresql" matches pgsql driver');
	check_otp($pNorm->userRequiresOtp('server', 'MySQL', 'maria_user'), 'Config key "mariadb" matches server driver');
	check_otp($pNorm->userRequiresOtp('mssql', '', 'SA'), 'MSSQL matches username case-insensitively');
	check_otp(!$pNorm->userRequiresOtp('pgsql', 'PostgreSQL', 'PG_ALIAS_USER'), 'PostgreSQL stays case-sensitive by default');

	// PostgreSQL ALTER ROLE ... SET role = elevated_role (current_user differs from session_user)
	$_SESSION = array();
	$GLOBALS['adminer_mfa_session_user'] = 'lowpriv_user';
	$GLOBALS['adminer_mfa_pg_current_user'] = 'elevated_role';
	check_otp($pNorm->login('lowpriv_user', 'pass') === 'One-Time Password required.', 'PostgreSQL checks current_user in addition to session_user');
	unset($GLOBALS['adminer_mfa_session_user'], $GLOBALS['adminer_mfa_pg_current_user']);

	// 14e. TOCTOU protection: verifyEmailOtp() reloads $_SESSION after restart_session()
	$raceTime = 1700005000;
	$raceEmails = array();
	$raceOpts = array(
		'clock' => function () use (&$raceTime) {
			return $raceTime;
		},
		'mail_sender' => function ($to, $subject, $body, $headers) use (&$raceEmails) {
			$raceEmails[] = $body;
			return true;
		},
	);
	$raceV1 = array(
		'version' => 1,
		'settings' => array('email' => array('max_attempts' => 2, 'resend_cooldown' => 60)),
		'users' => array('pgsql' => array('race_user' => array('authenticators' => array(
			array('type' => 'email', 'active' => true, 'data' => array('email' => 'race@example.com')),
		)))),
	);
	$_SESSION = array();
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'race_user', 'otp' => ''));
	new TestLoginMfa($raceV1, null, null, null, null, $raceOpts);
	$_POST = array();
	$pRace = new TestLoginMfa($raceV1, null, null, null, null, $raceOpts);
	check_otp($pRace->login('race_user', 'pass') === 'Verification code sent to ra***@example.com.', 'Race test sends initial Email OTP');
	// Simulate concurrent request already incrementing attempts to max_attempts just before restart_session() acquires lock
	$GLOBALS['adminer_mfa_on_restart_session'] = function () {
		if (isset($_SESSION['otp_email']["pgsql\0PostgreSQL\0race_user"])) {
			$_SESSION['otp_email']["pgsql\0PostgreSQL\0race_user"]['attempts'] = 2;
		}
	};
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'race_user', 'otp' => '000000'));
	new TestLoginMfa($raceV1, null, null, null, null, $raceOpts);
	$_POST = array();
	$pRaceCheck = new TestLoginMfa($raceV1, null, null, null, null, $raceOpts);
	check_otp(strpos($pRaceCheck->login('race_user', 'pass'), 'Too many invalid verification attempts') !== false, 'verifyEmailOtp sees reloaded attempts after restart_session()');
	unset($GLOBALS['adminer_mfa_on_restart_session']);

	// 14f. Per-slot pending OTP isolation, opt-out cleanup, authenticator rotation invalidates session, session_ttl
	$rotClock = 1700006000;
	$rotOpts = array('session_ttl' => 120, 'clock' => function () use (&$rotClock) {
		return $rotClock;
	});
	$rotCfg1 = array('version' => 1, 'users' => array('pgsql' => array('rot_user' => array('authenticators' => array(
		array('type' => 'totp', 'id' => 'dev1', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret)),
	)))));
	$rotCfg2 = array('version' => 1, 'users' => array('pgsql' => array('rot_user' => array('authenticators' => array(
		array('type' => 'totp', 'id' => 'dev1', 'active' => true, 'data' => array('secret' => 'base32:' . $backupSecret)),
	)))));
	$_SESSION = array();
	$pRot1 = new TestLoginMfa($rotCfg1, null, null, null, null, $rotOpts);
	$rotCode = $pRot1->getOtp((int) floor($rotClock / 30), '12345678901234567890');
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'rot_user', 'otp' => $rotCode));
	new TestLoginMfa($rotCfg1, null, null, null, null, $rotOpts);
	$_POST = array();
	check_otp($pRot1->login('rot_user', 'pass') === null, 'rot_user verifies with dev1');
	// Opt-out user POST in another tab must NOT invalidate rot_user and must clear its own pending OTP
	$_POST = array('auth' => array('driver' => 'pgsql', 'server' => 'PostgreSQL', 'username' => 'charlie_db', 'otp' => ''));
	new TestLoginMfa($rotCfg1, null, null, null, null, $rotOpts);
	$_POST = array();
	check_otp($pRot1->login('rot_user', 'pass') === null, 'Pending OTP for another user does not disturb verified rot_user');
	check_otp($pRot1->login('charlie_db', 'pass') === null, 'Opt-out user logs in');
	check_otp(empty($_SESSION['otp_pending']["pgsql\0PostgreSQL\0charlie_db"]), 'Opt-out user clears its own pending OTP');
	// Rotating TOTP secret invalidates existing verified session
	$pRot2 = new TestLoginMfa($rotCfg2, null, null, null, null, $rotOpts);
	check_otp($pRot2->login('rot_user', 'pass') === 'One-Time Password required.', 'Rotating TOTP secret invalidates existing verified session');
	// Session TTL expiry invalidates verified session
	$rotClock += 121;
	check_otp($pRot1->login('rot_user', 'pass') === 'One-Time Password required.', 'session_ttl expiration invalidates verified session');

	// 14g. Mixed-period TOTP devices do not lock each other out; SHA-256 TOTP & unsupported algo / short secret checks
	$mixedCfg = array('version' => 1, 'users' => array('pgsql' => array(
		'mixed_user' => array('authenticators' => array(
			array('type' => 'totp', 'id' => 'fast30', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret, 'period' => 30)),
			array('type' => 'totp', 'id' => 'slow60', 'active' => true, 'data' => array('secret' => 'base32:' . $backupSecret, 'period' => 60, 'digits' => 8)),
		)),
		'sha256_user' => array('authenticators' => array(
			array('type' => 'totp', 'id' => 's256', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret, 'algorithm' => 'sha256', 'digits' => 8)),
		)),
		'badalgo_user' => array('authenticators' => array(
			array('type' => 'totp', 'id' => 'bad', 'active' => true, 'data' => array('secret' => 'base32:' . $rfcSecret, 'algorithm' => 'md5')),
		)),
		'weaksec_user' => array('authenticators' => array(
			array('type' => 'totp', 'id' => 'weak', 'active' => true, 'data' => array('secret' => 'base64:' . base64_encode('short'))),
		)),
	)));
	$pMixed = new TestLoginMfa($mixedCfg);
	$_SESSION = array();
	$tMixed = 1700007000;
	$c30 = $pMixed->getOtp((int) floor($tMixed / 30), '12345678901234567890', 6);
	$c60 = $pMixed->getOtp((int) floor($tMixed / 60), AdminerLoginMfa::base32Decode($backupSecret), 8);
	check_otp($pMixed->otpValid('pgsql', 'PostgreSQL', 'mixed_user', $c30, true, $tMixed), '30s device validates');
	check_otp(!$pMixed->otpValid('pgsql', 'PostgreSQL', 'mixed_user', $c30, true, $tMixed), '30s device replay rejected');
	check_otp($pMixed->otpValid('pgsql', 'PostgreSQL', 'mixed_user', $c60, true, $tMixed), '60s device still validates after 30s device used');
	$cSha256 = $pMixed->getOtp(1, '12345678901234567890', 8, 'sha256');
	check_otp($pMixed->otpValid('pgsql', 'PostgreSQL', 'sha256_user', $cSha256, false, 59), 'SHA-256 TOTP authenticator validates');
	check_otp(!$pMixed->otpValid('pgsql', 'PostgreSQL', 'badalgo_user', '287082', false, 59), 'Unsupported TOTP algorithm (md5) rejected');
	check_otp(!$pMixed->otpValid('pgsql', 'PostgreSQL', 'weaksec_user', $pMixed->getOtp(1, 'short', 6), false, 59), 'Short (<10-byte) v1 TOTP secret rejected');
	check_otp($pMixed->getOtp(-1, '12345678901234567890') === '', 'Negative TOTP slot returns empty string');
	check_otp($pMixed->getOtp(1, '') === '', 'Empty TOTP secret returns empty string');

	// loginFormField widens maxlength/pattern for per-authenticator v1 digits (8) and escapes title attribute
	$mixedHtml = $pMixed->loginFormField('password', '<tr><th>Password<td>', '<input type="password">');
	check_otp(strpos($mixedHtml, "maxlength='8'") !== false && strpos($mixedHtml, "pattern='\\d{6,8}'") !== false, 'loginFormField widens range for per-authenticator 8-digit TOTP');

	// 14h. Email address hardening, template control-char stripping, and hostless otp_help URL rejection
	$badAddrsCfg = array('version' => 1, 'users' => array('pgsql' => array(
		'hyphen_email' => array('authenticators' => array(array('type' => 'email', 'active' => true, 'data' => array('email' => '-evil@example.com')))),
		'quoted_email' => array('authenticators' => array(array('type' => 'email', 'active' => true, 'data' => array('email' => '"a,b"@example.com')))),
	)));
	$badSent = 0;
	$pBadAddr = new TestLoginMfa($badAddrsCfg, null, null, null, null, array('mail_sender' => function () use (&$badSent) {
		$badSent++;
		return true;
	}));
	$_SESSION = array();
	check_otp($pBadAddr->login('hyphen_email', 'pass') === '2FA configuration error.', 'Leading-hyphen email address rejected');
	check_otp($pBadAddr->login('quoted_email', 'pass') === '2FA configuration error.', 'Quoted local-part email address rejected');
	check_otp($badSent === 0, 'Rejected email addresses never invoke mail_sender');

	$pHostless = new TestLoginMfa($mixedCfg, null, null, null, null, array(
		'otp_help' => array('text' => 'Open %s.', 'link_text' => 'Panel', 'link_url' => 'https://?foo=bar'),
	));
	$hostlessHtml = $pHostless->loginFormField('password', '<tr><th>Password<td>', '<input type="password">');
	check_otp(strpos($hostlessHtml, '<a ') === false && strpos($hostlessHtml, '<small>Open Panel.</small>') !== false, 'Hostless https://?foo=bar link_url is rejected');

	// 15. A listed user or a configuration that can't be understood fails closed, with require_all off (v0.3.5)
	$totpAuth = array('type' => 'totp', 'data' => array('secret' => $rfcSecret));
	$malformed = array(
		'empty string' => array('pgsql' => array('broken_user' => '')),
		'null' => array('pgsql' => array('broken_user' => null)),
		'empty device list' => array('pgsql' => array('broken_user' => array())),
		'empty secret in a device list' => array('pgsql' => array('broken_user' => array($rfcSecret, ''))),
		'authenticator without type' => array('version' => 1, 'users' => array('pgsql' => array('broken_user' => array('authenticators' => array(array('data' => array('secret' => $rfcSecret))))))),
		'one of two authenticators without type' => array('version' => 1, 'users' => array('pgsql' => array('broken_user' => array('authenticators' => array($totpAuth, array('data' => array())))))),
		'required as a string' => array('version' => 1, 'users' => array('pgsql' => array('broken_user' => array('required' => 'true', 'authenticators' => array())))),
		'authenticators as a string' => array('version' => 1, 'users' => array('pgsql' => array('broken_user' => array('authenticators' => $rfcSecret)))),
		'users beside "users"' => array('version' => 1, 'pgsql' => array('broken_user' => array($rfcSecret))),
		'false' => false,
		'null secret' => null,
		'list with an empty secret' => array($rfcSecret, ''),
	);
	foreach ($malformed as $name => $malformedSecret) {
		$_SESSION = array();
		$pMalformed = new TestLoginMfa($malformedSecret, false);
		check_otp($pMalformed->login('broken_user', 'pass') === '2FA configuration error.', "Fails closed: $name");
	}
	foreach (array(
		'users without version' => array('users' => array('pgsql' => array('listed_user' => array($rfcSecret)))),
		'required without authenticators' => array('version' => 1, 'users' => array('pgsql' => array('listed_user' => array('required' => true)))),
		'settings.require_all without version' => array('settings' => array('require_all' => true)),
	) as $name => $listedConfig) {
		$_SESSION = array();
		$pListed = new TestLoginMfa($listedConfig);
		check_otp($pListed->login('listed_user', 'pass') === 'One-Time Password required.', "Requires a code: $name");
	}
	foreach (array(
		'unlisted user' => array('pgsql' => array('other_user' => array($rfcSecret))),
		'empty map' => array(),
		'required false' => array('version' => 1, 'users' => array('pgsql' => array('free_user' => array('required' => false, 'authenticators' => array())))),
		'callback returning null' => function ($driver, $server, $username) {
			return null;
		},
		'callback returning an empty array' => function ($driver, $server, $username) {
			return array();
		},
	) as $name => $freeConfig) {
		$_SESSION = array();
		$pFree = new TestLoginMfa($freeConfig, false);
		check_otp($pFree->login('free_user', 'pass') === null, "Still needs no code: $name");
	}
	$pUsersName = new TestLoginMfa(array('users' => array($rfcSecret)));
	$_SESSION = array();
	check_otp($pUsersName->login('users', 'pass') === 'One-Time Password required.', 'v0 user called "users" keeps their devices');

	// 16. Used codes and invalid codes count in all sessions (v0.3.5)
	$sharedTime = 1700010000;
	$sharedFile = test_state_file();
	$sharedOptions = array('state_file' => $sharedFile, 'max_failures' => 3, 'lockout' => 600, 'clock' => function () use (&$sharedTime) {
		return $sharedTime;
	});
	$sharedConfig = array('pgsql' => array('shared_user' => array($rfcSecret, $backupSecret), 'other_user' => array($backupSecret)));
	$newSessionLogin = function ($username, $otp, $options = array()) use ($sharedConfig, $sharedOptions) {
		$_SESSION = array('otp' => $otp);
		$plugin = new TestLoginMfa($sharedConfig, null, null, null, null, $options + $sharedOptions);
		return $plugin->login($username, 'pass');
	};
	$codeOf = function ($secret) use (&$sharedTime, $legacy) {
		return $legacy->getOtp((int) floor($sharedTime / 30), AdminerLoginMfa::base32Decode($secret));
	};
	$tooMany = 'Too many invalid one-time codes for this user. Try again later.';
	$usedCode = $codeOf($rfcSecret);
	check_otp($newSessionLogin('shared_user', $usedCode) === null, 'Code accepted once');
	check_otp($newSessionLogin('shared_user', $usedCode) === 'Invalid OTP.', 'Used code refused in another session');
	check_otp($newSessionLogin('shared_user', $codeOf($backupSecret)) === null, 'Another device of the same user still works');
	$sharedTime += 30;
	check_otp($newSessionLogin('shared_user', $usedCode) === 'Invalid OTP.', 'Used code refused in the next time step');
	check_otp($newSessionLogin('shared_user', $codeOf($rfcSecret)) === null, 'Next code accepted');
	check_otp((fileperms($sharedFile) & 0777) === 0600, 'State file is private');
	$sharedState = (string) file_get_contents($sharedFile);
	check_otp(strpos($sharedState, 'shared_user') === false && strpos($sharedState, $rfcSecret) === false, 'State file contains no user names or secrets');

	$sharedTime += 60;
	for ($i = 0; $i < 3; $i++) {
		check_otp($newSessionLogin('shared_user', '000000') === 'Invalid OTP.', 'Invalid code refused in a new session');
	}
	check_otp($newSessionLogin('shared_user', $codeOf($rfcSecret)) === $tooMany, 'Locked after max_failures in different sessions, even with a valid code');
	check_otp(empty($_SESSION['otp_verified']), 'Locked user is not verified');
	check_otp($newSessionLogin('other_user', $codeOf($backupSecret)) === null, 'Other users are not locked');
	$sharedTime += 601;
	check_otp($newSessionLogin('shared_user', '000000') === 'Invalid OTP.', 'One try after the lockout');
	check_otp($newSessionLogin('shared_user', $codeOf($rfcSecret)) === $tooMany, 'An invalid code after the lockout locks again');
	$sharedTime += 601;
	check_otp($newSessionLogin('shared_user', $codeOf($rfcSecret)) === null, 'Valid code after the lockout');
	check_otp($newSessionLogin('shared_user', '000000') === 'Invalid OTP.' && $newSessionLogin('shared_user', '000000') === 'Invalid OTP.', 'A valid code resets the count');
	$sharedTime += 86401;
	check_otp($newSessionLogin('other_user', $codeOf($backupSecret)) === null, 'Login a day later');
	check_otp(count((array) json_decode((string) file_get_contents($sharedFile), true)) === 1, 'Old entries are removed from the state file');

	// An existing session stays logged in while the user is locked
	$_SESSION = array('otp' => $codeOf($rfcSecret));
	$pKept = new TestLoginMfa($sharedConfig, null, null, null, null, $sharedOptions);
	check_otp($pKept->login('shared_user', 'pass') === null, 'Login before the lockout');
	$keptSession = $_SESSION;
	for ($i = 0; $i < 3; $i++) {
		$newSessionLogin('shared_user', '000000');
	}
	$_SESSION = $keptSession;
	check_otp($pKept->login('shared_user', 'pass') === null, 'Verified session survives the lockout');

	// Codes are refused if they can't be recorded
	$errorLog = ini_set('error_log', '/dev/null');
	$sharedTime += 60;
	check_otp($newSessionLogin('other_user', $codeOf($backupSecret), array('state_file' => sys_get_temp_dir() . '/adminer_mfa_missing_dir/state.json')) === '2FA configuration error.', 'Fails closed without a state file');
	$linkFile = test_state_file();
	symlink($sharedFile, $linkFile);
	check_otp($newSessionLogin('other_user', $codeOf($backupSecret), array('state_file' => $linkFile)) === '2FA configuration error.', 'Refuses a symbolic link as the state file');
	if (is_writable('/dev/full')) {
		check_otp($newSessionLogin('other_user', $codeOf($backupSecret), array('state_file' => '/dev/full')) === '2FA configuration error.', 'Fails closed if the state file can\'t be written');
	}
	ini_set('error_log', (string) $errorLog);

	// Parallel logins with one code: only one gets in
	if (function_exists('pcntl_fork')) {
		$sharedTime += 60;
		$parallelCode = $codeOf($rfcSecret);
		$parallelFile = test_state_file();
		$children = array();
		for ($i = 0; $i < 8; $i++) {
			$pid = pcntl_fork();
			if (!$pid) {
				$result = $newSessionLogin('shared_user', $parallelCode, array('state_file' => $parallelFile, 'max_failures' => 100));
				posix_kill(posix_getpid(), ($result === null ? SIGTERM : SIGKILL)); // without the shutdown functions of the parent
			}
			$children[] = $pid;
		}
		$accepted = 0;
		foreach ($children as $pid) {
			pcntl_waitpid($pid, $status);
			$accepted += (pcntl_wtermsig($status) === SIGTERM ? 1 : 0);
		}
		check_otp($accepted === 1, "Parallel logins with one code: $accepted accepted");
	}

	exit($errors ? 1 : 0);
}
