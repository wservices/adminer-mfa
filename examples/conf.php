<?php

define('ADMINER_DIR', '/usr/local/share/adminer');

function adminer_drivers() {
	return array('pgsql', 'server');
}

function adminer_object() {
	require_once ADMINER_DIR . '/plugins/login-servers.php';
	require_once ADMINER_DIR . '/plugins/login-mfa.php';

	// Disable permanent-login cookies so fresh authentication + MFA is required per session.
	$noPermanentLogin = new class extends Adminer\Plugin {
		function permanentLogin(bool $create = false): string {
			return '';
		}
	};

	// Optional custom mailer (e.g. SMTP / Symfony Mailer / PHPMailer) for Email OTP.
	// Omit 'mail_sender' to use the built-in hardened PHP mail() transport.
	$otpOptions = array(
		'email_from' => 'adminer@example.com',
		/*
		'mail_sender' => function ($to, $subject, $body, $headers) {
			return my_smtp_send($to, $subject, $body, $headers);
		},
		*/
	);

	// Instantiate AdminerLoginServers BEFORE AdminerLoginMfa so $_POST["auth"]["driver"]
	// is populated from the selected server before MFA validation runs.
	// Supports both the extensible v1 schema (mfa_config.json) and legacy v0 totp_secrets.json.
	$plugins = array(
		$noPermanentLogin,
		new AdminerLoginServers(array(
			'PostgreSQL' => array(
				'server' => '127.0.0.1:5432',
				'driver' => 'pgsql',
			),
			'MySQL' => array(
				'server' => '127.0.0.1:3306',
				'driver' => 'server',
			),
		)),
		new AdminerLoginMfa('/var/lib/adminer/mfa_config.json', null, null, null, null, $otpOptions),
	);

	return new Adminer\Plugins($plugins);
}

include ADMINER_DIR . '/adminer.php';
