<?php
// Example adminer-plugins.php for Adminer 5 & 6 auto-loading.
// Place plugins/login-mfa.php in ./adminer-plugins/login-mfa.php next to adminer.php.
// Adminer automatically includes all files in adminer-plugins/ before loading this file.
//
// Security notes:
// - If you use AdminerLoginServers, instantiate it BEFORE AdminerLoginMfa.
// - Do not place any plugin that returns true from login() before AdminerLoginMfa.
// - Disabling permanentLogin() prevents persistent encrypted-password cookies altogether.

return array(
	new class extends Adminer\Plugin {
		function permanentLogin(bool $create = false): string {
			return '';
		}
	},
	new AdminerLoginMfa('/var/lib/adminer/mfa_config.json', null, null, null, null, array(
		'email_from' => 'adminer@example.com',
	)),
);
