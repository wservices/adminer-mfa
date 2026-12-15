<?php
// Example adminer-plugins.php for Adminer 5 & 6 auto-loading.
// Place plugins/login-mfa.php in ./adminer-plugins/login-mfa.php next to adminer.php.
// Adminer automatically includes all files in adminer-plugins/ before loading this file.

return array(
	new AdminerLoginMfa('/var/lib/adminer/mfa_config.json', null, null, null, null, array(
		'email_from' => 'adminer@example.com',
	)),
);
