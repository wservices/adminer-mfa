<?php

define('ADMINER_DIR', '/usr/local/share/adminer');

function adminer_drivers() {
    return array('pgsql', 'server');
}

function adminer_object() {
    require_once ADMINER_DIR . '/plugins/login-servers.php';
    require_once ADMINER_DIR . '/plugins/login-otp.php';

    // Disable permanent-login cookies so fresh authentication + OTP is required per session.
    $noPermanentLogin = new class extends Adminer\Plugin {
        function permanentLogin(bool $create = false): string {
            return '';
        }
    };

    // Instantiate AdminerLoginServers BEFORE AdminerLoginOtp so $_POST["auth"]["driver"]
    // is populated from the selected server before OTP validation runs.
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
        new AdminerLoginOtp('/var/lib/adminer/totp_secrets.json'),
    );

    return new Adminer\Plugins($plugins);
}

include ADMINER_DIR . '/adminer.php';
