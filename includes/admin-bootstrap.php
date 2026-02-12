<?php
/**
 * Admin bootstrap for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! is_admin() ) {
	return;
}

if ( ! function_exists( 'lgre_require_module' ) || ! is_callable( 'lgre_require_module' ) ) {
	return;
}

/**
 * UWAGA:
 * Nie blokujemy bootstrapa capability checkiem.
 * Capability ma być egzekwowane w add_menu_page() i/lub w rendererze strony.
 * W przeciwnym razie możesz "ubić" rejestrację menu i stracić ikonę w sidebarze.
 */

/**
 * HARDENING: Allow only expected relative admin module paths.
 *
 * @param string $path Relative plugin path.
 * @return bool
 */
$lgre_is_allowed_admin_module = static function ( $path ) {
	$path = is_string( $path ) ? $path : '';
	if ( '' === $path ) {
		return false;
	}

	// Only allow modules from the admin folder and prevent traversal.
	if ( 0 !== strpos( $path, 'includes/admin/' ) ) {
		return false;
	}
	if ( false !== strpos( $path, '..' ) ) {
		return false;
	}

	return true;
};

$lgre_required_admin = array(
	'includes/admin/settings-register.php',
	'includes/admin/settings-page.php',
	'includes/admin/admin-ui.php',
);

foreach ( $lgre_required_admin as $lgre_file ) {
	if ( ! $lgre_is_allowed_admin_module( $lgre_file ) ) {
		return;
	}

	if ( ! lgre_require_module( $lgre_file ) ) {
		return;
	}
}

if ( $lgre_is_allowed_admin_module( 'includes/admin/admin-setup-notice.php' ) ) {
	lgre_require_module( 'includes/admin/admin-setup-notice.php' );
}

if ( $lgre_is_allowed_admin_module( 'includes/admin/admin-recaptcha-verification.php' ) ) {
	lgre_require_module( 'includes/admin/admin-recaptcha-verification.php' );
}
