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

if ( ! function_exists( 'lgre_require_module' ) ) {
	return;
}

$lgre_required_admin = array(
	'includes/admin/settings-register.php',
	'includes/admin/settings-page.php',
	'includes/admin/admin-ui.php',
);

foreach ( $lgre_required_admin as $lgre_file ) {
	if ( ! lgre_require_module( $lgre_file ) ) {
		return;
	}
}

lgre_require_module( 'includes/admin/admin-setup-notice.php' );
lgre_require_module( 'includes/admin/admin-recaptcha-verification.php' );
