<?php
/**
 * Admin UI bootstrap (menu + assets) for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'LGRE_TEXT_DOMAIN' ) ) {
	define( 'LGRE_TEXT_DOMAIN', 'webart-login-shield-recaptcha' );
}

if ( ! defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ) {
	define( 'LGRE_SETTINGS_PAGE_SLUG', 'webart-login-shield-recaptcha' );
}

if ( defined( 'LGRE_PLUGIN_DIR' ) ) {
	require_once LGRE_PLUGIN_DIR . 'includes/admin/admin-setup-notice.php';
}

/**
 * Register top-level admin menu.
 *
 * @return void
 */
function lgre_register_admin_menu() {
	add_menu_page(
		__( 'Web-Art Login Shield with reCAPTCHA', 'webart-login-shield-recaptcha' ),
		__( 'Login Shield', 'webart-login-shield-recaptcha' ),
		'manage_options',
		LGRE_SETTINGS_PAGE_SLUG,
		'lgre_render_settings_page',
		'dashicons-shield-alt',
		65
	);
}
add_action( 'admin_menu', 'lgre_register_admin_menu' );

/**
 * Add settings link on the plugins list screen.
 *
 * @param array $links Plugin action links.
 * @return array
 */
function lgre_plugin_action_links( $links ) {
	if ( ! is_array( $links ) ) {
		$links = array();
	}

	$url   = admin_url( 'admin.php?page=' . rawurlencode( LGRE_SETTINGS_PAGE_SLUG ) );
	$label = __( 'Settings', 'webart-login-shield-recaptcha' );

	$settings_link = '<a href="' . esc_url( $url ) . '">' . esc_html( $label ) . '</a>';

	array_unshift( $links, $settings_link );
	return $links;
}
add_filter( 'plugin_action_links_' . LGRE_PLUGIN_BASENAME, 'lgre_plugin_action_links' );

/**
 * Enqueue admin assets for the plugin settings screen only.
 *
 * @param string $hook_suffix Current admin page hook.
 * @return void
 */
function lgre_admin_enqueue_assets( $hook_suffix ) {
	$hook_suffix = is_string( $hook_suffix ) ? $hook_suffix : '';

	$expected_hook = 'toplevel_page_' . LGRE_SETTINGS_PAGE_SLUG;
	if ( $expected_hook !== $hook_suffix ) {
		return;
	}

	wp_enqueue_style(
		'lgre-admin',
		LGRE_PLUGIN_URL . 'assets/css/admin.css',
		array(),
		LGRE_VERSION
	);

	wp_enqueue_script(
		'lgre-admin',
		LGRE_PLUGIN_URL . 'assets/js/admin.js',
		array( 'jquery' ),
		LGRE_VERSION,
		true
	);

	wp_enqueue_style( 'thickbox' );
	wp_enqueue_script( 'thickbox' );

	$locale    = get_locale();
	$locale    = is_string( $locale ) ? $locale : '';
	$is_polish = ( 0 === strpos( $locale, 'pl' ) );

	$default_slug_prefix = $is_polish ? 'bezpieczne-logowanie-' : 'secure-login-';

	$site_key   = function_exists( 'lgre_get_site_key' ) ? lgre_get_site_key() : (string) get_option( LGRE_OPTION_SITE_KEY, '' );
	$secret_key = function_exists( 'lgre_get_secret_key' ) ? lgre_get_secret_key() : (string) get_option( LGRE_OPTION_SECRET_KEY, '' );

	$has_keys    = ( '' !== trim( (string) $site_key ) && '' !== trim( (string) $secret_key ) );
	$is_verified = ( '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' ) );

	wp_localize_script(
		'lgre-admin',
		'lgreAdmin',
		array(
			'ajaxUrl'             => esc_url_raw( admin_url( 'admin-ajax.php' ) ),
			'nonce'               => wp_create_nonce( 'lgre_admin_nonce' ),
			'loginProtectDefault' => array(
				'maxAttempts' => 5,
				'timeWindow'  => 15,
				'lockoutTime' => 30,
			),
			'advancedLogin'       => array(
				'defaultSlugPrefix'   => $default_slug_prefix,
				'defaultRedirectSlug' => '404',
				'copySuccess'         => __( 'Login URL copied to clipboard.', 'webart-login-shield-recaptcha' ),
				'copyError'           => __( 'Could not copy the login URL. Please copy it manually.', 'webart-login-shield-recaptcha' ),
			),
			'recaptchaVerify'     => array(
				'title'            => __( 'Verify reCAPTCHA', 'webart-login-shield-recaptcha' ),
				'verifying'        => __( 'Verifying…', 'webart-login-shield-recaptcha' ),
				'close'            => __( 'Close', 'webart-login-shield-recaptcha' ),
				'success'          => __( 'Verification succeeded.', 'webart-login-shield-recaptcha' ),
				'genericError'     => __( 'Verification failed. Please try again.', 'webart-login-shield-recaptcha' ),
				'missingKeys'      => __( 'Please enter both Site Key and Secret Key.', 'webart-login-shield-recaptcha' ),
				'scriptBlocked'    => __( 'reCAPTCHA script could not be loaded. Please check ad blockers or Content Security Policy.', 'webart-login-shield-recaptcha' ),
				'ajaxConfigError'  => __( 'Verification is not available due to a configuration error.', 'webart-login-shield-recaptcha' ),
				'verifiedLabel'    => __( 'Verified', 'webart-login-shield-recaptcha' ),
				'notVerifiedLabel' => __( 'Not verified', 'webart-login-shield-recaptcha' ),
				'isVerified'       => $is_verified ? 1 : 0,
				'hasKeys'          => $has_keys ? 1 : 0,
			),
		)
	);
}
add_action( 'admin_enqueue_scripts', 'lgre_admin_enqueue_assets' );
