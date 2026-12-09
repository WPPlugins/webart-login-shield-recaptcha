<?php
/**
 * Registers the settings menu, plugin action links, and administration assets.
 *
 * @package WebArtLoginShield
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

if ( ! function_exists( 'lgre_register_admin_menu' ) ) {
	/**
	 * Adds the plugin's settings page to the WordPress administration menu.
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
}
add_action( 'admin_menu', 'lgre_register_admin_menu' );

if ( ! function_exists( 'lgre_plugin_action_links' ) ) {
	/**
	 * Adds a settings link to the plugin's row on the installed plugins screen.
	 *
	 * @param array $links Existing plugin action links.
	 * @return array Updated action links.
	 */
	function lgre_plugin_action_links( $links ) {
		$links = is_array( $links ) ? $links : array();

		$url   = admin_url( 'admin.php?page=' . rawurlencode( LGRE_SETTINGS_PAGE_SLUG ) );
		$label = __( 'Settings', 'webart-login-shield-recaptcha' );

		array_unshift( $links, '<a href="' . esc_url( $url ) . '">' . esc_html( $label ) . '</a>' );
		return $links;
	}
}

$lgre_basename = defined( 'LGRE_PLUGIN_BASENAME' ) ? LGRE_PLUGIN_BASENAME : '';
if ( '' !== $lgre_basename ) {
	add_filter( 'plugin_action_links_' . $lgre_basename, 'lgre_plugin_action_links' );
}

if ( ! function_exists( 'lgre_admin_enqueue_assets' ) ) {
	/**
	 * Enqueues plugin assets for the settings screen.
	 *
	 * @param string $hook_suffix Current WordPress admin page hook suffix.
	 */
	function lgre_admin_enqueue_assets( $hook_suffix ) {
		$hook_suffix   = is_string( $hook_suffix ) ? $hook_suffix : '';
		$expected_hook = 'toplevel_page_' . LGRE_SETTINGS_PAGE_SLUG;

		if ( $expected_hook !== $hook_suffix ) {
			return;
		}

		add_thickbox();

		$style      = 'assets/css/admin.css';
		$style_path = LGRE_PLUGIN_DIR . $style;
		if ( is_readable( $style_path ) ) {
			$style_mtime = filemtime( $style_path );
			wp_enqueue_style(
				'lgre-admin',
				LGRE_PLUGIN_URL . $style,
				array(),
				false === $style_mtime ? LGRE_VERSION : (string) $style_mtime
			);
		}

		$script      = 'assets/js/admin.js';
		$script_path = LGRE_PLUGIN_DIR . $script;
		if ( ! is_readable( $script_path ) ) {
			return;
		}
		$script_mtime = filemtime( $script_path );
		wp_enqueue_script(
			'lgre-admin',
			LGRE_PLUGIN_URL . $script,
			array( 'jquery', 'thickbox' ),
			false === $script_mtime ? LGRE_VERSION : (string) $script_mtime,
			true
		);

		$locale    = get_locale();
		$locale    = is_string( $locale ) ? $locale : '';
		$is_polish = ( 0 === strpos( $locale, 'pl' ) );

		$default_slug_prefix = $is_polish ? 'bezpieczne-logowanie-' : 'secure-login-';

		wp_localize_script(
			'lgre-admin',
			'lgreAdmin',
			array(
				'ajaxUrl'             => esc_url_raw( admin_url( 'admin-ajax.php' ) ),
				'nonce'               => wp_create_nonce( 'lgre_verify_recaptcha_admin' ),

				'loginProtectDefault' => array(
					'maxAttempts' => 5,
					'timeWindow'  => 15,
					'lockoutTime' => 30,
				),

				'advancedLogin'       => array(
					'defaultSlugPrefix'   => $default_slug_prefix,
					'defaultRedirectSlug' => '404',
					'validationRequired'  => __( 'Both fields are required when Advanced is enabled.', 'webart-login-shield-recaptcha' ),
					'copySuccess'         => __( 'Login URL copied to clipboard.', 'webart-login-shield-recaptcha' ),
					'copyError'           => __( 'Could not copy the login URL. Please copy it manually.', 'webart-login-shield-recaptcha' ),
				),

				'recaptchaVerify'     => array(
					'title'              => __( 'Verify reCAPTCHA', 'webart-login-shield-recaptcha' ),
					'verifying'          => __( 'Verifying…', 'webart-login-shield-recaptcha' ),
					'close'              => __( 'Close', 'webart-login-shield-recaptcha' ),
					'success'            => __( 'Verification succeeded.', 'webart-login-shield-recaptcha' ),
					'genericError'       => __( 'Verification failed. Please try again.', 'webart-login-shield-recaptcha' ),
					'configurationError' => __( 'Verification failed. Please check your keys, domain configuration, and try again.', 'webart-login-shield-recaptcha' ),
					'missingKeys'        => __( 'Please enter both Site Key and Secret Key.', 'webart-login-shield-recaptcha' ),
					'scriptBlocked'      => __( 'reCAPTCHA script could not be loaded. Please check ad blockers or Content Security Policy.', 'webart-login-shield-recaptcha' ),
					'ajaxConfigError'    => __( 'Verification is not available due to a configuration error.', 'webart-login-shield-recaptcha' ),
					'verifiedLabel'      => __( 'Verified', 'webart-login-shield-recaptcha' ),
					'notVerifiedLabel'   => __( 'Not verified', 'webart-login-shield-recaptcha' ),
				),
			)
		);
	}
}
add_action( 'admin_enqueue_scripts', 'lgre_admin_enqueue_assets' );
