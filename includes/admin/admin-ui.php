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

/**
 * Register top-level admin menu.
 *
 * @return void
 */
if ( ! function_exists( 'lgre_register_admin_menu' ) ) {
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

/**
 * Add settings link on the plugins list screen.
 *
 * @param array $links Plugin action links.
 * @return array
 */
if ( ! function_exists( 'lgre_plugin_action_links' ) ) {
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

/**
 * Find first readable asset among candidates.
 *
 * @param string[] $candidates Relative paths from plugin root.
 * @return array{rel:string,url:string,path:string}|null
 */
if ( ! function_exists( 'lgre_find_asset' ) ) {
	function lgre_find_asset( $candidates ) {
		if ( ! defined( 'LGRE_PLUGIN_DIR' ) || ! defined( 'LGRE_PLUGIN_URL' ) ) {
			return null;
		}

		$candidates = is_array( $candidates ) ? $candidates : array();

		foreach ( $candidates as $rel ) {
			$rel = is_string( $rel ) ? ltrim( $rel, "/\\" ) : '';
			if ( '' === $rel ) {
				continue;
			}

			$path = LGRE_PLUGIN_DIR . str_replace( array( '\\', '/' ), DIRECTORY_SEPARATOR, $rel );
			if ( is_readable( $path ) ) {
				return array(
					'rel'  => $rel,
					'url'  => LGRE_PLUGIN_URL . $rel,
					'path' => $path,
				);
			}
		}

		return null;
	}
}

/**
 * Enqueue admin assets for the plugin settings screen only.
 *
 * @param string $hook_suffix Current admin page hook.
 * @return void
 */
if ( ! function_exists( 'lgre_admin_enqueue_assets' ) ) {
	function lgre_admin_enqueue_assets( $hook_suffix ) {
		$hook_suffix   = is_string( $hook_suffix ) ? $hook_suffix : '';
		$expected_hook = 'toplevel_page_' . LGRE_SETTINGS_PAGE_SLUG;

		if ( $expected_hook !== $hook_suffix ) {
			return;
		}

		// Thickbox (tb_show/tb_remove).
		add_thickbox();

		$css = lgre_find_asset(
			array(
				'assets/css/admin.css',
				'assets/admin.css',
			)
		);

		$js = lgre_find_asset(
			array(
				'assets/js/admin.js',
				'assets/admin.js',
			)
		);

		$ver_fallback = defined( 'LGRE_VERSION' ) ? (string) LGRE_VERSION : '1.0.0';

		if ( $css ) {
			$css_ver = is_readable( $css['path'] ) ? (string) filemtime( $css['path'] ) : $ver_fallback;

			wp_enqueue_style(
				'lgre-admin',
				$css['url'],
				array(),
				$css_ver
			);
		}

		if ( $js ) {
			$js_ver = is_readable( $js['path'] ) ? (string) filemtime( $js['path'] ) : $ver_fallback;

			wp_enqueue_script(
				'lgre-admin',
				$js['url'],
				array( 'jquery', 'thickbox' ),
				$js_ver,
				true
			);
		} else {
			return;
		}

		$locale    = get_locale();
		$locale    = is_string( $locale ) ? $locale : '';
		$is_polish = ( 0 === strpos( $locale, 'pl' ) );

		$default_slug_prefix = $is_polish ? 'bezpieczne-logowanie-' : 'secure-login-';

		$site_key   = function_exists( 'lgre_get_site_key' ) ? lgre_get_site_key() : (string) get_option( LGRE_OPTION_SITE_KEY, '' );
		$secret_key = function_exists( 'lgre_get_secret_key' ) ? lgre_get_secret_key() : (string) get_option( LGRE_OPTION_SECRET_KEY, '' );

		$has_keys    = ( '' !== trim( (string) $site_key ) && '' !== trim( (string) $secret_key ) );
		$is_verified = ( '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' ) );

		// Keep nonce action in sync with admin.js (lgre_verify_recaptcha_admin).
		$verify_nonce = wp_create_nonce( 'lgre_verify_recaptcha_admin' );

		wp_localize_script(
			'lgre-admin',
			'lgreAdmin',
			array(
				'ajaxUrl'             => esc_url_raw( admin_url( 'admin-ajax.php' ) ),
				'nonce'               => $verify_nonce,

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
}
add_action( 'admin_enqueue_scripts', 'lgre_admin_enqueue_assets' );
