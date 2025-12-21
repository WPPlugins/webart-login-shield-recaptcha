<?php
/**
 * Advanced login URL handling for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * One-time migration/cleanup from legacy checkbox options to the single Advanced toggle.
 *
 * - If legacy options were enabled, turns Advanced ON to preserve behavior.
 * - Removes legacy *_ENABLED options so they do not linger in the database.
 *
 * @return void
 */
function lgre_maybe_migrate_advanced_settings_schema() {
	$migrated = get_option( 'lgre_adv_schema_migrated', '0' );
	if ( '1' === (string) $migrated ) {
		return;
	}

	$adv_enabled = get_option( LGRE_OPTION_ADVANCED_SECTION_ENABLED, '0' );

	// Legacy option names (kept as strings so the cleanup works even if constants were removed elsewhere).
	$legacy_login_enabled_key   = defined( 'LGRE_OPTION_ADV_LOGIN_URL_ENABLED' ) ? LGRE_OPTION_ADV_LOGIN_URL_ENABLED : 'lgre_adv_login_url_enabled';
	$legacy_protect_enabled_key = defined( 'LGRE_OPTION_ADV_PROTECT_DEFAULT_ENABLED' ) ? LGRE_OPTION_ADV_PROTECT_DEFAULT_ENABLED : 'lgre_adv_protect_default_enabled';

	if ( '1' !== (string) $adv_enabled ) {
		$legacy_login_enabled   = get_option( $legacy_login_enabled_key, '0' );
		$legacy_protect_enabled = get_option( $legacy_protect_enabled_key, '0' );

		$login_slug   = sanitize_title( (string) get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' ) );
		$protect_slug = sanitize_title( (string) get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' ) );

		// If legacy options were in use, enable Advanced to preserve behavior.
		if (
			( '1' === (string) $legacy_login_enabled || '1' === (string) $legacy_protect_enabled ) &&
			'' !== $login_slug &&
			'' !== $protect_slug
		) {
			update_option( LGRE_OPTION_ADVANCED_SECTION_ENABLED, '1' );
		}
	}

	// Cleanup legacy enabled flags (no longer used after UX simplification).
	delete_option( $legacy_login_enabled_key );
	delete_option( $legacy_protect_enabled_key );

	update_option( 'lgre_adv_schema_migrated', '1', false );
}
add_action( 'init', 'lgre_maybe_migrate_advanced_settings_schema', -1 );

/**
 * Check if Advanced section is enabled.
 *
 * @return bool
 */
function lgre_is_advanced_section_enabled() {
	$enabled = get_option( LGRE_OPTION_ADVANCED_SECTION_ENABLED, '0' );
	return ( '1' === (string) $enabled );
}

/**
 * Get sanitized custom login slug.
 *
 * @return string
 */
function lgre_get_advanced_login_slug() {
	$slug = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
	$slug = is_string( $slug ) ? $slug : '';
	$slug = sanitize_title( $slug );
	return $slug;
}

/**
 * Get sanitized protect-default slug.
 *
 * @return string
 */
function lgre_get_protect_default_slug() {
	$slug = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
	$slug = is_string( $slug ) ? $slug : '';
	$slug = sanitize_title( $slug );
	return $slug;
}

/**
 * Check if Advanced custom login is active.
 *
 * @return bool
 */
function lgre_is_advanced_login_active() {
	if ( ! lgre_is_advanced_section_enabled() ) {
		return false;
	}

	$login_slug   = lgre_get_advanced_login_slug();
	$protect_slug = lgre_get_protect_default_slug();

	// Both fields are required for Advanced to be considered active (prevents lockouts / misconfig).
	if ( '' === $login_slug || '' === $protect_slug ) {
		return false;
	}

	return true;
}

/**
 * Check if default login URL protection is active.
 *
 * @return bool
 */
function lgre_is_protect_default_login_active() {
	// Default endpoints are protected only when Advanced is active (custom login must exist).
	return lgre_is_advanced_login_active();
}

/**
 * Custom login base URL.
 *
 * @return string|false
 */
function lgre_get_advanced_login_base_url() {
	if ( ! lgre_is_advanced_login_active() ) {
		return false;
	}

	$slug = lgre_get_advanced_login_slug();
	if ( '' === $slug ) {
		return false;
	}

	return trailingslashit( home_url( '/' . ltrim( $slug, '/' ) ) );
}

/**
 * Get request path relative to home path.
 *
 * @return string
 */
function lgre_get_relative_request_path() {
	$uri_raw = filter_input( INPUT_SERVER, 'REQUEST_URI', FILTER_UNSAFE_RAW );
	$uri     = ( null !== $uri_raw && '' !== $uri_raw ) ? wp_unslash( (string) $uri_raw ) : '';

	$uri_parts = wp_parse_url( $uri );
	$path      = isset( $uri_parts['path'] ) ? trim( (string) $uri_parts['path'], '/' ) : '';

	$home_url       = home_url( '/' );
	$home_url_parts = wp_parse_url( $home_url );
	$home_path      = isset( $home_url_parts['path'] ) ? trim( (string) $home_url_parts['path'], '/' ) : '';

	if ( '' === $home_path ) {
		return $path;
	}

	if ( $path === $home_path ) {
		return '';
	}

	if ( 0 === strpos( $path, $home_path . '/' ) ) {
		return substr( $path, strlen( $home_path ) + 1 );
	}

	return $path;
}

/**
 * Test if relative path matches login slug (also last-segment match).
 *
 * @param string $relative_path Path.
 * @param string $slug          Slug.
 * @return bool
 */
function lgre_request_matches_login_slug( $relative_path, $slug ) {
	$relative_path = trim( (string) $relative_path, '/' );
	$slug          = trim( (string) $slug, '/' );

	if ( '' === $slug ) {
		return false;
	}

	if ( $relative_path === $slug ) {
		return true;
	}

	if ( preg_match( '~(^|/)' . preg_quote( $slug, '~' ) . '/?$~', $relative_path ) ) {
		return true;
	}

	return false;
}

function lgre_handle_advanced_login_routing() {

	if ( defined( 'WP_CLI' ) && WP_CLI ) {
		return;
	}
	if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
		return;
	}
	if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
		return;
	}
	if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
		return;
	}

	$relative_path = lgre_get_relative_request_path();

	if ( lgre_is_advanced_login_active() ) {
		$slug = lgre_get_advanced_login_slug();

		if ( lgre_request_matches_login_slug( $relative_path, $slug ) ) {

			if ( is_user_logged_in() ) {
				$action = '';
				if ( isset( $_REQUEST['action'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
					$action = sanitize_key( wp_unslash( $_REQUEST['action'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				}

				if ( '' === $action || 'login' === $action ) {
					wp_safe_redirect( admin_url(), 302 );
					exit;
				}
			}

			if ( defined( 'LGRE_SERVING_LOGIN_PROXY' ) && LGRE_SERVING_LOGIN_PROXY ) {
				return;
			}

			define( 'LGRE_SERVING_LOGIN_PROXY', true );

			global $pagenow, $user_login, $error;

			$pagenow = 'wp-login.php';

			if ( ! isset( $user_login ) ) {
				$user_login = '';
			}
			if ( ! isset( $error ) ) {
				$error = '';
			}

			$_SERVER['SCRIPT_NAME'] = '/wp-login.php'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated
			$_SERVER['PHP_SELF']    = '/wp-login.php'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated

			require ABSPATH . 'wp-login.php';
			exit;
		}
	}

	if ( lgre_is_protect_default_login_active() ) {

		$is_wp_login = ( 0 === strpos( $relative_path, 'wp-login.php' ) );
		$is_wp_admin = ( 'wp-admin' === $relative_path || 0 === strpos( $relative_path, 'wp-admin/' ) );

		if ( ! $is_wp_login && ! $is_wp_admin ) {
			return;
		}

		if ( is_user_logged_in() ) {
			return;
		}

		// Allow wp-login.php?action=logout to avoid logout loops.
		if ( $is_wp_login ) {
			$action = '';
			if ( isset( $_REQUEST['action'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				$action = sanitize_key( wp_unslash( $_REQUEST['action'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			}
			if ( 'logout' === $action ) {
				return;
			}
		}

		$slug = lgre_get_protect_default_slug();

		// Never allow redirect targets that equal wp-login.php / wp-admin.
		if ( '' !== $slug ) {
			$slug_normalized = trim( $slug, '/' );
			if ( 'wp-login.php' === $slug_normalized || 'wp-admin' === $slug_normalized ) {
				$slug = '';
			}
		}

		// "404" slug: redirect to /404/ to trigger the theme 404 template on a clean URL.
		if ( '404' === trim( (string) $slug, '/' ) ) {
			wp_safe_redirect( home_url( '/404/' ), 302 );
			exit;
		}

		if ( '' !== $slug ) {
			$target = trailingslashit( home_url( '/' . ltrim( $slug, '/' ) ) );
			wp_safe_redirect( $target, 302 );
			exit;
		}

		status_header( 404 );
		nocache_headers();

		global $wp_query;

		if ( isset( $wp_query ) && is_object( $wp_query ) ) {
			$wp_query->set_404();
		}

		$template_404 = get_404_template();

		if ( $template_404 ) {
			include $template_404;
			exit;
		}

		wp_die(
			esc_html__( 'Page not found.', 'webart-login-shield-recaptcha' ),
			'',
			array(
				'response' => 404,
			)
		);
	}
}
add_action( 'init', 'lgre_handle_advanced_login_routing', 0 );

/**
 * Filter login URL to use custom login slug.
 *
 * @param string $login_url     Default URL.
 * @param string $redirect      Redirect target.
 * @param bool   $force_reauth  Force reauth.
 * @return string
 */
function lgre_filter_login_url( $login_url, $redirect, $force_reauth ) {
	$base = lgre_get_advanced_login_base_url();

	if ( ! $base ) {
		return $login_url;
	}

	$url = $base;

	if ( ! empty( $redirect ) ) {
		$url = add_query_arg( 'redirect_to', wp_sanitize_redirect( $redirect ), $url );
	}

	if ( $force_reauth ) {
		$url = add_query_arg( 'reauth', '1', $url );
	}

	return $url;
}
add_filter( 'login_url', 'lgre_filter_login_url', 10, 3 );

/**
 * Filter lostpassword URL.
 *
 * @param string $lostpassword_url Default URL.
 * @param string $redirect         Redirect target.
 * @return string
 */
function lgre_filter_lostpassword_url( $lostpassword_url, $redirect ) {
	$base = lgre_get_advanced_login_base_url();

	if ( ! $base ) {
		return $lostpassword_url;
	}

	$args = array( 'action' => 'lostpassword' );

	if ( ! empty( $redirect ) ) {
		$args['redirect_to'] = wp_sanitize_redirect( $redirect );
	}

	return add_query_arg( $args, $base );
}
add_filter( 'lostpassword_url', 'lgre_filter_lostpassword_url', 10, 2 );

/**
 * Filter register URL.
 *
 * @param string $register_url Default URL.
 * @return string
 */
function lgre_filter_register_url( $register_url ) {
	$base = lgre_get_advanced_login_base_url();

	if ( ! $base ) {
		return $register_url;
	}

	return add_query_arg(
		array(
			'action' => 'register',
		),
		$base
	);
}
add_filter( 'register_url', 'lgre_filter_register_url', 10, 1 );

/**
 * Filter site_url() calls for wp-login.php to use the custom login slug.
 *
 * @param string $url     URL.
 * @param string $path    Path.
 * @param string $scheme  Scheme.
 * @param int    $blog_id Blog ID.
 * @return string
 */
function lgre_filter_site_url_for_login( $url, $path, $scheme, $blog_id ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
	$base = lgre_get_advanced_login_base_url();

	if ( ! $base ) {
		return $url;
	}

	$path_norm = ltrim( (string) $path, '/' );

	if ( 'wp-login.php' !== $path_norm ) {
		return $url;
	}

	$parts = wp_parse_url( $url );
	if ( ! empty( $parts['query'] ) ) {
		$query_args = array();
		parse_str( $parts['query'], $query_args );
		if ( is_array( $query_args ) && ! empty( $query_args ) ) {
			$base = add_query_arg( $query_args, $base );
		}
	}

	return $base;
}
add_filter( 'site_url', 'lgre_filter_site_url_for_login', 10, 4 );

/**
 * Redirect already logged-in users away from the core wp-login.php screen.
 *
 * @return void
 */
function lgre_redirect_logged_in_from_login_screen() {
	if ( ! is_user_logged_in() ) {
		return;
	}

	$action = '';
	if ( isset( $_REQUEST['action'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$action = sanitize_key( wp_unslash( $_REQUEST['action'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
	}

	if ( '' === $action || 'login' === $action ) {
		wp_safe_redirect( admin_url(), 302 );
		exit;
	}
}
add_action( 'login_init', 'lgre_redirect_logged_in_from_login_screen' );
