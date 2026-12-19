<?php
/**
 * Loads browser assets and handles Elementor and WordPress form integrations.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_is_elementor_login_frontend_ajax_enabled' ) ) {
	/**
	 * Checks whether Elementor login submissions need Login Shield's AJAX endpoint.
	 *
	 * @return bool Whether the Elementor AJAX integration is enabled.
	 */
	function lgre_is_elementor_login_frontend_ajax_enabled() {
		if ( is_user_logged_in() ) {
			return false;
		}

		// The AJAX login exists only for the Elementor Pro login widget.
		// Without Elementor Pro it would be an extra login entry point.
		if ( ! defined( 'ELEMENTOR_PRO_VERSION' ) && ! class_exists( '\ElementorPro\Plugin' ) ) {
			return false;
		}

		$recaptcha_enabled     = '1' === (string) get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' )
			&& lgre_is_recaptcha_enabled()
			&& '' !== lgre_get_active_recaptcha_site_key();
		$login_protect_enabled = function_exists( 'lgre_login_protect_is_effectively_enabled' )
			&& lgre_login_protect_is_effectively_enabled();

		return $recaptcha_enabled || $login_protect_enabled;
	}
}

/**
 * Loads the script that obtains the current visitor's reCAPTCHA policy.
 */
function lgre_enqueue_recaptcha_ip_policy() {
	$handle = 'lgre-recaptcha-ip-policy';
	if ( wp_script_is( $handle, 'enqueued' ) ) {
		return;
	}

	$path    = LGRE_PLUGIN_DIR . 'assets/js/recaptcha-ip-policy.js';
	$version = is_file( $path ) ? LGRE_VERSION . '.' . (string) filemtime( $path ) : LGRE_VERSION;
	wp_enqueue_script( $handle, LGRE_PLUGIN_URL . 'assets/js/recaptcha-ip-policy.js', array(), $version, true );
	wp_add_inline_script(
		$handle,
		'window.LGRERecaptchaIPPolicyConfig = ' . wp_json_encode(
			array(
				'ajaxUrl'      => admin_url( 'admin-ajax.php' ),
				'formsEnabled' => '1' === (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' ),
				'loginEnabled' => '1' === (string) get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' ),
			) + lgre_get_static_recaptcha_ip_policy()
		) . ';',
		'before'
	);
}

/**
 * Returns the visitor-independent reCAPTCHA policy when no IP is exempt.
 *
 * With an empty exemption list the answer is the same for every visitor,
 * so it is safe in cached HTML and saves the policy request.
 *
 * @return array Empty when the policy depends on the visitor's address.
 */
function lgre_get_static_recaptcha_ip_policy() {
	if ( ! empty( lgre_get_recaptcha_whitelisted_ips() ) ) {
		return array();
	}

	return array(
		'whitelistEmpty' => true,
		'required'       => lgre_is_recaptcha_enabled() && '' !== lgre_get_active_recaptcha_site_key(),
	);
}

/**
 * Returns the reCAPTCHA requirement for the current visitor in an uncached response.
 */
function lgre_ajax_recaptcha_ip_policy() {
	nocache_headers();
	$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
	if ( ! wp_doing_ajax() || 'POST' !== $method ) {
		wp_send_json_error( array(), 405 );
		return; // @phpstan-ignore deadCode.unreachable (A custom wp_die handler can return without terminating the request.)
	}

	// Read-only, visitor-specific result; no nonce is required (or safe to cache in HTML).
	$required = lgre_is_recaptcha_enabled()
		&& '' !== lgre_get_active_recaptcha_site_key()
		&& ! lgre_is_recaptcha_ip_whitelisted( lgre_get_client_ip() );
	wp_send_json_success( array( 'required' => $required ) );
}
add_action( 'wp_ajax_lgre_recaptcha_ip_policy', 'lgre_ajax_recaptcha_ip_policy' );
add_action( 'wp_ajax_nopriv_lgre_recaptcha_ip_policy', 'lgre_ajax_recaptcha_ip_policy' );

/**
 * Loads the styles for the v2 CAPTCHA widgets.
 */
function lgre_enqueue_recaptcha_v2_styles() {
	if ( ! lgre_is_recaptcha_v2() || ! lgre_is_recaptcha_enabled() || '' === lgre_get_site_key() ) {
		return;
	}

	$path    = LGRE_PLUGIN_DIR . 'assets/css/recaptcha-v2.css';
	$version = is_file( $path ) ? LGRE_VERSION . '.' . (string) filemtime( $path ) : LGRE_VERSION;

	wp_enqueue_style( 'lgre-recaptcha-v2', LGRE_PLUGIN_URL . 'assets/css/recaptcha-v2.css', array(), $version );
}
add_action( 'wp_enqueue_scripts', 'lgre_enqueue_recaptcha_v2_styles', 19 );
add_action( 'login_enqueue_scripts', 'lgre_enqueue_recaptcha_v2_styles', 9 );

/**
 * Loads assets for the Elementor login protection features enabled on the site.
 */
function lgre_enqueue_elementor_login_assets() {
	$logout_redirect = lgre_get_logout_redirect_url();
	$logout_enabled  = is_user_logged_in()
		&& '1' === (string) get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' )
		&& '' !== $logout_redirect;

	if ( $logout_enabled ) {
		wp_enqueue_script(
			'lgre-frontend-logout',
			LGRE_PLUGIN_URL . 'assets/js/frontend-logout.js',
			array(),
			LGRE_VERSION,
			true
		);

		wp_localize_script(
			'lgre-frontend-logout',
			'LGRElementorLogoutRedirect',
			array(
				'logoutRedirect' => esc_url_raw( $logout_redirect ),
			)
		);

		return;
	}

	if ( ! lgre_is_elementor_login_frontend_ajax_enabled() ) {
		return;
	}

	$login_style_path    = LGRE_PLUGIN_DIR . 'assets/css/frontend-login.css';
	$login_style_version = is_file( $login_style_path ) ? LGRE_VERSION . '.' . (string) filemtime( $login_style_path ) : LGRE_VERSION;

	$elementor_recaptcha_enabled = '1' === (string) get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' )
		&& lgre_is_recaptcha_enabled()
		&& '' !== lgre_get_active_recaptcha_site_key();

	if ( $elementor_recaptcha_enabled ) {
		lgre_enqueue_recaptcha_ip_policy();
	}

	$auth_config = array(
		'ajaxUrl'             => admin_url( 'admin-ajax.php' ),
		'ajaxAction'          => 'lgre_elementor_login',
		'lockoutStatusAction' => 'lgre_elementor_login_lockout_status',
		'loginErrorMessage'   => __( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
		'networkErrorMessage' => __( 'Could not contact the login server. Please try again.', 'webart-login-shield-recaptcha' ),
		'lockoutLabel'        => __( 'Try again in:', 'webart-login-shield-recaptcha' ),
		'lockoutMessage'      => __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' ),
		'loginProtectEnabled' => function_exists( 'lgre_login_protect_is_effectively_enabled' ) && lgre_login_protect_is_effectively_enabled() ? '1' : '0',
	);

	if ( $elementor_recaptcha_enabled && lgre_is_recaptcha_v3() ) {
		$site_key         = lgre_get_recaptcha_v3_site_key();
		$login_v3_path    = LGRE_PLUGIN_DIR . 'assets/js/frontend-login-v3.js';
		$login_v3_version = is_file( $login_v3_path ) ? LGRE_VERSION . '.' . (string) filemtime( $login_v3_path ) : LGRE_VERSION;

		wp_enqueue_script(
			'lgre-frontend-login-v3',
			LGRE_PLUGIN_URL . 'assets/js/frontend-login-v3.js',
			array( 'lgre-recaptcha-ip-policy' ),
			$login_v3_version,
			true
		);

		wp_localize_script(
			'lgre-frontend-login-v3',
			'LGRElementorRecaptchaV3',
			array(
				'siteKey'        => sanitize_text_field( $site_key ),
				'action'         => 'wp_login',
				'logoutRedirect' => esc_url_raw( lgre_get_logout_redirect_url() ),
				'errorMessage'   => __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
			) + $auth_config
		);

		wp_enqueue_style(
			'lgre-frontend-login',
			LGRE_PLUGIN_URL . 'assets/css/frontend-login.css',
			array(),
			$login_style_version
		);

		return;
	}

	$site_key             = $elementor_recaptcha_enabled ? lgre_get_site_key() : '';
	$login_script_path    = LGRE_PLUGIN_DIR . 'assets/js/frontend-login.js';
	$login_script_version = is_file( $login_script_path ) ? LGRE_VERSION . '.' . (string) filemtime( $login_script_path ) : LGRE_VERSION;

	wp_enqueue_script(
		'lgre-frontend-login',
		LGRE_PLUGIN_URL . 'assets/js/frontend-login.js',
		$elementor_recaptcha_enabled ? array( 'lgre-recaptcha-ip-policy' ) : array(),
		$login_script_version,
		true
	);

	$alignment = sanitize_key( (string) get_option( 'lgre_elementor_login_align', 'left' ) );
	if ( ! in_array( $alignment, array( 'left', 'center', 'right' ), true ) ) {
		$alignment = 'left';
	}

	wp_localize_script(
		'lgre-frontend-login',
		'LGRElementorRecaptcha',
		array(
			'siteKey'        => sanitize_text_field( $site_key ),
			'logoutRedirect' => esc_url_raw( lgre_get_logout_redirect_url() ),
			'alignment'      => $alignment,
			'missingMessage' => __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' ),
		) + $auth_config
	);

	wp_enqueue_style(
		'lgre-frontend-login',
		LGRE_PLUGIN_URL . 'assets/css/frontend-login.css',
		array(),
		$login_style_version
	);
}
add_action( 'wp_enqueue_scripts', 'lgre_enqueue_elementor_login_assets', 20 ); // Priority 20 to let Elementor go first.

/**
 * Loads the reCAPTCHA integration for Elementor Classic forms.
 */
function lgre_enqueue_elementor_forms_assets() {

	if ( '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' ) ) {
		return;
	}

	if ( ! lgre_is_recaptcha_enabled() ) {
		return;
	}

	lgre_enqueue_recaptcha_ip_policy();
	$deps = array( 'lgre-recaptcha-ip-policy' );

	if ( lgre_is_recaptcha_v3() ) {
		$site_key = lgre_get_recaptcha_v3_site_key();
		if ( '' === $site_key ) {
			return;
		}

		$forms_v3_path    = LGRE_PLUGIN_DIR . 'assets/js/frontend-forms-v3.js';
		$forms_v3_version = is_file( $forms_v3_path ) ? LGRE_VERSION . '.' . (string) filemtime( $forms_v3_path ) : LGRE_VERSION;

		wp_enqueue_script(
			'lgre-frontend-forms-v3',
			LGRE_PLUGIN_URL . 'assets/js/frontend-forms-v3.js',
			$deps,
			$forms_v3_version,
			true
		);

		wp_localize_script(
			'lgre-frontend-forms-v3',
			'LGRElementorFormsRecaptchaV3',
			array(
				'siteKey' => sanitize_text_field( $site_key ),
				'action'  => 'elementor_form',
			)
		);

		return;
	}

	$site_key = lgre_get_site_key();
	if ( '' === $site_key ) {
		return;
	}

	$forms_script_path    = LGRE_PLUGIN_DIR . 'assets/js/frontend-forms.js';
	$forms_script_version = is_file( $forms_script_path ) ? LGRE_VERSION . '.' . (string) filemtime( $forms_script_path ) : LGRE_VERSION;

	wp_enqueue_script(
		'lgre-frontend-forms',
		LGRE_PLUGIN_URL . 'assets/js/frontend-forms.js',
		$deps,
		$forms_script_version,
		true
	);

	$alignment = sanitize_key( (string) get_option( 'lgre_elementor_forms_align', 'left' ) );
	if ( ! in_array( $alignment, array( 'left', 'center', 'right' ), true ) ) {
		$alignment = 'left';
	}

	wp_localize_script(
		'lgre-frontend-forms',
		'LGRElementorFormsRecaptcha',
		array(
			'siteKey'   => sanitize_text_field( $site_key ),
			'alignment' => $alignment,
		)
	);
}
add_action( 'wp_enqueue_scripts', 'lgre_enqueue_elementor_forms_assets', 20 );

/**
 * Loads reCAPTCHA assets for the WordPress login screen.
 */
function lgre_enqueue_wp_login_assets() {

	if ( ! lgre_is_recaptcha_enabled() ) {
		return;
	}

	$site_key = lgre_get_active_recaptcha_site_key();
	if ( '' === $site_key ) {
		return;
	}

	$ip = lgre_get_client_ip();
	if ( lgre_is_recaptcha_ip_whitelisted( $ip ) ) {
		return;
	}

	if ( lgre_is_recaptcha_v3() ) {
		wp_enqueue_script(
			'lgre-google-recaptcha-login-v3',
			esc_url_raw( add_query_arg( 'render', rawurlencode( $site_key ), 'https://www.google.com/recaptcha/api.js' ) ),
			array(),
			LGRE_VERSION,
			true
		);

		$wp_login_v3_path    = LGRE_PLUGIN_DIR . 'assets/js/wp-login-v3.js';
		$wp_login_v3_version = is_file( $wp_login_v3_path ) ? LGRE_VERSION . '.' . (string) filemtime( $wp_login_v3_path ) : LGRE_VERSION;

		wp_enqueue_script(
			'lgre-wp-login-v3',
			LGRE_PLUGIN_URL . 'assets/js/wp-login-v3.js',
			array( 'lgre-google-recaptcha-login-v3' ),
			$wp_login_v3_version,
			true
		);

		wp_localize_script(
			'lgre-wp-login-v3',
			'LGREWpLoginRecaptchaV3',
			array(
				'siteKey' => sanitize_text_field( $site_key ),
				'action'  => 'wp_login',
			)
		);
	} else {
		wp_enqueue_script(
			'lgre-google-recaptcha-login',
			'https://www.google.com/recaptcha/api.js?render=explicit',
			array(),
			LGRE_VERSION,
			true
		);

		wp_enqueue_script(
			'lgre-wp-login',
			LGRE_PLUGIN_URL . 'assets/js/wp-login.js',
			array( 'lgre-google-recaptcha-login' ),
			LGRE_VERSION,
			true
		);

		wp_localize_script(
			'lgre-wp-login',
			'LGREWpLoginRecaptcha',
			array(
				'siteKey' => sanitize_text_field( $site_key ),
			)
		);
	}

	$login_style_path    = LGRE_PLUGIN_DIR . 'assets/css/wp-login.css';
	$login_style_version = is_file( $login_style_path ) ? LGRE_VERSION . '.' . (string) filemtime( $login_style_path ) : LGRE_VERSION;

	wp_enqueue_style(
		'lgre-wp-login',
		LGRE_PLUGIN_URL . 'assets/css/wp-login.css',
		array(),
		$login_style_version
	);
}
add_action( 'login_enqueue_scripts', 'lgre_enqueue_wp_login_assets' );

/**
 * Adds the reCAPTCHA field to a protected frontend WordPress login form.
 *
 * @param string $content Existing WordPress login form markup.
 * @return string Login form markup.
 */
function lgre_add_wp_login_form_recaptcha( $content ) {
	if ( is_admin() || ! lgre_is_recaptcha_enabled() ) {
		return $content;
	}

	$site_key = lgre_get_active_recaptcha_site_key();
	if ( '' === $site_key ) {
		return $content;
	}

	$is_v3                = lgre_is_recaptcha_v3();
	static $assets_loaded = false;
	if ( ! $assets_loaded ) {
		$api_url = $is_v3
			? add_query_arg( 'render', rawurlencode( $site_key ), 'https://www.google.com/recaptcha/api.js' )
			: 'https://www.google.com/recaptcha/api.js?render=explicit';

		wp_enqueue_script(
			'lgre-google-recaptcha-native-login',
			esc_url_raw( $api_url ),
			array(),
			LGRE_VERSION,
			true
		);
		lgre_enqueue_recaptcha_ip_policy();

		wp_enqueue_script(
			'lgre-native-login',
			LGRE_PLUGIN_URL . 'assets/js/wp-login-frontend.js',
			array( 'lgre-recaptcha-ip-policy', 'lgre-google-recaptcha-native-login' ),
			LGRE_VERSION,
			true
		);
		wp_localize_script(
			'lgre-native-login',
			'LGRENativeLoginRecaptcha',
			array(
				'siteKey'        => $site_key,
				'type'           => $is_v3 ? 'v3' : 'v2',
				'action'         => 'wp_login',
				'missingMessage' => __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' ),
				'errorMessage'   => __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
			)
		);
		$assets_loaded = true;
	}

	$widget = $is_v3 ? '' : '<div class="lgre-v2-widget lgre-align-left" data-lgre-native-login-widget="1"></div>';

	return $content
		. '<div class="lgre-native-login-recaptcha" data-lgre-native-login="1"' . ( $is_v3 ? '' : ' hidden' ) . '>'
		. $widget
		. '<input type="hidden" name="lgre_recaptcha_status" value="">'
		. '</div>';
}
add_filter( 'login_form_middle', 'lgre_add_wp_login_form_recaptcha' );

if ( ! function_exists( 'lgre_get_login_protect_lockout_data_for_ip' ) ) {
	/**
	 * Builds the public lockout timing data for an address.
	 *
	 * @param string $ip Client IP address.
	 * @return array Lockout timing or an empty array when the IP is not locked.
	 */
	function lgre_get_login_protect_lockout_data_for_ip( $ip ) {
		if ( ! function_exists( 'lgre_login_protect_is_effectively_enabled' ) || ! lgre_login_protect_is_effectively_enabled() ) {
			return array();
		}

		$ip = lgre_normalize_login_protect_ip( $ip );
		if ( '' === $ip ) {
			return array();
		}

		if ( function_exists( 'lgre_is_ip_whitelisted_for_login_protect' ) && lgre_is_ip_whitelisted_for_login_protect( $ip ) ) {
			return array();
		}

		if ( ! function_exists( 'lgre_get_raw_login_protect_state' ) || ! function_exists( 'lgre_is_ip_currently_locked' ) ) {
			return array();
		}

		$state = lgre_prune_login_protect_state( lgre_get_raw_login_protect_state() );

		if ( ! lgre_is_ip_currently_locked( $ip, $state ) ) {
			return array();
		}

		$lockout_until = ( isset( $state[ $ip ] ) && is_array( $state[ $ip ] ) && isset( $state[ $ip ]['lockout_until'] ) ) ? (int) $state[ $ip ]['lockout_until'] : 0;
		$server_now    = (int) time();

		if ( $lockout_until <= $server_now ) {
			return array();
		}

		$remaining_seconds = max( 0, (int) ( $lockout_until - $server_now ) );

		return array(
			'lockout_until'     => $lockout_until,
			'server_now'        => $server_now,
			'remaining_seconds' => (int) $remaining_seconds,
		);
	}
}

if ( ! function_exists( 'lgre_get_login_protect_lockout_data_for_current_ip' ) ) {
	/**
	 * Builds the public lockout timing data for the caller.
	 *
	 * @return array Lockout timing or an empty array when the caller is not locked.
	 */
	function lgre_get_login_protect_lockout_data_for_current_ip() {
		$action = '';
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['action'] ) ) {
			$action = sanitize_key( wp_unslash( $_GET['action'] ) );
			if ( strlen( $action ) > 40 ) {
				$action = substr( $action, 0, 40 );
			}
		}
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		if ( '' !== $action && in_array( $action, array( 'lostpassword', 'retrievepassword', 'resetpass', 'rp', 'register' ), true ) ) {
			return array();
		}

		if ( ! function_exists( 'lgre_get_client_ip' ) ) {
			return array();
		}

		return lgre_get_login_protect_lockout_data_for_ip( lgre_get_client_ip() );
	}
}

/**
 * Loads the login lockout countdown script when the current request needs it.
 */
function lgre_enqueue_login_protect_lockout_assets() {
	$lockout = lgre_get_login_protect_lockout_data_for_current_ip();
	if ( empty( $lockout ) ) {
		return;
	}

	if ( ! wp_script_is( 'lgre-wp-login', 'enqueued' ) ) {
		wp_enqueue_script(
			'lgre-wp-login',
			LGRE_PLUGIN_URL . 'assets/js/wp-login.js',
			array(),
			LGRE_VERSION,
			true
		);
	}

	wp_localize_script(
		'lgre-wp-login',
		'LGRELoginProtectLockout',
		array(
			'lockoutUntil' => (int) $lockout['lockout_until'],
			'serverNow'    => (int) $lockout['server_now'],
			'label'        => __( 'Try again in:', 'webart-login-shield-recaptcha' ),
		)
	);

	if ( ! wp_style_is( 'lgre-wp-login', 'enqueued' ) ) {
		wp_enqueue_style(
			'lgre-wp-login',
			LGRE_PLUGIN_URL . 'assets/css/wp-login.css',
			array(),
			LGRE_VERSION
		);
	}
}
add_action( 'login_enqueue_scripts', 'lgre_enqueue_login_protect_lockout_assets', 11 );

/**
 * Adds the current lockout information to the WordPress login message.
 *
 * @param string $message Existing markup from the login screen.
 * @return string Login message markup.
 */
function lgre_login_protect_lockout_login_message( $message ) {
	$lockout = lgre_get_login_protect_lockout_data_for_current_ip();
	if ( empty( $lockout ) ) {
		return $message;
	}

	$remaining = isset( $lockout['remaining_seconds'] ) ? absint( $lockout['remaining_seconds'] ) : 0;
	$minutes   = (int) floor( $remaining / 60 );
	$seconds   = (int) ( $remaining % 60 );
	$mmss      = sprintf( '%02d:%02d', $minutes, $seconds );

	$label = __( 'Try again in:', 'webart-login-shield-recaptcha' );

	$message .= '<div class="message lgre-login-protect-lockout-message"><p>' . esc_html( $label ) . ' <strong><span id="lgre-login-protect-countdown" data-lockout-until="' . esc_attr( (string) (int) $lockout['lockout_until'] ) . '" data-server-now="' . esc_attr( (string) (int) $lockout['server_now'] ) . '" data-remaining-seconds="' . esc_attr( (string) $remaining ) . '">' . esc_html( $mmss ) . '</span></strong></p></div>';

	return $message;
}
add_filter( 'login_message', 'lgre_login_protect_lockout_login_message', 20, 1 );

if ( ! function_exists( 'lgre_elementor_login_error_html' ) ) {
	/**
	 * Formats authentication errors for display in the Elementor login widget.
	 *
	 * @param WP_Error $error Authentication failure or Login Protect refusal.
	 * @return string Escaped login error markup.
	 */
	function lgre_elementor_login_error_html( WP_Error $error ) {
		$messages = $error->get_error_messages();

		if ( empty( $messages ) ) {
			$messages = array( __( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ) );
		}

		$allowed_html = array(
			'a'      => array(
				'href'  => true,
				'title' => true,
				'rel'   => true,
			),
			'br'     => array(),
			'em'     => array(),
			'strong' => array(),
		);

		$html = '';

		foreach ( $messages as $message ) {
			$message = is_string( $message ) ? $message : '';
			if ( '' === trim( wp_strip_all_tags( $message ) ) ) {
				continue;
			}

			$html .= '<div>' . wp_kses( $message, $allowed_html ) . '</div>';
		}

		if ( '' === $html ) {
			$html = '<div>' . esc_html__( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ) . '</div>';
		}

		return $html;
	}
}

if ( ! function_exists( 'lgre_get_elementor_login_redirect_url' ) ) {
	/**
	 * Resolves the post-login destination for an Elementor login.
	 *
	 * @param WP_User $user Authenticated user.
	 * @return string Redirect URL for the authenticated user.
	 */
	function lgre_get_elementor_login_redirect_url( WP_User $user ) {
		// phpcs:disable WordPress.Security.NonceVerification.Missing,WordPress.Security.NonceVerification.Recommended
		$requested_redirect_to = ( isset( $_POST['redirect_to'] ) && is_string( $_POST['redirect_to'] ) )
			? esc_url_raw( wp_unslash( $_POST['redirect_to'] ) )
			: '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing,WordPress.Security.NonceVerification.Recommended
		$redirect_to = '' !== $requested_redirect_to ? $requested_redirect_to : admin_url();

		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- This intentionally mirrors the WordPress core login_redirect filter.
		$redirect_to = apply_filters( 'login_redirect', $redirect_to, $requested_redirect_to, $user );
		$redirect_to = wp_validate_redirect( $redirect_to, admin_url() );

		return $redirect_to;
	}
}

/**
 * Reads the session cookie used for guest Elementor login requests.
 *
 * @return string Session identifier or an empty string.
 */
function lgre_get_elementor_login_guest_session() {
	$name = 'lgre_elementor_guest_' . COOKIEHASH;
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- The validated cookie is used to scope the login nonce.
	$value = isset( $_COOKIE[ $name ] ) && is_string( $_COOKIE[ $name ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) ) : '';
	return preg_match( '/\A[a-f0-9]{64}\z/', $value ) ? $value : '';
}

/**
 * Returns the authenticated state or issues a session-specific nonce for the Elementor login widget.
 */
function lgre_ajax_elementor_login_session() {
	nocache_headers();
	header( 'Cache-Control: no-store, private' );

	$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
	if ( ! wp_doing_ajax() || 'POST' !== $method ) {
		wp_send_json_error( array(), 405 );
	}

	if ( ! lgre_elementor_login_origin_is_allowed() ) {
		wp_send_json_error( array(), 403 );
	}

	if ( is_user_logged_in() ) {
		wp_send_json_success( array( 'authenticated' => true ) );
	}

	if ( ! lgre_is_elementor_login_frontend_ajax_enabled() ) {
		wp_send_json_error( array(), 403 );
	}

	$session = lgre_get_elementor_login_guest_session();
	if ( '' === $session ) {
		$path = wp_parse_url( admin_url( 'admin-ajax.php' ), PHP_URL_PATH );
		if ( ! is_string( $path ) || '' === $path ) {
			wp_send_json_error( array(), 503 );
		}

		$session = bin2hex( random_bytes( 32 ) );
		$sent    = setcookie(
			'lgre_elementor_guest_' . COOKIEHASH,
			$session,
			array(
				'path'     => $path,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Strict',
			)
		);
		if ( ! $sent ) {
			wp_send_json_error( array(), 503 );
		}
	}

	$response = array( 'nonce' => wp_create_nonce( 'lgre_elementor_login:' . $session ) );
	$ip       = function_exists( 'lgre_get_client_ip' ) ? lgre_get_client_ip() : '';
	$lockout  = function_exists( 'lgre_get_login_protect_lockout_data_for_ip' ) ? lgre_get_login_protect_lockout_data_for_ip( $ip ) : array();

	if ( ! empty( $lockout ) ) {
		$lockout_message = lgre_get_login_protect_message();
		if ( '' === trim( (string) $lockout_message ) ) {
			$lockout_message = __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
		}

		$response['lockout']     = array(
			'lockoutUntil'     => (int) $lockout['lockout_until'],
			'serverNow'        => (int) $lockout['server_now'],
			'remainingSeconds' => (int) $lockout['remaining_seconds'],
		);
		$response['lockoutHtml'] = lgre_elementor_login_error_html( new WP_Error( 'lgre_ip_locked', $lockout_message ) );
	}

	wp_send_json_success( $response );
}
add_action( 'wp_ajax_nopriv_lgre_elementor_login_session', 'lgre_ajax_elementor_login_session' );
add_action( 'wp_ajax_lgre_elementor_login_session', 'lgre_ajax_elementor_login_session' );

/**
 * Checks the request origin against the site origin for Elementor login AJAX.
 *
 * @return bool Whether the request origin is accepted.
 */
function lgre_elementor_login_origin_is_allowed() {
	$fetch_site = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? sanitize_key( wp_unslash( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) : '';
	if ( '' !== $fetch_site && 'same-origin' !== $fetch_site ) {
		return false;
	}

	if ( ! isset( $_SERVER['HTTP_ORIGIN'] ) ) {
		return true;
	}

	$origin = sanitize_text_field( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) );
	$ajax   = wp_parse_url( admin_url( 'admin-ajax.php' ) );
	if ( empty( $ajax['scheme'] ) || empty( $ajax['host'] ) ) {
		return false;
	}

	$scheme   = strtolower( $ajax['scheme'] );
	$expected = $scheme . '://' . strtolower( $ajax['host'] );
	if ( isset( $ajax['port'] ) && ( 'https' === $scheme ? 443 : 80 ) !== $ajax['port'] ) {
		$expected .= ':' . $ajax['port'];
	}

	return $origin === $expected;
}

if ( ! function_exists( 'lgre_ajax_elementor_login' ) ) {
	/**
	 * Processes an Elementor login attempt and sends the authentication result as JSON.
	 */
	function lgre_ajax_elementor_login() {
		if ( ! wp_doing_ajax() ) {
			wp_send_json_error(
				array(
					'html'    => '<div>' . esc_html__( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ) . '</div>',
					'message' => __( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
				),
				400
			);
		}

		$session = lgre_get_elementor_login_guest_session();
		if ( '' === $session || ! check_ajax_referer( 'lgre_elementor_login:' . $session, 'nonce', false ) ) {
			wp_send_json_error(
				array(
					'html'    => '<div>' . esc_html__( 'Session expired. Please reload the page and try again.', 'webart-login-shield-recaptcha' ) . '</div>',
					'message' => __( 'Session expired. Please reload the page and try again.', 'webart-login-shield-recaptcha' ),
				),
				403
			);
		}

		$method = '';
		if ( isset( $_SERVER['REQUEST_METHOD'] ) ) {
			$method = strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
		}

		if ( 'POST' !== $method ) {
			wp_send_json_error(
				array(
					'html'    => '<div>' . esc_html__( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ) . '</div>',
					'message' => __( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
				),
				405
			);
		}

		if ( ! lgre_elementor_login_origin_is_allowed() || ! lgre_is_elementor_login_frontend_ajax_enabled() ) {
			wp_send_json_error(
				array(
					'html'    => '<div>' . esc_html__( 'Access denied', 'webart-login-shield-recaptcha' ) . '</div>',
					'message' => __( 'Access denied', 'webart-login-shield-recaptcha' ),
				),
				403
			);
		}

		if ( ! defined( 'LGRE_ELEMENTOR_LOGIN_AJAX' ) ) {
			define( 'LGRE_ELEMENTOR_LOGIN_AJAX', true );
		}
		if ( ! defined( 'LGRE_SERVING_LOGIN_PROXY' ) ) {
			define( 'LGRE_SERVING_LOGIN_PROXY', true );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- The AJAX login handler verifies the request nonce before reading credentials.
		$username = isset( $_POST['log'] ) ? sanitize_text_field( wp_unslash( $_POST['log'] ) ) : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Preserve the password for native WordPress authentication.
		$password = isset( $_POST['pwd'] ) ? wp_unslash( $_POST['pwd'] ) : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- The AJAX login handler verifies the request nonce before reading this flag.
		$remember_raw = isset( $_POST['rememberme'] ) ? sanitize_text_field( wp_unslash( $_POST['rememberme'] ) ) : '';

		$password = is_string( $password ) ? $password : '';
		$remember = '' !== $remember_raw && '0' !== $remember_raw && 'false' !== strtolower( $remember_raw );

		$username = substr( $username, 0, 100 );

		$_POST['log'] = $username;
		$_POST['pwd'] = $password;

		$user = wp_signon(
			array(
				'user_login'    => $username,
				'user_password' => $password,
				'remember'      => (bool) $remember,
			),
			is_ssl()
		);

		$ip      = function_exists( 'lgre_get_client_ip' ) ? lgre_get_client_ip() : '';
		$lockout = function_exists( 'lgre_get_login_protect_lockout_data_for_ip' ) ? lgre_get_login_protect_lockout_data_for_ip( $ip ) : array();

		if ( is_wp_error( $user ) ) {
			$html     = lgre_elementor_login_error_html( $user );
			$response = array(
				'html'    => $html,
				'message' => wp_strip_all_tags( $html ),
				'locked'  => ! empty( $lockout ),
			);

			if ( ! empty( $lockout ) ) {
				$remaining_seconds = isset( $lockout['remaining_seconds'] ) ? absint( $lockout['remaining_seconds'] ) : max( 0, (int) $lockout['lockout_until'] - (int) $lockout['server_now'] );
				$minutes           = (int) floor( $remaining_seconds / 60 );
				$seconds           = (int) ( $remaining_seconds % 60 );
				$mmss              = sprintf( '%02d:%02d', $minutes, $seconds );
				$lockout_label     = __( 'Try again in:', 'webart-login-shield-recaptcha' );

				$html .= '<div class="lgre-login-lockout-line">' . esc_html( $lockout_label ) . ' <strong><span class="lgre-login-lockout-countdown" data-lockout-until="' . esc_attr( (string) (int) $lockout['lockout_until'] ) . '" data-server-now="' . esc_attr( (string) (int) $lockout['server_now'] ) . '" data-remaining-seconds="' . esc_attr( (string) $remaining_seconds ) . '">' . esc_html( $mmss ) . '</span></strong></div>';

				$response['html']         = $html;
				$response['lockout']      = array(
					'lockoutUntil'     => (int) $lockout['lockout_until'],
					'serverNow'        => (int) $lockout['server_now'],
					'remainingSeconds' => (int) $remaining_seconds,
				);
				$response['lockoutLabel'] = $lockout_label;
			}

			wp_send_json_error( $response, ! empty( $lockout ) ? 429 : 200 );
		}

		wp_send_json_success(
			array(
				'redirect' => esc_url_raw( lgre_get_elementor_login_redirect_url( $user ) ),
			)
		);
	}
}
add_action( 'wp_ajax_nopriv_lgre_elementor_login', 'lgre_ajax_elementor_login' );
add_action( 'wp_ajax_lgre_elementor_login', 'lgre_ajax_elementor_login' );

if ( ! function_exists( 'lgre_ajax_elementor_login_lockout_status' ) ) {
	/**
	 * Returns updated lockout timing for the Elementor login widget.
	 */
	function lgre_ajax_elementor_login_lockout_status() {
		$session = lgre_get_elementor_login_guest_session();
		if ( '' === $session || ! check_ajax_referer( 'lgre_elementor_login:' . $session, 'nonce', false ) || ! lgre_elementor_login_origin_is_allowed() ) {
			wp_send_json_error(
				array(
					'locked' => false,
				),
				403
			);
		}

		$method = '';
		if ( isset( $_SERVER['REQUEST_METHOD'] ) ) {
			$method = strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
		}

		if ( 'POST' !== $method ) {
			wp_send_json_error(
				array(
					'locked' => false,
				),
				405
			);
		}

		if ( ! lgre_is_elementor_login_frontend_ajax_enabled() ) {
			wp_send_json_error(
				array(
					'locked' => false,
				),
				403
			);
		}

		if ( ! headers_sent() ) {
			nocache_headers();
		}

		$ip      = function_exists( 'lgre_get_client_ip' ) ? lgre_get_client_ip() : '';
		$lockout = function_exists( 'lgre_get_login_protect_lockout_data_for_ip' ) ? lgre_get_login_protect_lockout_data_for_ip( $ip ) : array();

		if ( empty( $lockout ) ) {
			wp_send_json_success(
				array(
					'locked' => false,
				)
			);
		}

		$remaining_seconds = isset( $lockout['remaining_seconds'] ) ? absint( $lockout['remaining_seconds'] ) : max( 0, (int) $lockout['lockout_until'] - (int) $lockout['server_now'] );

		wp_send_json_success(
			array(
				'locked'  => true,
				'lockout' => array(
					'lockoutUntil'     => (int) $lockout['lockout_until'],
					'serverNow'        => (int) $lockout['server_now'],
					'remainingSeconds' => (int) $remaining_seconds,
				),
			)
		);
	}
}
add_action( 'wp_ajax_nopriv_lgre_elementor_login_lockout_status', 'lgre_ajax_elementor_login_lockout_status' );
add_action( 'wp_ajax_lgre_elementor_login_lockout_status', 'lgre_ajax_elementor_login_lockout_status' );

/**
 * Validates the Elementor reCAPTCHA response before email and webhook actions run.
 *
 * @param object|null $record        Classic form record, or null for Atomic forms.
 * @param object      $handler       Object that receives validation errors.
 * @param array|null  $captcha_input Atomic CAPTCHA fields, or null to read the Classic request.
 */
function lgre_elementor_forms_validate_recaptcha( $record, $handler, $captcha_input = null ) {

	if ( '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' ) ) {
		return;
	}

	$method = '';
	if ( isset( $_SERVER['REQUEST_METHOD'] ) ) {

		$method = strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
	}
	if ( 'POST' !== $method ) {
		return;
	}

	if ( ! lgre_is_recaptcha_enabled() ) {
		return;
	}

	if ( $record instanceof \ElementorPro\Modules\Forms\Classes\Form_Record ) {
		$native_handlers       = array(
			'recaptcha'    => \ElementorPro\Modules\Forms\Classes\Recaptcha_Handler::class,
			'recaptcha_v3' => \ElementorPro\Modules\Forms\Classes\Recaptcha_V3_Handler::class,
		);
		$has_native_validation = false;
		// Elementor removes the native field from the submitted record after verification.
		foreach ( (array) $record->get_form_settings( 'form_fields' ) as $field ) {
			$type = $field['field_type'] ?? '';
			if ( ! is_string( $type ) || ! isset( $native_handlers[ $type ] ) ) {
				continue;
			}
			$class = $native_handlers[ $type ];
			$hook  = $GLOBALS['wp_filter']['elementor_pro/forms/validation'] ?? null;
			if ( $hook instanceof WP_Hook ) {
				foreach ( $hook->callbacks as $callbacks ) {
					foreach ( $callbacks as $entry ) {
						$callback = $entry['function'];
						if ( is_array( $callback ) && is_object( $callback[0] )
						&& get_class( $callback[0] ) === $class && 'validation' === $callback[1]
							&& is_callable( array( $class, 'is_enabled' ) ) && $class::is_enabled() ) {
							$has_native_validation = true;
							continue 3;
						}
					}
				}
			}
			$handler->add_error( 'lgre_recaptcha', __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' ) );
			return;
		}
		if ( $has_native_validation ) {
			return;
		}
	}

	$ip = lgre_get_client_ip();

	if ( lgre_is_recaptcha_ip_whitelisted( $ip ) ) {
		lgre_log_event(
			'captcha_skipped_whitelist',
			array(
				'ip'       => $ip,
				'username' => '',
				'source'   => 'elementor-form',
			)
		);
		return;
	}

	// Elementor owns the form nonce; this callback only reads and verifies CAPTCHA values.
	// phpcs:disable WordPress.Security.NonceVerification.Missing
	$captcha_input = is_array( $captcha_input ) ? $captcha_input : $_POST;
	$status        = isset( $captcha_input['lgre_recaptcha_status'] ) && is_string( $captcha_input['lgre_recaptcha_status'] ) ? sanitize_text_field( wp_unslash( $captcha_input['lgre_recaptcha_status'] ) ) : '';
	$token         = lgre_validate_recaptcha_token( $captcha_input['g-recaptcha-response'] ?? null, true );
	// phpcs:enable WordPress.Security.NonceVerification.Missing

	if ( strlen( $status ) > 50 ) {
		$status = substr( $status, 0, 50 );
	}

	if ( lgre_is_recaptcha_v3() ) {
		$generic_user_message = __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' );

		if ( 'widget_error' === $status ) {
			if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
				$handler->add_error( 'lgre_recaptcha', $generic_user_message );
			}
			if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
				$handler->add_error_message( $generic_user_message );
			}

			lgre_log_event(
				'captcha_failed',
				array(
					'ip'       => $ip,
					'username' => '',
					'source'   => 'elementor-form',
				)
			);

			return;
		}

		if ( is_wp_error( $token ) ) {
			$message = $token->get_error_message();

			if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
				$handler->add_error( 'lgre_recaptcha', $message );
			}
			if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
				$handler->add_error_message( $message );
			}

			lgre_log_event(
				'lgre_recaptcha_missing' === $token->get_error_code() ? 'captcha_missing' : 'captcha_failed',
				array(
					'ip'       => $ip,
					'username' => '',
					'source'   => 'elementor-form',
				)
			);

			return;
		}

		$site_key    = lgre_get_recaptcha_v3_site_key();
		$secret_key  = lgre_get_recaptcha_v3_secret_key();
		$v3_verified = ( defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) && '1' === (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, '0' ) );

		if ( '' === $site_key || '' === $secret_key || ! $v3_verified ) {
			$issue_message = __( 'reCAPTCHA configuration error. Please check your keys and allowed domains.', 'webart-login-shield-recaptcha' );

			lgre_maybe_set_last_recaptcha_issue( 'config_error', $issue_message );

			if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
				$handler->add_error( 'lgre_recaptcha', $generic_user_message );
			}
			if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
				$handler->add_error_message( $generic_user_message );
			}

			lgre_log_event(
				'captcha_failed',
				array(
					'ip'       => $ip,
					'username' => '',
					'source'   => 'elementor-form',
				)
			);

			return;
		}

		$verify_result = lgre_verify_recaptcha_v3_response(
			$token,
			$secret_key,
			'elementor_form',
			lgre_get_recaptcha_v3_score_threshold(),
			$ip
		);

		if ( ! empty( $verify_result['success'] ) ) {
			return;
		}

		$error_codes = array();
		if ( isset( $verify_result['error_codes'] ) && is_array( $verify_result['error_codes'] ) ) {
			$error_codes = array_map( 'sanitize_key', $verify_result['error_codes'] );
		}

		if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
			$handler->add_error( 'lgre_recaptcha', $generic_user_message );
		}
		if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
			$handler->add_error_message( $generic_user_message );
		}

		if ( in_array( 'missing-input', $error_codes, true ) || in_array( 'missing-input-response', $error_codes, true ) ) {
			lgre_log_event(
				'captcha_missing',
				array(
					'ip'       => $ip,
					'username' => '',
					'source'   => 'elementor-form',
				)
			);
			return;
		}

		lgre_log_event(
			'captcha_failed',
			array(
				'ip'       => $ip,
				'username' => '',
				'source'   => 'elementor-form',
			)
		);

		return;
	}

	$site_key = lgre_get_site_key();
	if ( '' === $site_key ) {
		$message = __( 'reCAPTCHA configuration error. Site key is missing.', 'webart-login-shield-recaptcha' );

		lgre_maybe_set_last_recaptcha_issue( 'config_error', $message );

		if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
			$handler->add_error( 'lgre_recaptcha', $message );
		}
		if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
			$handler->add_error_message( $message );
		}

		lgre_log_event(
			'captcha_failed',
			array(
				'ip'       => $ip,
				'username' => '',
				'source'   => 'elementor-form',
			)
		);

		return;
	}

	$secret_key = lgre_get_secret_key();
	if ( '' === $secret_key ) {
		$message = __( 'reCAPTCHA configuration error. Secret key is missing.', 'webart-login-shield-recaptcha' );

		lgre_maybe_set_last_recaptcha_issue( 'config_error', $message );

		if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
			$handler->add_error( 'lgre_recaptcha', $message );
		}
		if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
			$handler->add_error_message( $message );
		}

		lgre_log_event(
			'captcha_failed',
			array(
				'ip'       => $ip,
				'username' => '',
				'source'   => 'elementor-form',
			)
		);

		return;
	}

	if ( 'widget_error' === $status ) {
		$message = __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' );

		if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
			$handler->add_error( 'lgre_recaptcha', $message );
		}
		if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
			$handler->add_error_message( $message );
		}

		lgre_log_event(
			'captcha_failed',
			array(
				'ip'       => $ip,
				'username' => '',
				'source'   => 'elementor-form',
			)
		);

		return;
	}

	$verify_result = is_wp_error( $token ) ? $token : lgre_verify_recaptcha_response( $token, $ip );

	if ( ! is_wp_error( $verify_result ) ) {
		return;
	}

	$error_code = $verify_result->get_error_code();
	$message    = $verify_result->get_error_message();

	if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
		$handler->add_error( 'lgre_recaptcha', $message );
	}
	if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
		$handler->add_error_message( $message );
	}

	if ( 'lgre_recaptcha_missing' === $error_code ) {
		lgre_log_event(
			'captcha_missing',
			array(
				'ip'       => $ip,
				'username' => '',
				'source'   => 'elementor-form',
			)
		);
		return;
	}

	lgre_log_event(
		'captcha_failed',
		array(
			'ip'       => $ip,
			'username' => '',
			'source'   => 'elementor-form',
		)
	);
}

/**
 * Registers the Classic Elementor validation hook when the integration is enabled.
 */
function lgre_maybe_hook_elementor_forms_recaptcha() {
	if ( ! did_action( 'elementor_pro/init' ) ) {
		return;
	}

	if ( false === has_action( 'elementor_pro/forms/validation', 'lgre_elementor_forms_validate_recaptcha' ) ) {
		add_action( 'elementor_pro/forms/validation', 'lgre_elementor_forms_validate_recaptcha', 10, 2 );
	}
}
add_action( 'elementor_pro/init', 'lgre_maybe_hook_elementor_forms_recaptcha', 20 );
add_action( 'init', 'lgre_maybe_hook_elementor_forms_recaptcha', 20 );

require_once __DIR__ . '/atomic-forms.php';
