<?php
/**
 * Frontend & login assets for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Enqueue scripts and styles for the Elementor Login widget (frontend).
 *
 * @return void
 */
function lgre_enqueue_elementor_login_assets() {

	if ( ! lgre_is_recaptcha_enabled() ) {
		return;
	}

	$site_key = lgre_get_site_key();
	if ( '' === $site_key ) {
		return;
	}

	$elementor_login_enabled = get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' );
	if ( '1' !== (string) $elementor_login_enabled ) {
		return;
	}

	$ip                          = lgre_get_client_ip();
	$is_recaptcha_ip_whitelisted = lgre_is_recaptcha_ip_whitelisted( $ip );

	if ( ! $is_recaptcha_ip_whitelisted ) {
		wp_enqueue_script(
			'lgre-google-recaptcha',
			'https://www.google.com/recaptcha/api.js?onload=lgreRecaptchaOnLoadFrontend&render=explicit',
			array(),
			LGRE_VERSION,
			true
		);

		wp_enqueue_script(
			'lgre-frontend-login',
			LGRE_PLUGIN_URL . 'assets/js/frontend-login.js',
			array( 'lgre-google-recaptcha' ),
			LGRE_VERSION,
			true
		);
	} else {
		wp_enqueue_script(
			'lgre-frontend-login',
			LGRE_PLUGIN_URL . 'assets/js/frontend-login.js',
			array(),
			LGRE_VERSION,
			true
		);
	}

	wp_localize_script(
		'lgre-frontend-login',
		'LGRElementorRecaptcha',
		array(
			'siteKey'        => $site_key,
			'logoutRedirect' => lgre_get_logout_redirect_url(),
		)
	);

	wp_enqueue_style(
		'lgre-frontend-login',
		LGRE_PLUGIN_URL . 'assets/css/frontend-login.css',
		array(),
		LGRE_VERSION
	);
}
add_action( 'wp_enqueue_scripts', 'lgre_enqueue_elementor_login_assets' );

/**
 * Enqueue scripts and styles for Elementor Forms reCAPTCHA (frontend).
 *
 * @return void
 */
function lgre_enqueue_elementor_forms_assets() {

	if ( '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' ) ) {
		return;
	}

	if ( ! lgre_is_recaptcha_enabled() ) {
		return;
	}

	$site_key = lgre_get_site_key();
	if ( '' === $site_key ) {
		return;
	}

	$ip = lgre_get_client_ip();

	if ( lgre_is_recaptcha_ip_whitelisted( $ip ) ) {
		return;
	}

	wp_enqueue_script(
		'lgre-google-recaptcha-forms',
		'https://www.google.com/recaptcha/api.js?render=explicit',
		array(),
		LGRE_VERSION,
		true
	);

	wp_enqueue_script(
		'lgre-frontend-forms',
		LGRE_PLUGIN_URL . 'assets/js/frontend-forms.js',
		array( 'lgre-google-recaptcha-forms' ),
		LGRE_VERSION,
		true
	);

	wp_localize_script(
		'lgre-frontend-forms',
		'LGRElementorFormsRecaptcha',
		array(
			'siteKey' => $site_key,
		)
	);

	wp_enqueue_style(
		'lgre-frontend-forms',
		LGRE_PLUGIN_URL . 'assets/css/frontend-forms.css',
		array(),
		LGRE_VERSION
	);
}
add_action( 'wp_enqueue_scripts', 'lgre_enqueue_elementor_forms_assets' );

/**
 * Enqueue scripts and styles for the default wp-login.php screen.
 *
 * @return void
 */
function lgre_enqueue_wp_login_assets() {

	if ( ! lgre_is_recaptcha_enabled() ) {
		return;
	}

	$site_key = lgre_get_site_key();
	if ( '' === $site_key ) {
		return;
	}

	$ip = lgre_get_client_ip();
	if ( lgre_is_recaptcha_ip_whitelisted( $ip ) ) {
		return;
	}

	wp_enqueue_script(
		'lgre-google-recaptcha-login',
		'https://www.google.com/recaptcha/api.js?onload=lgreRecaptchaOnLoadLogin&render=explicit',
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
			'siteKey' => $site_key,
		)
	);

	wp_enqueue_style(
		'lgre-wp-login',
		LGRE_PLUGIN_URL . 'assets/css/wp-login.css',
		array(),
		LGRE_VERSION
	);
}
add_action( 'login_enqueue_scripts', 'lgre_enqueue_wp_login_assets' );

/**
 * Server-side reCAPTCHA validation for Elementor Forms.
 *
 * IMPORTANT:
 * This MUST run during the validation phase to stop submission.
 * Hooking into "new_record" is too late (emails/webhooks may already fire).
 *
 * @param mixed $record  Form record object (Elementor Pro).
 * @param mixed $handler Ajax handler object (Elementor Pro).
 * @return void
 */
function lgre_elementor_forms_validate_recaptcha( $record, $handler ) {

	if ( '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' ) ) {
		return;
	}

	if ( ! lgre_is_recaptcha_enabled() ) {
		return;
	}

	$site_key = lgre_get_site_key();
	if ( '' === $site_key ) {
		$message = __( 'reCAPTCHA configuration error. Site key is missing.', 'webart-login-shield-recaptcha' );

		lgre_maybe_set_last_recaptcha_issue( 'config_error', $message );

		if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
			$handler->add_error_message( $message );
		}

		$ip = lgre_get_client_ip();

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

		$ip = lgre_get_client_ip();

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

	$token_raw     = filter_input( INPUT_POST, 'g-recaptcha-response', FILTER_UNSAFE_RAW ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Elementor Forms submission.
	$token_present = ( null !== $token_raw );
	$token_raw     = ( $token_present && is_string( $token_raw ) ) ? $token_raw : '';
	$token_raw     = wp_unslash( $token_raw );
	$token         = ( '' !== $token_raw ) ? sanitize_text_field( $token_raw ) : '';

	$verify_result = lgre_verify_recaptcha_response( $token, $ip, $token_present );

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
 * Attach Elementor Forms reCAPTCHA validation only when Elementor Pro is loaded.
 *
 * @return void
 */
function lgre_maybe_hook_elementor_forms_recaptcha() {
	if ( ! did_action( 'elementor_pro/init' ) ) {
		return;
	}

	add_action( 'elementor_pro/forms/validation', 'lgre_elementor_forms_validate_recaptcha', 10, 2 );
}
add_action( 'init', 'lgre_maybe_hook_elementor_forms_recaptcha' );
