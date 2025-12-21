<?php
/**
 * Register plugin settings for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'LGRE_OPTION_PROTECT_REST' ) ) {
	define( 'LGRE_OPTION_PROTECT_REST', 'lgre_protect_rest' );
}

if ( ! defined( 'LGRE_OPTION_PROTECT_XMLRPC' ) ) {
	define( 'LGRE_OPTION_PROTECT_XMLRPC', 'lgre_protect_xmlrpc' );
}

function lgre_register_settings() {

	$normalize_checkbox = static function ( $value ) {
		$v = is_string( $value ) ? strtolower( trim( $value ) ) : (string) $value;
		return in_array( $v, array( '1', 'on', 'true', 'yes' ), true ) ? '1' : '0';
	};

	$get_existing_10 = static function ( $option, $default = '0' ) {
		$existing = get_option( $option, $default );
		return ( '1' === (string) $existing ) ? '1' : '0';
	};

	$get_existing_string = static function ( $option, $default = '' ) {
		$existing = get_option( $option, $default );
		return is_string( $existing ) ? $existing : (string) $default;
	};

	$has_posted = static function ( $key ) {
		return filter_has_var( INPUT_POST, (string) $key );
	};

	$get_posted_string = static function ( $key ) use ( $has_posted ) {
		if ( ! $has_posted( $key ) ) {
			return '';
		}

		$raw = filter_input( INPUT_POST, (string) $key, FILTER_UNSAFE_RAW );
		$raw = is_string( $raw ) ? wp_unslash( $raw ) : '';
		return sanitize_text_field( $raw );
	};

	$get_posted_checkbox_10 = static function ( $key ) use ( $normalize_checkbox, $has_posted ) {
		if ( ! $has_posted( $key ) ) {
			return '0';
		}

		$raw = filter_input( INPUT_POST, (string) $key, FILTER_UNSAFE_RAW );
		$raw = is_string( $raw ) ? wp_unslash( $raw ) : '';
		return $normalize_checkbox( $raw );
	};

	$compute_fp = static function ( $site_key, $secret_key ) {
		$site_key   = is_string( $site_key ) ? trim( $site_key ) : '';
		$secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';
		return hash( 'sha256', $site_key . '|' . $secret_key );
	};

	$is_recaptcha_enable_allowed = static function () use ( $get_posted_string, $compute_fp, $has_posted ) {

		$verified = ( '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' ) );
		if ( ! $verified ) {
			return false;
		}

		if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ) {
			return true;
		}

		$stored_fp = (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, '' );
		if ( '' === $stored_fp ) {
			return false;
		}

		$has_post_site   = $has_posted( LGRE_OPTION_SITE_KEY );
		$has_post_secret = $has_posted( LGRE_OPTION_SECRET_KEY );

		if ( $has_post_site && $has_post_secret ) {
			$posted_site   = $get_posted_string( LGRE_OPTION_SITE_KEY );
			$posted_secret = $get_posted_string( LGRE_OPTION_SECRET_KEY );

			$current_fp = $compute_fp( $posted_site, $posted_secret );
			return hash_equals( $stored_fp, $current_fp );
		}

		$site_key   = (string) get_option( LGRE_OPTION_SITE_KEY, '' );
		$secret_key = (string) get_option( LGRE_OPTION_SECRET_KEY, '' );

		$current_fp = $compute_fp( $site_key, $secret_key );
		return hash_equals( $stored_fp, $current_fp );
	};

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_SITE_KEY,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_SITE_KEY ) ) {
					return lgre_get_site_key();
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				return sanitize_text_field( $value );
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_SECRET_KEY,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_SECRET_KEY ) ) {
					return lgre_get_secret_key();
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				return sanitize_text_field( $value );
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_RECAPTCHA_ENABLED,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox, $get_existing_10, $is_recaptcha_enable_allowed, $has_posted ) {

				if ( ! $has_posted( LGRE_OPTION_RECAPTCHA_ENABLED ) ) {
					return $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
				}

				$requested = $normalize_checkbox( $value );

				if ( '0' === $requested ) {
					return '0';
				}

				return $is_recaptcha_enable_allowed() ? '1' : '0';
			},
			'default'           => '0',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox, $get_existing_10, $has_posted ) {

				$recaptcha_enabled = $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
				if ( '1' !== $recaptcha_enabled ) {
					return '0';
				}

				if ( ! $has_posted( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED ) ) {
					return $get_existing_10( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' );
				}

				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox, $get_existing_10, $has_posted ) {

				$recaptcha_enabled = $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
				if ( '1' !== $recaptcha_enabled ) {
					return '0';
				}

				if ( ! $has_posted( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED ) ) {
					return $get_existing_10( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' );
				}

				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGOUT_REDIRECT,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGOUT_REDIRECT ) ) {
					$existing = get_option( LGRE_OPTION_LOGOUT_REDIRECT, '' );
					return is_string( $existing ) ? $existing : '';
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				return esc_url_raw( $value );
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_DELETE_DATA,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox ) {
				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_ENABLED,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox ) {
				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS,
		array(
			'type'              => 'integer',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS ) ) {
					return lgre_get_login_protect_max_attempts();
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : $value;
				$value = absint( $value );

				if ( $value > 99 ) {
					$value = 99;
				}

				return $value;
			},
			'default'           => 5,
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW,
		array(
			'type'              => 'integer',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW ) ) {
					return lgre_get_login_protect_time_window();
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : $value;
				$value = absint( $value );

				if ( $value > 60 ) {
					$value = 60;
				}

				return $value;
			},
			'default'           => 15,
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME,
		array(
			'type'              => 'integer',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME ) ) {
					return lgre_get_login_protect_lockout_time();
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : $value;
				$value = absint( $value );

				if ( $value > 60 ) {
					$value = 60;
				}

				return $value;
			},
			'default'           => 30,
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_MESSAGE,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_MESSAGE ) ) {
					$existing = get_option(
						LGRE_OPTION_LOGIN_PROTECT_MESSAGE,
						__( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' )
					);
					return is_string( $existing ) ? $existing : '';
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				return wp_kses_post( $value );
			},
			'default'           => __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' ),
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_WHITELIST,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_WHITELIST ) ) {
					$existing = get_option( LGRE_OPTION_LOGIN_PROTECT_WHITELIST, '' );
					return is_string( $existing ) ? $existing : '';
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				return sanitize_textarea_field( $value );
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_RECAPTCHA_WHITELIST,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $get_existing_10, $get_existing_string, $has_posted ) {

				$recaptcha_enabled = $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
				if ( '1' !== $recaptcha_enabled ) {
					return $get_existing_string( LGRE_OPTION_RECAPTCHA_WHITELIST, '' );
				}

				if ( ! $has_posted( LGRE_OPTION_RECAPTCHA_WHITELIST ) ) {
					return $get_existing_string( LGRE_OPTION_RECAPTCHA_WHITELIST, '' );
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				return sanitize_textarea_field( $value );
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_PROTECT_REST,
		array(
			'type'              => 'boolean',
			'sanitize_callback' => 'rest_sanitize_boolean',
			'default'           => false,
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_PROTECT_XMLRPC,
		array(
			'type'              => 'boolean',
			'sanitize_callback' => 'rest_sanitize_boolean',
			'default'           => false,
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_ADVANCED_SECTION_ENABLED,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox ) {
				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	$advanced_required_error = static function ( $code ) {
		add_settings_error(
			'lgre_recaptcha_group',
			(string) $code,
			__( 'Both fields are required when Advanced is enabled.', 'webart-login-shield-recaptcha' ),
			'error'
		);
	};

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_ADV_LOGIN_URL_SLUG,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted, $get_posted_checkbox_10, $advanced_required_error ) {

				// Preserve the stored slug if the field was not posted (e.g. disabled in UI).
				if ( ! $has_posted( LGRE_OPTION_ADV_LOGIN_URL_SLUG ) ) {
					$existing = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				$adv_enabled = $get_posted_checkbox_10( LGRE_OPTION_ADVANCED_SECTION_ENABLED );

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				$slug  = sanitize_title( $value );

				if ( '1' === (string) $adv_enabled && '' === $slug ) {
					$advanced_required_error( 'lgre_adv_login_slug_required' );

					$existing = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				return $slug;
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted, $get_posted_checkbox_10, $advanced_required_error ) {

				// Preserve the stored slug if the field was not posted (e.g. disabled in UI).
				if ( ! $has_posted( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG ) ) {
					$existing = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				$adv_enabled = $get_posted_checkbox_10( LGRE_OPTION_ADVANCED_SECTION_ENABLED );

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				$slug  = sanitize_title( $value );

				if ( '1' === (string) $adv_enabled && '' === $slug ) {
					$advanced_required_error( 'lgre_adv_protect_slug_required' );

					$existing = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				return $slug;
			},
			'default'           => '',
		)
	);
}

add_action( 'admin_init', 'lgre_register_settings' );
