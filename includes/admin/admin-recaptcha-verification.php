<?php
/**
 * Admin-only reCAPTCHA verification (AJAX + key fingerprint) for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'LGRE_TEXT_DOMAIN' ) ) {
	define( 'LGRE_TEXT_DOMAIN', 'webart-login-shield-recaptcha' );
}

if ( ! function_exists( 'lgre_recaptcha_keys_fingerprint' ) ) {
	/**
	 * Compute a stable fingerprint for the current reCAPTCHA keys.
	 *
	 * @param string $site_key   Site key.
	 * @param string $secret_key Secret key.
	 * @return string
	 */
	function lgre_recaptcha_keys_fingerprint( $site_key, $secret_key ) {
		$site_key   = is_string( $site_key ) ? trim( $site_key ) : '';
		$secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';
		return hash( 'sha256', $site_key . '|' . $secret_key );
	}
}

if ( ! function_exists( 'lgre_set_recaptcha_verification_state' ) ) {
	/**
	 * Persist verification status + (optional) key fingerprint.
	 *
	 * @param bool   $verified    Verified flag.
	 * @param string $fingerprint Optional fingerprint string.
	 * @return void
	 */
	function lgre_set_recaptcha_verification_state( $verified, $fingerprint = '' ) {
		if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) ) {
			return;
		}

		update_option( LGRE_OPTION_RECAPTCHA_VERIFIED, $verified ? '1' : '0', false );

		if ( defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ) {
			update_option(
				LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT,
				$verified ? (string) $fingerprint : '',
				false
			);
		}
	}
}

if ( ! function_exists( 'lgre_set_recaptcha_v3_verification_state' ) ) {
	/**
	 * Persist reCAPTCHA v3 verification status + key fingerprint.
	 *
	 * @param bool   $verified    Verified flag.
	 * @param string $fingerprint Optional fingerprint string.
	 * @return void
	 */
	function lgre_set_recaptcha_v3_verification_state( $verified, $fingerprint = '' ) {
		if ( ! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) ) {
			return;
		}

		update_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, $verified ? '1' : '0', false );

		if ( defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT' ) ) {
			update_option(
				LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT,
				$verified ? (string) $fingerprint : '',
				false
			);
		}
	}
}

if ( ! function_exists( 'lgre_admin_validate_recaptcha_fingerprint' ) ) {
	/**
	 * On admin init, invalidate verification if keys changed since last successful verification.
	 *
	 * @return void
	 */
	function lgre_admin_validate_recaptcha_fingerprint() {
		if ( ! is_admin() || ! current_user_can( 'manage_options' ) ) {
			return;
		}

		if ( defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) && defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) && defined( 'LGRE_OPTION_SITE_KEY' ) && defined( 'LGRE_OPTION_SECRET_KEY' ) ) {
			$verified = ( '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' ) );

			if ( $verified ) {
				$site_key   = (string) get_option( LGRE_OPTION_SITE_KEY, '' );
				$secret_key = (string) get_option( LGRE_OPTION_SECRET_KEY, '' );

				$current_fp = lgre_recaptcha_keys_fingerprint( $site_key, $secret_key );
				$stored_fp  = (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, '' );

				if ( '' === $stored_fp || ! hash_equals( $stored_fp, $current_fp ) ) {
					lgre_set_recaptcha_verification_state( false );
				}
			}
		}

		if ( defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) && defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT' ) && defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) && defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) ) {
			$v3_verified = ( '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, '0' ) );

			if ( ! $v3_verified ) {
				return;
			}

			$v3_site_key   = (string) get_option( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY, '' );
			$v3_secret_key = (string) get_option( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY, '' );

			$v3_current_fp = lgre_recaptcha_keys_fingerprint( $v3_site_key, $v3_secret_key );
			$v3_stored_fp  = (string) get_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT, '' );

			if ( '' === $v3_stored_fp || ! hash_equals( $v3_stored_fp, $v3_current_fp ) ) {
				lgre_set_recaptcha_v3_verification_state( false );
			}
		}
	}
}
add_action( 'admin_init', 'lgre_admin_validate_recaptcha_fingerprint' );

if ( ! function_exists( 'lgre_admin_get_sanitized_remote_ip' ) ) {
	/**
	 * Get a bounded, validated remote IP for admin verification requests.
	 *
	 * @return string
	 */
	function lgre_admin_get_sanitized_remote_ip() {
		$remote_ip_raw = function_exists( 'lgre_get_request_ip' ) ? lgre_get_request_ip() : '';
		$remote_ip_raw = is_string( $remote_ip_raw ) ? trim( $remote_ip_raw ) : '';
		$remote_ip_raw = sanitize_text_field( $remote_ip_raw );
		$remote_ip_raw = substr( $remote_ip_raw, 0, 45 );

		return ( '' !== $remote_ip_raw && false !== filter_var( $remote_ip_raw, FILTER_VALIDATE_IP ) )
			? $remote_ip_raw
			: '';
	}
}


if ( ! function_exists( 'lgre_admin_update_option_and_confirm' ) ) {
	/**
	 * Update a scalar option and confirm the persisted value by reading it back.
	 *
	 * @param string $option_name Option name.
	 * @param mixed  $value       Expected value.
	 * @return bool
	 */
	function lgre_admin_update_option_and_confirm( $option_name, $value ) {
		$option_name = is_string( $option_name ) ? trim( $option_name ) : '';
		if ( '' === $option_name ) {
			return false;
		}

		update_option( $option_name, $value, false );

		return (string) get_option( $option_name, '' ) === (string) $value;
	}
}

if ( ! function_exists( 'lgre_admin_persist_recaptcha_option_set' ) ) {
	/**
	 * Persist a complete reCAPTCHA option set or restore its previous values.
	 *
	 * @param array $expected Expected option values.
	 * @return bool
	 */
	function lgre_admin_persist_recaptcha_option_set( array $expected ) {
		$snapshot = array();

		foreach ( array_keys( $expected ) as $option_name ) {
			$option_name = is_string( $option_name ) ? trim( $option_name ) : '';
			if ( '' === $option_name ) {
				return false;
			}

			$snapshot[ $option_name ] = get_option( $option_name, '' );
		}

		foreach ( $expected as $option_name => $value ) {
			if ( lgre_admin_update_option_and_confirm( $option_name, $value ) ) {
				continue;
			}

			foreach ( $snapshot as $restore_option_name => $restore_value ) {
				lgre_admin_update_option_and_confirm( $restore_option_name, $restore_value );
			}

			return false;
		}

		return true;
	}
}

if ( ! function_exists( 'lgre_admin_persist_recaptcha_v2_activation' ) ) {
	/**
	 * Persist and verify the complete reCAPTCHA v2 configuration.
	 *
	 * @param string $site_key    Site key.
	 * @param string $secret_key  Secret key.
	 * @param string $fingerprint Key fingerprint.
	 * @return bool
	 */
	function lgre_admin_persist_recaptcha_v2_activation( $site_key, $secret_key, $fingerprint ) {
		if (
			! defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ||
			! defined( 'LGRE_OPTION_SITE_KEY' ) ||
			! defined( 'LGRE_OPTION_SECRET_KEY' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_TYPE' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_CONFIG_TYPE' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_ENABLED' )
		) {
			return false;
		}

		return lgre_admin_persist_recaptcha_option_set(
			array(
				LGRE_OPTION_SITE_KEY                       => (string) $site_key,
				LGRE_OPTION_SECRET_KEY                     => (string) $secret_key,
				LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT => (string) $fingerprint,
				LGRE_OPTION_RECAPTCHA_VERIFIED             => '1',
				LGRE_OPTION_RECAPTCHA_V3_SITE_KEY           => '',
				LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY         => '',
				LGRE_OPTION_RECAPTCHA_V3_VERIFIED           => '0',
				LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT => '',
				LGRE_OPTION_RECAPTCHA_CONFIG_TYPE          => LGRE_RECAPTCHA_TYPE_V2,
				LGRE_OPTION_RECAPTCHA_ENABLED              => '1',
				LGRE_OPTION_RECAPTCHA_TYPE                 => LGRE_RECAPTCHA_TYPE_V2,
			)
		);
	}
}

if ( ! function_exists( 'lgre_admin_persist_recaptcha_v3_activation' ) ) {
	/**
	 * Persist and verify the complete reCAPTCHA v3 configuration.
	 *
	 * @param string|null $site_key        Site key.
	 * @param string|null $secret_key      Secret key.
	 * @param mixed       $score_threshold Score threshold.
	 * @param string|null $fingerprint     Key fingerprint.
	 * @return bool
	 */
	function lgre_admin_persist_recaptcha_v3_activation( $site_key = null, $secret_key = null, $score_threshold = null, $fingerprint = null ) {
		if (
			! defined( 'LGRE_RECAPTCHA_TYPE_V3' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD' ) ||
			! defined( 'LGRE_OPTION_SITE_KEY' ) ||
			! defined( 'LGRE_OPTION_SECRET_KEY' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_TYPE' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_CONFIG_TYPE' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_ENABLED' )
		) {
			return false;
		}

		$site_key   = null === $site_key ? (string) get_option( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY, '' ) : (string) $site_key;
		$secret_key = null === $secret_key ? (string) get_option( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY, '' ) : (string) $secret_key;

		if ( null === $score_threshold ) {
			$score_threshold = get_option( LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD, defined( 'LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD' ) ? LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD : '0.5' );
		}

		if ( function_exists( 'lgre_normalize_recaptcha_v3_score_threshold' ) ) {
			$score_threshold = lgre_normalize_recaptcha_v3_score_threshold( $score_threshold );
		} else {
			$score_threshold = is_numeric( $score_threshold ) ? (float) $score_threshold : 0.5;
			$score_threshold = max( 0, min( 1, $score_threshold ) );
			$score_threshold = rtrim( rtrim( number_format( $score_threshold, 2, '.', '' ), '0' ), '.' );
		}

		$fingerprint = null === $fingerprint ? lgre_recaptcha_keys_fingerprint( $site_key, $secret_key ) : (string) $fingerprint;

		if ( '' === $site_key || '' === $secret_key || '' === $fingerprint ) {
			return false;
		}

		return lgre_admin_persist_recaptcha_option_set(
			array(
				LGRE_OPTION_RECAPTCHA_V3_SITE_KEY             => $site_key,
				LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY           => $secret_key,
				LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD      => (string) $score_threshold,
				LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT => $fingerprint,
				LGRE_OPTION_RECAPTCHA_V3_VERIFIED             => '1',
				LGRE_OPTION_SITE_KEY                           => '',
				LGRE_OPTION_SECRET_KEY                         => '',
				LGRE_OPTION_RECAPTCHA_VERIFIED                 => '0',
				LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT     => '',
				LGRE_OPTION_RECAPTCHA_CONFIG_TYPE             => LGRE_RECAPTCHA_TYPE_V3,
				LGRE_OPTION_RECAPTCHA_ENABLED                 => '1',
				LGRE_OPTION_RECAPTCHA_TYPE                    => LGRE_RECAPTCHA_TYPE_V3,
			)
		);
	}
}

if ( ! function_exists( 'lgre_admin_clear_recaptcha_v2_configuration' ) ) {
	/**
	 * Clear stored reCAPTCHA v2 keys and verification state.
	 *
	 * @return bool
	 */
	function lgre_admin_clear_recaptcha_v2_configuration() {
		$expected = array();

		if ( defined( 'LGRE_OPTION_SITE_KEY' ) ) {
			$expected[ LGRE_OPTION_SITE_KEY ] = '';
		}
		if ( defined( 'LGRE_OPTION_SECRET_KEY' ) ) {
			$expected[ LGRE_OPTION_SECRET_KEY ] = '';
		}
		if ( defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) ) {
			$expected[ LGRE_OPTION_RECAPTCHA_VERIFIED ] = '0';
		}
		if ( defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ) {
			$expected[ LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT ] = '';
		}

		return lgre_admin_persist_recaptcha_option_set( $expected );
	}
}

if ( ! function_exists( 'lgre_admin_clear_recaptcha_v3_configuration' ) ) {
	/**
	 * Clear stored reCAPTCHA v3 keys and verification state.
	 *
	 * @return bool
	 */
	function lgre_admin_clear_recaptcha_v3_configuration() {
		$expected = array();

		if ( defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) ) {
			$expected[ LGRE_OPTION_RECAPTCHA_V3_SITE_KEY ] = '';
		}
		if ( defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) ) {
			$expected[ LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY ] = '';
		}
		if ( defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) ) {
			$expected[ LGRE_OPTION_RECAPTCHA_V3_VERIFIED ] = '0';
		}
		if ( defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT' ) ) {
			$expected[ LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT ] = '';
		}

		return lgre_admin_persist_recaptcha_option_set( $expected );
	}
}

if ( ! function_exists( 'lgre_ajax_verify_recaptcha_admin' ) ) {
	/**
	 * AJAX handler: verify reCAPTCHA configuration from the admin settings screen.
	 *
	 * @return void
	 */
	function lgre_ajax_verify_recaptcha_admin() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error(
				array( 'message' => __( 'Access denied.', 'webart-login-shield-recaptcha' ) ),
				403
			);
		}

		check_ajax_referer( 'lgre_verify_recaptcha_admin', 'nonce' );
		nocache_headers();

		if (
			! defined( 'LGRE_OPTION_SITE_KEY' ) ||
			! defined( 'LGRE_OPTION_SECRET_KEY' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_ENABLED' )
		) {
			wp_send_json_error(
				array( 'message' => __( 'Verification is not available due to a configuration error.', 'webart-login-shield-recaptcha' ) ),
				500
			);
		}

		$site_key   = isset( $_POST['siteKey'] ) ? sanitize_text_field( wp_unslash( $_POST['siteKey'] ) ) : '';
		$secret_key = isset( $_POST['secretKey'] ) ? sanitize_text_field( wp_unslash( $_POST['secretKey'] ) ) : '';
		$token      = isset( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : '';

		$site_key   = substr( $site_key, 0, 200 );
		$secret_key = substr( $secret_key, 0, 200 );
		$token      = substr( $token, 0, 4000 );

		if ( '' === $site_key || '' === $secret_key ) {
			wp_send_json_error(
				array( 'message' => __( 'Please enter both Site Key and Secret Key.', 'webart-login-shield-recaptcha' ) ),
				400
			);
		}

		if ( '' === $token ) {
			wp_send_json_error(
				array( 'message' => __( 'reCAPTCHA response is missing. Please complete the verification checkbox.', 'webart-login-shield-recaptcha' ) ),
				400
			);
		}

		$remote_ip = lgre_admin_get_sanitized_remote_ip();

		$result = lgre_verify_recaptcha_token( $token, $secret_key, $remote_ip );

		if ( ! empty( $result['success'] ) ) {
			$fingerprint = lgre_recaptcha_keys_fingerprint( $site_key, $secret_key );

			if ( ! lgre_admin_persist_recaptcha_v2_activation( $site_key, $secret_key, $fingerprint ) ) {
				wp_send_json_error(
					array( 'message' => __( 'Verification failed. Please try again.', 'webart-login-shield-recaptcha' ) ),
					500
				);
			}

			if ( function_exists( 'lgre_log_event' ) ) {
				lgre_log_event(
					'recaptcha_verified',
					array(
						'ip'       => $remote_ip,
						'username' => '',
						'source'   => 'admin',
					)
				);
			}

			wp_send_json_success(
				array(
					'message'            => isset( $result['message'] )
						? (string) $result['message']
						: __( 'Verification succeeded. reCAPTCHA has been enabled.', 'webart-login-shield-recaptcha' ),
					'recaptchaEnabled'   => '1',
					'recaptchaType'      => defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox',
					'recaptchaConfigType' => defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox',
				)
			);
		}

		$message = isset( $result['message'] )
			? (string) $result['message']
			: __( 'Verification failed. Please check your keys and allowed domains in Google reCAPTCHA settings.', 'webart-login-shield-recaptcha' );

		wp_send_json_error(
			array( 'message' => $message ),
			400
		);
	}
}

if ( ! function_exists( 'lgre_ajax_verify_recaptcha_v3_admin' ) ) {
	/**
	 * AJAX handler: verify reCAPTCHA v3 configuration from the admin settings screen.
	 *
	 * @return void
	 */
	function lgre_ajax_verify_recaptcha_v3_admin() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error(
				array( 'message' => __( 'Access denied.', 'webart-login-shield-recaptcha' ) ),
				403
			);
		}

		check_ajax_referer( 'lgre_verify_recaptcha_admin', 'nonce' );
		nocache_headers();

		if (
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_TYPE' ) ||
			! defined( 'LGRE_OPTION_RECAPTCHA_ENABLED' ) ||
			! function_exists( 'lgre_verify_recaptcha_v3_response' )
		) {
			wp_send_json_error(
				array( 'message' => __( 'Verification is not available due to a configuration error.', 'webart-login-shield-recaptcha' ) ),
				500
			);
		}

		$site_key        = isset( $_POST['siteKey'] ) ? sanitize_text_field( wp_unslash( $_POST['siteKey'] ) ) : '';
		$secret_key      = isset( $_POST['secretKey'] ) ? sanitize_text_field( wp_unslash( $_POST['secretKey'] ) ) : '';
		$token           = isset( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : '';
		$score_threshold = isset( $_POST['scoreThreshold'] ) ? sanitize_text_field( wp_unslash( $_POST['scoreThreshold'] ) ) : '';

		$site_key   = substr( $site_key, 0, 200 );
		$secret_key = substr( $secret_key, 0, 200 );
		$token      = substr( $token, 0, 8192 );

		if ( function_exists( 'lgre_normalize_recaptcha_v3_score_threshold' ) ) {
			$score_threshold = lgre_normalize_recaptcha_v3_score_threshold( $score_threshold );
		} else {
			$score_threshold = is_numeric( $score_threshold ) ? (float) $score_threshold : 0.5;
			$score_threshold = max( 0, min( 1, $score_threshold ) );
		}

		if ( '' === $site_key || '' === $secret_key ) {
			wp_send_json_error(
				array( 'message' => __( 'Please enter both Site Key and Secret Key.', 'webart-login-shield-recaptcha' ) ),
				400
			);
		}

		if ( '' === $token ) {
			wp_send_json_error(
				array( 'message' => __( 'reCAPTCHA v3 response is missing. Please try again.', 'webart-login-shield-recaptcha' ) ),
				400
			);
		}

		$remote_ip = lgre_admin_get_sanitized_remote_ip();

		$result = lgre_verify_recaptcha_v3_response(
			$token,
			$secret_key,
			'admin_verify',
			(float) $score_threshold,
			$remote_ip
		);

		if ( ! empty( $result['success'] ) ) {
			$fingerprint = lgre_recaptcha_keys_fingerprint( $site_key, $secret_key );

			if ( ! lgre_admin_persist_recaptcha_v3_activation( $site_key, $secret_key, $score_threshold, $fingerprint ) ) {
				wp_send_json_error(
					array( 'message' => __( 'Verification succeeded, but reCAPTCHA v3 could not be enabled. Please try again.', 'webart-login-shield-recaptcha' ) ),
					500
				);
			}

			if ( function_exists( 'lgre_log_event' ) ) {
				lgre_log_event(
					'recaptcha_verified',
					array(
						'ip'       => $remote_ip,
						'username' => '',
						'source'   => 'admin_v3',
					)
				);
			}

			wp_send_json_success(
				array(
					'message'            => isset( $result['message'] ) && '' !== (string) $result['message']
						? (string) $result['message']
						: __( 'Verification succeeded. reCAPTCHA v3 has been enabled.', 'webart-login-shield-recaptcha' ),
					'score'              => isset( $result['score'] ) ? (float) $result['score'] : 0,
					'recaptchaEnabled'   => '1',
					'recaptchaType'      => defined( 'LGRE_RECAPTCHA_TYPE_V3' ) ? LGRE_RECAPTCHA_TYPE_V3 : 'v3_score',
					'recaptchaConfigType' => defined( 'LGRE_RECAPTCHA_TYPE_V3' ) ? LGRE_RECAPTCHA_TYPE_V3 : 'v3_score',
				)
			);
		}

		$message = isset( $result['message'] ) && '' !== (string) $result['message']
			? (string) $result['message']
			: __( 'Verification failed. Please check your keys and allowed domains in Google reCAPTCHA settings.', 'webart-login-shield-recaptcha' );

		wp_send_json_error(
			array( 'message' => $message ),
			400
		);
	}
}

if ( ! has_action( 'wp_ajax_lgre_verify_recaptcha_admin', 'lgre_ajax_verify_recaptcha_admin' ) ) {
	add_action( 'wp_ajax_lgre_verify_recaptcha_admin', 'lgre_ajax_verify_recaptcha_admin' );
}

if ( ! has_action( 'wp_ajax_lgre_verify_recaptcha_v3_admin', 'lgre_ajax_verify_recaptcha_v3_admin' ) ) {
	add_action( 'wp_ajax_lgre_verify_recaptcha_v3_admin', 'lgre_ajax_verify_recaptcha_v3_admin' );
}
