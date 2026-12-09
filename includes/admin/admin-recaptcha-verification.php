<?php
/**
 * Verifies reCAPTCHA credentials from the settings page and persists activation state.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'LGRE_TEXT_DOMAIN' ) ) {
	define( 'LGRE_TEXT_DOMAIN', 'webart-login-shield-recaptcha' );
}

if ( ! function_exists( 'lgre_recaptcha_keys_fingerprint' ) ) {
	/**
	 * Computes the stored fingerprint used to detect changes to the reCAPTCHA credentials.
	 *
	 * @param string $site_key   Public reCAPTCHA site key.
	 * @param string $secret_key Private reCAPTCHA key.
	 * @return string SHA-256 fingerprint of the key pair.
	 */
	function lgre_recaptcha_keys_fingerprint( $site_key, $secret_key ) {
		$site_key   = is_string( $site_key ) ? trim( $site_key ) : '';
		$secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';
		return hash( 'sha256', $site_key . '|' . $secret_key );
	}
}

if ( ! function_exists( 'lgre_set_recaptcha_verification_state' ) ) {
	/**
	 * Saves the v2 verification flag and the matching key fingerprint.
	 *
	 * @param bool   $verified    Whether the keys passed verification.
	 * @param string $fingerprint Fingerprint of the verified key pair.
	 */
	function lgre_set_recaptcha_verification_state( $verified, $fingerprint = '' ) {
		if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) ) {
			return;
		}

		lgre_admin_persist_recaptcha_option_set(
			array(
				LGRE_OPTION_RECAPTCHA_VERIFIED             => $verified ? '1' : '0',
				LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT => $verified ? (string) $fingerprint : '',
			)
		);
	}
}

if ( ! function_exists( 'lgre_set_recaptcha_v3_verification_state' ) ) {
	/**
	 * Saves the v3 verification flag and the matching key fingerprint.
	 *
	 * @param bool   $verified    Whether the keys passed verification.
	 * @param string $fingerprint Fingerprint of the verified key pair.
	 */
	function lgre_set_recaptcha_v3_verification_state( $verified, $fingerprint = '' ) {
		if ( ! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) ) {
			return;
		}

		lgre_admin_persist_recaptcha_option_set(
			array(
				LGRE_OPTION_RECAPTCHA_V3_VERIFIED => $verified ? '1' : '0',
				LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT => $verified ? (string) $fingerprint : '',
			)
		);
	}
}

if ( ! function_exists( 'lgre_admin_validate_recaptcha_fingerprint' ) ) {
	/**
	 * Clears verified status in the settings UI when the stored credentials change.
	 */
	function lgre_admin_validate_recaptcha_fingerprint() {
		if ( ! is_admin() || ! current_user_can( 'manage_options' ) ) {
			return;
		}

		if ( defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) && defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) && defined( 'LGRE_OPTION_SITE_KEY' ) && defined( 'LGRE_OPTION_SECRET_KEY' ) ) {
			$verified = ( '1' === (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' ) );

			if ( $verified ) {
				$site_key   = (string) lgre_get_recaptcha_option( LGRE_OPTION_SITE_KEY, '' );
				$secret_key = (string) lgre_get_recaptcha_option( LGRE_OPTION_SECRET_KEY, '' );

				$current_fp = lgre_recaptcha_keys_fingerprint( $site_key, $secret_key );
				$stored_fp  = (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, '' );

				if ( '' === $stored_fp || ! hash_equals( $stored_fp, $current_fp ) ) {
					lgre_set_recaptcha_verification_state( false );
				}
			}
		}

		if ( defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) && defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT' ) && defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) && defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) ) {
			$v3_verified = ( '1' === (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, '0' ) );

			if ( ! $v3_verified ) {
				return;
			}

			$v3_site_key   = (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY, '' );
			$v3_secret_key = (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY, '' );

			$v3_current_fp = lgre_recaptcha_keys_fingerprint( $v3_site_key, $v3_secret_key );
			$v3_stored_fp  = (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT, '' );

			if ( '' === $v3_stored_fp || ! hash_equals( $v3_stored_fp, $v3_current_fp ) ) {
				lgre_set_recaptcha_v3_verification_state( false );
			}
		}
	}
}
add_action( 'admin_init', 'lgre_admin_validate_recaptcha_fingerprint' );

if ( ! function_exists( 'lgre_admin_get_sanitized_remote_ip' ) ) {
	/**
	 * Reads the direct peer address for a settings-page verification request.
	 *
	 * @return string Validated address or an empty string.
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

if ( ! function_exists( 'lgre_admin_persist_recaptcha_option_set' ) ) {
	/**
	 * Publishes the complete reCAPTCHA configuration in a single option write.
	 *
	 * @param array<string, string> $expected      Settings to replace.
	 * @param string|null           $failed_option Receives the option name on failure.
	 * @param-out string $failed_option Option name on write failure, otherwise an empty string.
	 * @return bool Whether the complete configuration was stored.
	 */
	function lgre_admin_persist_recaptcha_option_set( array $expected, &$failed_option = null ) {
		$settings = array_replace( lgre_get_recaptcha_settings(), $expected );
		update_option( LGRE_OPTION_RECAPTCHA_SETTINGS, $settings, false );

		if ( get_option( LGRE_OPTION_RECAPTCHA_SETTINGS ) !== $settings ) {
			$failed_option = LGRE_OPTION_RECAPTCHA_SETTINGS;
			return false;
		}

		$failed_option = '';
		return true;
	}
}

if ( ! function_exists( 'lgre_admin_persist_recaptcha_v2_activation' ) ) {
	/**
	 * Stores a verified v2 key pair and activates v2 protection.
	 *
	 * @param string $site_key    Verified public site key.
	 * @param string $secret_key  Verified private key.
	 * @param string $fingerprint Fingerprint of the verified key pair.
	 * @return bool Whether the activation options were stored successfully.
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
				LGRE_OPTION_RECAPTCHA_V3_SITE_KEY          => '',
				LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY        => '',
				LGRE_OPTION_RECAPTCHA_V3_VERIFIED          => '0',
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
	 * Stores a verified v3 key pair and score threshold and activates v3 protection.
	 *
	 * @param string|null       $site_key        Verified public site key.
	 * @param string|null       $secret_key      Verified private key.
	 * @param float|string|null $score_threshold Score required to accept v3 tokens.
	 * @param string|null       $fingerprint     Fingerprint of the verified key pair.
	 * @param string|null       $failed_option   Receives the name of the first option that failed.
	 * @param-out string $failed_option Option name on write failure, otherwise an empty string.
	 * @return bool Whether the activation options were stored successfully.
	 */
	function lgre_admin_persist_recaptcha_v3_activation( $site_key = null, $secret_key = null, $score_threshold = null, $fingerprint = null, &$failed_option = null ) {
		$failed_option = '';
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

		$site_key   = null === $site_key ? (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY, '' ) : (string) $site_key;
		$secret_key = null === $secret_key ? (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY, '' ) : (string) $secret_key;

		if ( null === $score_threshold ) {
			$score_threshold = lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD, defined( 'LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD' ) ? LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD : '0.5' );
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
				LGRE_OPTION_RECAPTCHA_V3_SITE_KEY          => $site_key,
				LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY        => $secret_key,
				LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD   => (string) $score_threshold,
				LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT => $fingerprint,
				LGRE_OPTION_RECAPTCHA_V3_VERIFIED          => '1',
				LGRE_OPTION_SITE_KEY                       => '',
				LGRE_OPTION_SECRET_KEY                     => '',
				LGRE_OPTION_RECAPTCHA_VERIFIED             => '0',
				LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT => '',
				LGRE_OPTION_RECAPTCHA_CONFIG_TYPE          => LGRE_RECAPTCHA_TYPE_V3,
				LGRE_OPTION_RECAPTCHA_ENABLED              => '1',
				LGRE_OPTION_RECAPTCHA_TYPE                 => LGRE_RECAPTCHA_TYPE_V3,
			),
			$failed_option
		);
	}
}

if ( ! function_exists( 'lgre_ajax_verify_recaptcha_admin' ) ) {
	/**
	 * Handles the administrator's v2 credential verification request.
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
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- The shared validator checks type, unslashes, and validates the token before use.
		$token = lgre_validate_recaptcha_token( $_POST['token'] ?? null, true );

		$site_key   = substr( $site_key, 0, 200 );
		$secret_key = substr( $secret_key, 0, 200 );

		if ( '' === $site_key || '' === $secret_key ) {
			wp_send_json_error(
				array( 'message' => __( 'Please enter both Site Key and Secret Key.', 'webart-login-shield-recaptcha' ) ),
				400
			);
		}

		if ( is_wp_error( $token ) ) {
			wp_send_json_error(
				array(
					'message' => 'lgre_recaptcha_missing' === $token->get_error_code()
						? __( 'reCAPTCHA response is missing. Please complete the verification checkbox.', 'webart-login-shield-recaptcha' )
						: $token->get_error_message(),
				),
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
					'message'             => isset( $result['message'] )
						? (string) $result['message']
						: __( 'Verification succeeded. reCAPTCHA has been enabled.', 'webart-login-shield-recaptcha' ),
					'recaptchaEnabled'    => '1',
					'recaptchaType'       => defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox',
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
	 * Handles the administrator's v3 credential and score verification request.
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
		$score_threshold = isset( $_POST['scoreThreshold'] ) ? sanitize_text_field( wp_unslash( $_POST['scoreThreshold'] ) ) : '';
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- The shared validator checks type, unslashes, and validates the token before use.
		$token = lgre_validate_recaptcha_token( $_POST['token'] ?? null, true );

		$site_key   = substr( $site_key, 0, 200 );
		$secret_key = substr( $secret_key, 0, 200 );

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

		if ( is_wp_error( $token ) ) {
			wp_send_json_error(
				array(
					'message' => 'lgre_recaptcha_missing' === $token->get_error_code()
						? __( 'reCAPTCHA v3 response is missing. Please try again.', 'webart-login-shield-recaptcha' )
						: $token->get_error_message(),
				),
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

			$failed_option = '';
			if ( ! lgre_admin_persist_recaptcha_v3_activation( $site_key, $secret_key, $score_threshold, $fingerprint, $failed_option ) ) {
				wp_send_json_error(
					array( 'message' => __( 'Verification succeeded, but reCAPTCHA v3 could not be enabled. Please try again.', 'webart-login-shield-recaptcha' ) . ( '' !== $failed_option ? ' [' . $failed_option . ']' : '' ) ),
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
					'message'             => isset( $result['message'] ) && '' !== (string) $result['message']
						? (string) $result['message']
						: __( 'Verification succeeded. reCAPTCHA v3 has been enabled.', 'webart-login-shield-recaptcha' ),
					'score'               => isset( $result['score'] ) ? (float) $result['score'] : 0,
					'recaptchaEnabled'    => '1',
					'recaptchaType'       => defined( 'LGRE_RECAPTCHA_TYPE_V3' ) ? LGRE_RECAPTCHA_TYPE_V3 : 'v3_score',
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
