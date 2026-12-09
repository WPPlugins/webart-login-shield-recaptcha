<?php
/**
 * Shares reCAPTCHA configuration and verification across public form integrations.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_form_recaptcha_contexts' ) ) {
	/**
	 * Lists settings and expected Google actions for the supported public forms.
	 *
	 * @return array Form configurations keyed by context.
	 */
	function lgre_form_recaptcha_contexts() {
		return array(
			'wp_registration'   => array(
				'option' => 'lgre_wp_registration_recaptcha_enabled',
				'action' => 'wp_register',
			),
			'wc_login'          => array(
				'option' => 'lgre_wc_login_recaptcha_enabled',
				'action' => 'wc_login',
			),
			'wc_registration'   => array(
				'option' => 'lgre_wc_registration_recaptcha_enabled',
				'action' => 'wc_register',
			),
			'wc_password_reset' => array(
				'option' => 'lgre_wc_password_reset_recaptcha_enabled',
				'action' => 'wc_password_reset',
			),
			'wp_comment'        => array(
				'option' => 'lgre_wp_comments_recaptcha_enabled',
				'action' => 'wp_comment',
			),
			'wc_review'         => array(
				'option' => 'lgre_wc_reviews_recaptcha_enabled',
				'action' => 'wc_review',
			),
		);
	}
}

if ( ! function_exists( 'lgre_form_recaptcha_get_context' ) ) {
	/**
	 * Looks up the settings for one public form context.
	 *
	 * @param mixed $context Form context to look up.
	 * @return array Form settings, or an empty array for an unknown context.
	 */
	function lgre_form_recaptcha_get_context( $context ) {
		if ( ! is_string( $context ) ) {
			return array();
		}

		$contexts = lgre_form_recaptcha_contexts();
		return isset( $contexts[ $context ] ) ? $contexts[ $context ] : array();
	}
}

if ( ! function_exists( 'lgre_form_recaptcha_context_is_enabled' ) ) {
	/**
	 * Checks configuration and integration prerequisites for the selected form.
	 *
	 * @param mixed $context Form context to look up.
	 * @return bool Whether the form has active reCAPTCHA protection.
	 */
	function lgre_form_recaptcha_context_is_enabled( $context ) {
		$settings = lgre_form_recaptcha_get_context( $context );
		if ( empty( $settings ) ) {
			return false;
		}

		if ( '1' !== (string) get_option( $settings['option'], '0' ) || ! lgre_is_recaptcha_enabled() ) {
			return false;
		}

		if ( 'wp_registration' === $context && ( is_multisite() || ! get_option( 'users_can_register' ) ) ) {
			return false;
		}

		if ( 'wc_review' === $context && ( ! function_exists( 'wc_reviews_enabled' ) || ! wc_reviews_enabled() ) ) {
			return false;
		}

		return true;
	}
}

if ( ! function_exists( 'lgre_form_recaptcha_should_protect' ) ) {
	/**
	 * Checks whether the current client needs reCAPTCHA on the selected form.
	 *
	 * @param mixed $context Form context to look up.
	 * @return bool Whether validation is required for this client.
	 */
	function lgre_form_recaptcha_should_protect( $context ) {
		return lgre_form_recaptcha_context_is_enabled( $context )
			&& ! lgre_is_recaptcha_ip_whitelisted( lgre_get_client_ip() );
	}
}

if ( ! function_exists( 'lgre_form_recaptcha_get_public_config' ) ) {
	/**
	 * Builds the browser configuration for a protected form without exposing the secret key.
	 *
	 * @param mixed $context Form context to look up.
	 * @return array Public configuration, or an empty array when unavailable.
	 */
	function lgre_form_recaptcha_get_public_config( $context ) {
		$settings = lgre_form_recaptcha_get_context( $context );
		if ( empty( $settings ) || ! lgre_form_recaptcha_context_is_enabled( $context ) ) {
			return array();
		}

		$site_key   = lgre_get_active_recaptcha_site_key();
		$secret_key = lgre_get_active_recaptcha_secret_key();
		if ( ! is_string( $site_key ) || '' === trim( $site_key ) || ! is_string( $secret_key ) || '' === trim( $secret_key ) ) {
			return array();
		}

		return array(
			'siteKey'   => sanitize_text_field( $site_key ),
			'type'      => lgre_is_recaptcha_v3() ? 'v3' : 'v2',
			'action'    => $settings['action'],
			'tokenName' => 'lgre_form_recaptcha_token',
		);
	}
}

/**
 * Reads the public form token without altering the value that will be validated.
 *
 * @return mixed The unslashed token, or the submitted non-string value for rejection.
 */
function lgre_form_recaptcha_posted_token() {
	// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput -- The form verifier validates the complete token before sending it.
	$token = $_POST['lgre_form_recaptcha_token'] ?? null;
	return is_string( $token ) ? wp_unslash( $token ) : $token;
}

if ( ! function_exists( 'lgre_form_recaptcha_verify_token' ) ) {
	/**
	 * Verifies a token using the action expected for the selected public form.
	 *
	 * @param mixed  $context   Form context to look up.
	 * @param mixed  $token     Submitted reCAPTCHA token.
	 * @param string $remote_ip Client IP address when already resolved.
	 * @return true|WP_Error Verification success or a validation error.
	 */
	function lgre_form_recaptcha_verify_token( $context, $token, $remote_ip = '' ) {
		$settings = lgre_form_recaptcha_get_context( $context );
		if ( empty( $settings ) ) {
			return new WP_Error(
				'lgre_form_recaptcha_invalid_context',
				__( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' )
			);
		}

		$token = lgre_validate_recaptcha_token( $token );
		if ( is_wp_error( $token ) ) {
			return new WP_Error(
				'lgre_recaptcha_missing' === $token->get_error_code() ? 'lgre_form_recaptcha_missing' : 'lgre_form_recaptcha_invalid_token',
				$token->get_error_message()
			);
		}

		if ( ! lgre_is_recaptcha_enabled() ) {
			return new WP_Error(
				'lgre_form_recaptcha_not_configured',
				__( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' )
			);
		}

		$secret_key = lgre_get_active_recaptcha_secret_key();
		if ( ! is_string( $secret_key ) || '' === trim( $secret_key ) ) {
			return new WP_Error(
				'lgre_form_recaptcha_not_configured',
				__( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' )
			);
		}

		$remote_ip = is_string( $remote_ip ) && false !== filter_var( $remote_ip, FILTER_VALIDATE_IP ) ? $remote_ip : '';

		if ( lgre_is_recaptcha_v3() ) {
			$result = lgre_verify_recaptcha_v3_response(
				$token,
				$secret_key,
				$settings['action'],
				lgre_get_recaptcha_v3_score_threshold(),
				$remote_ip
			);
		} else {
			$result = lgre_verify_recaptcha_token( $token, $secret_key, $remote_ip );
		}

		if ( is_array( $result ) && isset( $result['success'] ) && true === $result['success'] && empty( $result['error_codes'] ) ) {
			return true;
		}

		return new WP_Error(
			'lgre_form_recaptcha_failed',
			__( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' )
		);
	}
}
