<?php
/**
 * Adds reCAPTCHA validation to the WooCommerce customer registration form.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_wc_registration_initialize' ) ) {
	/**
	 * Registers the WooCommerce customer registration CAPTCHA field and validation filter.
	 */
	function lgre_wc_registration_initialize() {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}

		add_action( 'woocommerce_register_form', 'lgre_wc_registration_render_recaptcha' );
		add_filter( 'woocommerce_process_registration_errors', 'lgre_wc_registration_validate_recaptcha', 10, 4 );
	}
}
add_action( 'init', 'lgre_wc_registration_initialize', 20 );

if ( ! function_exists( 'lgre_wc_registration_render_recaptcha' ) ) {
	/**
	 * Renders the CAPTCHA field on a protected WooCommerce registration form.
	 */
	function lgre_wc_registration_render_recaptcha() {
		if ( ! lgre_form_recaptcha_context_is_enabled( 'wc_registration' ) ) {
			return;
		}

		$config = lgre_form_recaptcha_get_public_config( 'wc_registration' );
		if ( empty( $config ) ) {
			return;
		}

		lgre_enqueue_recaptcha_ip_policy();

		if ( ! wp_script_is( 'lgre-wc-registration-recaptcha', 'enqueued' ) ) {
			$script_path    = LGRE_PLUGIN_DIR . 'assets/js/woocommerce-registration.js';
			$script_version = is_file( $script_path ) ? LGRE_VERSION . '.' . (string) filemtime( $script_path ) : LGRE_VERSION;
			wp_enqueue_script(
				'lgre-wc-registration-recaptcha',
				LGRE_PLUGIN_URL . 'assets/js/woocommerce-registration.js',
				array( 'lgre-recaptcha-ip-policy' ),
				$script_version,
				true
			);

			wp_localize_script(
				'lgre-wc-registration-recaptcha',
				'LGREWooRegistrationRecaptcha',
				array(
					'siteKey'        => $config['siteKey'],
					'type'           => $config['type'],
					'action'         => $config['action'],
					'tokenName'      => $config['tokenName'],
					'errorMessage'   => __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
					'missingMessage' => __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' ),
				)
			);
		}

		$type      = $config['type'];
		$alignment = get_option( 'lgre_wc_registration_align', 'left' );
		$alignment = is_string( $alignment ) && in_array( $alignment, array( 'left', 'center', 'right' ), true ) ? $alignment : 'left';

		if ( 'v2' === $type ) {
			echo '<div class="lgre-wc-registration-captcha lgre-v2-container" hidden data-lgre-wc-registration="1">';
			echo '<div class="lgre-wc-registration-widget lgre-v2-widget lgre-align-' . esc_attr( $alignment ) . '"></div>';
		} else {
			echo '<div class="lgre-wc-registration-captcha" data-lgre-wc-registration="1">';
		}

		echo '<input type="hidden" name="' . esc_attr( $config['tokenName'] ) . '" value="" />';
		echo '</div>';
	}
}

if ( ! function_exists( 'lgre_wc_registration_validate_recaptcha' ) ) {
	/**
	 * Adds a reCAPTCHA failure to WooCommerce customer registration errors.
	 *
	 * @param WP_Error $errors   Errors collected by WooCommerce.
	 * @param string   $username Submitted username from the WooCommerce filter.
	 * @param string   $password Submitted password from the WooCommerce filter.
	 * @param string   $email    Submitted email from the WooCommerce filter.
	 * @return WP_Error Registration errors after the CAPTCHA check.
	 */
	function lgre_wc_registration_validate_recaptcha( $errors, $username, $password, $email ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed, VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable -- WooCommerce filter signature.
		if ( ! $errors instanceof WP_Error || ! lgre_form_recaptcha_should_protect( 'wc_registration' ) ) {
			return $errors;
		}

		$result = lgre_form_recaptcha_verify_token( 'wc_registration', lgre_form_recaptcha_posted_token(), lgre_get_client_ip() );
		if ( is_wp_error( $result ) ) {
			$errors->add( $result->get_error_code(), $result->get_error_message() );
		}

		return $errors;
	}
}
