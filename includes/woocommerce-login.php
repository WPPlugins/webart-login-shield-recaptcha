<?php
/**
 * Adds reCAPTCHA validation to the WooCommerce customer login form.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_wc_login_initialize' ) ) {
	/**
	 * Registers the WooCommerce customer login CAPTCHA field and validation filter.
	 */
	function lgre_wc_login_initialize() {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}

		add_action( 'woocommerce_login_form', 'lgre_wc_login_render_recaptcha' );
		add_filter( 'woocommerce_process_login_errors', 'lgre_wc_login_validate_recaptcha' );
	}
}
add_action( 'init', 'lgre_wc_login_initialize', 20 );

if ( ! function_exists( 'lgre_wc_login_render_recaptcha' ) ) {
	/**
	 * Renders the CAPTCHA field on a protected WooCommerce customer login form.
	 */
	function lgre_wc_login_render_recaptcha() {
		if ( ! lgre_form_recaptcha_context_is_enabled( 'wc_login' ) ) {
			return;
		}

		$config = lgre_form_recaptcha_get_public_config( 'wc_login' );
		if ( empty( $config ) ) {
			return;
		}

		lgre_enqueue_recaptcha_ip_policy();

		if ( ! wp_script_is( 'lgre-wc-login-recaptcha', 'enqueued' ) ) {
			$script_path    = LGRE_PLUGIN_DIR . 'assets/js/woocommerce-login.js';
			$script_version = is_file( $script_path ) ? LGRE_VERSION . '.' . (string) filemtime( $script_path ) : LGRE_VERSION;
			wp_enqueue_script(
				'lgre-wc-login-recaptcha',
				LGRE_PLUGIN_URL . 'assets/js/woocommerce-login.js',
				array( 'lgre-recaptcha-ip-policy' ),
				$script_version,
				true
			);

			wp_localize_script(
				'lgre-wc-login-recaptcha',
				'LGREWooLoginRecaptcha',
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
		$alignment = get_option( 'lgre_wc_login_align', 'left' );
		$alignment = is_string( $alignment ) && in_array( $alignment, array( 'left', 'center', 'right' ), true ) ? $alignment : 'left';

		if ( 'v2' === $type ) {
			echo '<div class="lgre-wc-login-captcha lgre-v2-container" hidden data-lgre-wc-login="1">';
			echo '<div class="lgre-wc-login-widget lgre-v2-widget lgre-align-' . esc_attr( $alignment ) . '"></div>';
		} else {
			echo '<div class="lgre-wc-login-captcha" data-lgre-wc-login="1" hidden>';
		}

		echo '<input type="hidden" name="' . esc_attr( $config['tokenName'] ) . '" value="" />';
		echo '</div>';
	}
}

if ( ! function_exists( 'lgre_wc_login_validate_recaptcha' ) ) {
	/**
	 * Adds a CAPTCHA failure to the WooCommerce customer login errors.
	 *
	 * @param WP_Error $errors Errors provided by WooCommerce.
	 * @return WP_Error Login errors after the CAPTCHA check.
	 */
	function lgre_wc_login_validate_recaptcha( $errors ) {
		if ( ! $errors instanceof WP_Error || ! lgre_form_recaptcha_should_protect( 'wc_login' ) ) {
			return $errors;
		}

		$result = lgre_form_recaptcha_verify_token( 'wc_login', lgre_form_recaptcha_posted_token(), lgre_get_client_ip() );
		if ( is_wp_error( $result ) ) {
			$errors->add( $result->get_error_code(), $result->get_error_message() );
		}

		return $errors;
	}
}
