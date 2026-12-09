<?php
/**
 * Adds reCAPTCHA validation to the WooCommerce lost password form.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_wc_password_reset_initialize' ) ) {
	/**
	 * Registers the WooCommerce recovery form CAPTCHA field and validation action.
	 */
	function lgre_wc_password_reset_initialize() {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}

		add_action( 'woocommerce_lostpassword_form', 'lgre_wc_password_reset_render_recaptcha' );
		add_action( 'lostpassword_post', 'lgre_wc_password_reset_validate_recaptcha' );
	}
}
add_action( 'init', 'lgre_wc_password_reset_initialize', 20 );

if ( ! function_exists( 'lgre_wc_password_reset_is_request' ) ) {
	/**
	 * Checks the WooCommerce lost password request marker and nonce.
	 *
	 * @return bool Whether this is a valid WooCommerce lost password request.
	 */
	function lgre_wc_password_reset_is_request() {
		if ( ! doing_action( 'wp_loaded' ) || ! isset( $_POST['wc_reset_password'], $_POST['user_login'] ) ) {
			return false;
		}

		if ( ! is_string( $_POST['wc_reset_password'] ) || ! is_string( $_POST['user_login'] ) ) {
			return false;
		}

		// Match the WooCommerce form handler's source and precedence for the nonce.
		$nonce = '';
		if ( isset( $_REQUEST['woocommerce-lost-password-nonce'] ) ) {
			if ( ! is_string( $_REQUEST['woocommerce-lost-password-nonce'] ) ) {
				return false;
			}
			$nonce = sanitize_text_field( wp_unslash( $_REQUEST['woocommerce-lost-password-nonce'] ) );
		} elseif ( isset( $_REQUEST['_wpnonce'] ) && is_string( $_REQUEST['_wpnonce'] ) ) {
			$nonce = sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) );
		}

		if ( '' === $nonce || false === wp_verify_nonce( $nonce, 'lost_password' ) ) {
			return false;
		}
		return true;
	}
}

if ( ! function_exists( 'lgre_wc_password_reset_render_recaptcha' ) ) {
	/**
	 * Renders the CAPTCHA field on the WooCommerce lost password form.
	 */
	function lgre_wc_password_reset_render_recaptcha() {
		if ( ! lgre_form_recaptcha_context_is_enabled( 'wc_password_reset' ) ) {
			return;
		}

		$config = lgre_form_recaptcha_get_public_config( 'wc_password_reset' );
		if ( empty( $config ) ) {
			return;
		}

		lgre_enqueue_recaptcha_ip_policy();

		if ( ! wp_script_is( 'lgre-wc-password-reset-recaptcha', 'enqueued' ) ) {
			$script_path    = LGRE_PLUGIN_DIR . 'assets/js/woocommerce-password-reset.js';
			$script_version = is_file( $script_path ) ? LGRE_VERSION . '.' . (string) filemtime( $script_path ) : LGRE_VERSION;
			wp_enqueue_script(
				'lgre-wc-password-reset-recaptcha',
				LGRE_PLUGIN_URL . 'assets/js/woocommerce-password-reset.js',
				array( 'lgre-recaptcha-ip-policy' ),
				$script_version,
				true
			);

			wp_localize_script(
				'lgre-wc-password-reset-recaptcha',
				'LGREWooPasswordResetRecaptcha',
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

		$alignment = get_option( 'lgre_wc_password_reset_align', 'left' );
		$alignment = is_string( $alignment ) && in_array( $alignment, array( 'left', 'center', 'right' ), true ) ? $alignment : 'left';

		if ( 'v2' === $config['type'] ) {
			echo '<div class="lgre-wc-password-reset-captcha lgre-v2-container" hidden data-lgre-wc-password-reset="1">';
			echo '<div class="lgre-wc-password-reset-widget lgre-v2-widget lgre-align-' . esc_attr( $alignment ) . '"></div>';
		} else {
			echo '<div class="lgre-wc-password-reset-captcha" data-lgre-wc-password-reset="1" style="margin:8px 0;">';
		}
		echo '<input type="hidden" name="' . esc_attr( $config['tokenName'] ) . '" value="" />';
		echo '</div>';
	}
}

if ( ! function_exists( 'lgre_wc_password_reset_validate_recaptcha' ) ) {
	/**
	 * Adds a CAPTCHA refusal to the recovery error object before email delivery.
	 *
	 * @param WP_Error $errors Errors gathered during WooCommerce password recovery.
	 */
	function lgre_wc_password_reset_validate_recaptcha( $errors ) {
		if ( ! $errors instanceof WP_Error || ! lgre_form_recaptcha_should_protect( 'wc_password_reset' ) || ! lgre_wc_password_reset_is_request() ) {
			return;
		}

		$result = lgre_form_recaptcha_verify_token( 'wc_password_reset', lgre_form_recaptcha_posted_token(), lgre_get_client_ip() );
		if ( is_wp_error( $result ) ) {
			$errors->add( $result->get_error_code(), $result->get_error_message() );
		}
	}
}
