<?php
/**
 * Privacy policy integration for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_add_privacy_policy_content' ) ) {
	/**
	 * Add privacy policy content to the site privacy policy guide.
	 *
	 * @return void
	 */
	function lgre_add_privacy_policy_content() {
		// Defense-in-depth: should already be admin-only via admin_init, but keep explicit.
		if ( ! is_admin() ) {
			return;
		}

		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}

		static $done = false;
		if ( $done ) {
			return;
		}
		$done = true;

		// Defense-in-depth: enforce https protocol.
		$privacy_url = esc_url( 'https://policies.google.com/privacy', array( 'https' ) );
		$terms_url   = esc_url( 'https://policies.google.com/terms', array( 'https' ) );

		$allowed_html = array(
			'a' => array(
				'href'   => array(),
				'target' => array(),
				'rel'    => array(),
			),
		);

		/* translators: 1: link to Google Privacy Policy, 2: link to Google Terms of Service. */
		$template = __(
			'This plugin can protect login forms using Google reCAPTCHA. When reCAPTCHA is active, a challenge response token (g-recaptcha-response) is sent to Google for validation together with your Secret Key, and your server also sends the visitor IP address (remoteip) when available. Google may collect information about users (such as IP address) to provide and improve the service, fight abuse, and maintain security. The plugin also stores security-related data locally in the WordPress database (such as IP addresses, timestamps of failed attempts and lockouts, and recent protection event log entries) to enforce rate limits and display admin diagnostics. If enabled in the plugin settings, this local plugin data can be removed when the plugin is uninstalled. For more information, please see the <a href="%1$s" target="_blank" rel="noreferrer noopener">Google Privacy Policy</a> and <a href="%2$s" target="_blank" rel="noreferrer noopener">Terms of Service</a>.',
			'webart-login-shield-recaptcha'
		);

		$content = sprintf( $template, $privacy_url, $terms_url );
		$content = wp_kses( $content, $allowed_html );

		wp_add_privacy_policy_content(
			esc_html__( 'Web-Art Login Shield with reCAPTCHA', 'webart-login-shield-recaptcha' ),
			wpautop( $content )
		);
	}
}

add_action( 'admin_init', 'lgre_add_privacy_policy_content' );
