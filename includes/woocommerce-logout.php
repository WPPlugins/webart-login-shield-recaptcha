<?php
/**
 * Applies the configured post-logout redirect to WooCommerce customers.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_wc_logout_initialize' ) ) {
	/**
	 * Registers the configured logout redirect for WooCommerce.
	 */
	function lgre_wc_logout_initialize() {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}

		add_filter( 'woocommerce_logout_default_redirect_url', 'lgre_wc_logout_redirect_url' );
	}
}
add_action( 'init', 'lgre_wc_logout_initialize', 20 );

if ( ! function_exists( 'lgre_wc_logout_redirect_url' ) ) {
	/**
	 * Uses the configured WooCommerce logout destination when it passes redirect validation.
	 *
	 * @param string $default_url Default destination provided by WooCommerce.
	 * @return string The safe logout destination or the default URL.
	 */
	function lgre_wc_logout_redirect_url( $default_url ) {
		$url = get_option( 'lgre_wc_logout_redirect_url', '' );
		if ( ! is_string( $url ) ) {
			return $default_url;
		}

		$url = trim( $url );
		if ( '' === $url || 0 === strpos( $url, '//' ) || false !== strpos( $url, '\\' ) ) {
			return $default_url;
		}

		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return $default_url;
		}

		if ( isset( $parts['host'] ) ) {
			$home_host = wp_parse_url( home_url(), PHP_URL_HOST );
			if ( ! is_string( $home_host ) || '' === $home_host || 0 !== strcasecmp( $parts['host'], $home_host ) ) {
				return $default_url;
			}
		} elseif ( '/' !== substr( $url, 0, 1 ) || isset( $parts['scheme'] ) ) {
			return $default_url;
		}

		$validated = wp_validate_redirect( $url, '' );
		return '' !== $validated ? $validated : $default_url;
	}
}
