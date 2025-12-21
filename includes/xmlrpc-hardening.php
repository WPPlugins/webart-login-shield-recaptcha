<?php
/**
 * XML-RPC hardening for Web-Art Login Shield with reCAPTCHA.
 *
 * Disables a small set of high-risk XML-RPC methods via the xmlrpc_methods filter
 * only when Login Protect is enabled and XML-RPC protection is enabled.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_harden_xmlrpc_methods' ) ) {
	/**
	 * Remove high-risk XML-RPC methods.
	 *
	 * @param array $methods List of registered XML-RPC methods.
	 * @return array
	 */
	function lgre_harden_xmlrpc_methods( $methods ) {

		if ( ! is_array( $methods ) ) {
			return $methods;
		}

		if ( ! function_exists( 'lgre_login_protect_enabled' ) || ! lgre_login_protect_enabled() ) {
			return $methods;
		}

		if ( ! function_exists( 'lgre_is_xmlrpc_protection_enabled' ) || ! lgre_is_xmlrpc_protection_enabled() ) {
			return $methods;
		}

		unset(
			$methods['pingback.ping'],
			$methods['pingback.extensions.getPingbacks'],
			$methods['system.multicall']
		);

		return $methods;
	}
}

add_filter( 'xmlrpc_methods', 'lgre_harden_xmlrpc_methods', 9 );
