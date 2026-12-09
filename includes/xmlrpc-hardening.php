<?php
/**
 * Registers XML-RPC method restrictions and the Login Shield server class.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_harden_xmlrpc_methods' ) ) {
	/**
	 * Removes blocked XML-RPC methods from the available call map.
	 *
	 * @param array $methods XML-RPC method callbacks registered so far.
	 * @return array Filtered map of XML-RPC methods.
	 */
	function lgre_harden_xmlrpc_methods( $methods ) {

		if ( ! is_array( $methods ) || empty( $methods ) ) {
			return $methods;
		}

		if ( defined( 'XMLRPC_REQUEST' ) && ! XMLRPC_REQUEST ) {
			return $methods;
		}

		if ( ! function_exists( 'lgre_login_protect_enabled' ) || ! lgre_login_protect_enabled() ) {
			return $methods;
		}

		if ( ! function_exists( 'lgre_is_xmlrpc_protection_enabled' ) || ! lgre_is_xmlrpc_protection_enabled() ) {
			return $methods;
		}

		/**
		 * Remove the specific methods used for brute force (multicall) and DDoS (pingback).
		 * Filter allows safe extension without editing this file.
		 *
		 * @param string[] $blocked_methods
		 */
		$blocked_methods = array(
			'pingback.ping',
			'pingback.extensions.getPingbacks',
			'system.multicall',
		);

		$blocked_methods = apply_filters( 'lgre_xmlrpc_blocked_methods', $blocked_methods );

		if ( is_array( $blocked_methods ) ) {
			foreach ( $blocked_methods as $method_name ) {
				$method_name = is_string( $method_name ) ? trim( $method_name ) : '';
				if ( '' === $method_name ) {
					continue;
				}
				unset( $methods[ $method_name ] );
			}
		}

		return $methods;
	}
}

// Run late to remove blocked methods added by earlier filters.
add_filter( 'xmlrpc_methods', 'lgre_harden_xmlrpc_methods', 1000 );

add_filter(
	'wp_xmlrpc_server_class',
	static function ( $server_class ) {
		if ( 'wp_xmlrpc_server' !== $server_class
			|| ! class_exists( 'wp_xmlrpc_server', false )
			|| ! function_exists( 'lgre_login_protect_enabled' ) || ! lgre_login_protect_enabled()
			|| ! function_exists( 'lgre_is_xmlrpc_protection_enabled' ) || ! lgre_is_xmlrpc_protection_enabled() ) {
			return $server_class;
		}

		require_once __DIR__ . '/class-lgre-xmlrpc-server.php';
		return 'LGRE_XMLRPC_Server';
	},
	PHP_INT_MAX
);
