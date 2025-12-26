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

        if ( ! is_array( $methods ) || empty( $methods ) ) {
            return $methods;
        }

        // Defense-in-depth: ensure we only act in XML-RPC context.
        if ( defined( 'XMLRPC_REQUEST' ) && ! XMLRPC_REQUEST ) {
            return $methods;
        }

        // Check if our helper functions exist (safety first) and if protection is enabled.
        if ( ! function_exists( 'lgre_login_protect_enabled' ) || ! lgre_login_protect_enabled() ) {
            return $methods;
        }

        if ( ! function_exists( 'lgre_is_xmlrpc_protection_enabled' ) || ! lgre_is_xmlrpc_protection_enabled() ) {
            return $methods;
        }

        /**
         * HARDENING: Remove the specific methods used for brute force (multicall) and DDoS (pingback).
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

// HARDENING: Priority 1000 to ensure we run LAST and override other plugins' additions.
add_filter( 'xmlrpc_methods', 'lgre_harden_xmlrpc_methods', 1000 );
