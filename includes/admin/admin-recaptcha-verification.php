<?php
/**
 * Admin-only reCAPTCHA verification (AJAX + key fingerprint) for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

if ( ! defined( 'LGRE_TEXT_DOMAIN' ) ) {
    define( 'LGRE_TEXT_DOMAIN', 'webart-login-shield-recaptcha' );
}

if ( ! function_exists( 'lgre_verify_recaptcha_token' ) ) {
    /**
     * Verify a reCAPTCHA token against Google's siteverify endpoint.
     *
     * @param string $token      Token from reCAPTCHA widget.
     * @param string $secret_key reCAPTCHA secret key.
     * @param string $remote_ip  Optional requester IP.
     * @return array{success:bool, message?:string}
     */
    function lgre_verify_recaptcha_token( $token, $secret_key, $remote_ip = '' ) {
        $token      = is_string( $token ) ? trim( $token ) : '';
        $secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';
        $remote_ip  = is_string( $remote_ip ) ? trim( $remote_ip ) : '';

        if ( '' === $token || '' === $secret_key ) {
            return array(
                'success' => false,
                'message' => __( 'Verification failed. Missing token or secret key.', 'webart-login-shield-recaptcha' ),
            );
        }

        $body = array(
            'secret'   => $secret_key,
            'response' => $token,
        );

        if ( '' !== $remote_ip && false !== filter_var( $remote_ip, FILTER_VALIDATE_IP ) ) {
            $body['remoteip'] = $remote_ip;
        }

        // HARDENING: Enforce SSL verification.
        $response = wp_remote_post(
            'https://www.google.com/recaptcha/api/siteverify',
            array(
                'timeout'     => 5,
                'redirection' => 0,
                'user-agent'  => 'Web-Art Login Shield with reCAPTCHA (WordPress)',
                'body'        => $body,
                'sslverify'   => true,
            )
        );

        if ( is_wp_error( $response ) ) {
            return array(
                'success' => false,
                'message' => __( 'Could not contact the reCAPTCHA verification server.', 'webart-login-shield-recaptcha' ),
            );
        }

        if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
            return array(
                'success' => false,
                'message' => __( 'Unexpected response from the reCAPTCHA verification server.', 'webart-login-shield-recaptcha' ),
            );
        }

        $data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
        if ( ! is_array( $data ) ) {
            return array(
                'success' => false,
                'message' => __( 'Invalid response from the reCAPTCHA verification server.', 'webart-login-shield-recaptcha' ),
            );
        }

        if ( ! empty( $data['success'] ) ) {
            return array( 'success' => true );
        }

        return array(
            'success' => false,
            'message' => __( 'Verification failed. Please check your keys and allowed domains in Google reCAPTCHA settings.', 'webart-login-shield-recaptcha' ),
        );
    }
}

if ( ! function_exists( 'lgre_recaptcha_keys_fingerprint' ) ) {
    /**
     * Compute a stable fingerprint for the current reCAPTCHA keys.
     *
     * @param string $site_key   Site key.
     * @param string $secret_key Secret key.
     * @return string
     */
    function lgre_recaptcha_keys_fingerprint( $site_key, $secret_key ) {
        $site_key   = is_string( $site_key ) ? trim( $site_key ) : '';
        $secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';
        return hash( 'sha256', $site_key . '|' . $secret_key );
    }
}

if ( ! function_exists( 'lgre_set_recaptcha_verification_state' ) ) {
    /**
     * Persist verification status + (optional) key fingerprint.
     *
     * @param bool   $verified    Verified flag.
     * @param string $fingerprint Optional fingerprint string.
     * @return void
     */
    function lgre_set_recaptcha_verification_state( $verified, $fingerprint = '' ) {
        if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) ) {
            return;
        }

        update_option( LGRE_OPTION_RECAPTCHA_VERIFIED, $verified ? '1' : '0', false );

        if ( defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ) {
            update_option(
                LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT,
                $verified ? (string) $fingerprint : '',
                false
            );
        }
    }
}

if ( ! function_exists( 'lgre_admin_validate_recaptcha_fingerprint' ) ) {
    /**
     * On admin init, invalidate verification if keys changed since last successful verification.
     *
     * @return void
     */
    function lgre_admin_validate_recaptcha_fingerprint() {
        if ( ! is_admin() || ! current_user_can( 'manage_options' ) ) {
            return;
        }

        if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) ) {
            return;
        }

        $verified = ( '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' ) );
        if ( ! $verified ) {
            return;
        }

        if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ) {
            return;
        }

        if ( ! defined( 'LGRE_OPTION_SITE_KEY' ) || ! defined( 'LGRE_OPTION_SECRET_KEY' ) ) {
            return;
        }

        $site_key   = (string) get_option( LGRE_OPTION_SITE_KEY, '' );
        $secret_key = (string) get_option( LGRE_OPTION_SECRET_KEY, '' );

        $current_fp = lgre_recaptcha_keys_fingerprint( $site_key, $secret_key );
        $stored_fp  = (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, '' );

        if ( '' === $stored_fp || ! hash_equals( $stored_fp, $current_fp ) ) {
            lgre_set_recaptcha_verification_state( false );
        }
    }
}
add_action( 'admin_init', 'lgre_admin_validate_recaptcha_fingerprint' );

if ( ! function_exists( 'lgre_ajax_verify_recaptcha_admin' ) ) {
    /**
     * AJAX handler: verify reCAPTCHA configuration from the admin settings screen.
     *
     * @return void
     */
    function lgre_ajax_verify_recaptcha_admin() {
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error(
                array( 'message' => __( 'Access denied.', 'webart-login-shield-recaptcha' ) ),
                403
            );
        }

        check_ajax_referer( 'lgre_admin_nonce', 'nonce' );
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

        // HARDENING: Reliable data capture with unslashing to satisfy WPCS validator
        $site_key   = isset( $_POST['siteKey'] ) ? sanitize_text_field( wp_unslash( $_POST['siteKey'] ) ) : '';
        $secret_key = isset( $_POST['secretKey'] ) ? sanitize_text_field( wp_unslash( $_POST['secretKey'] ) ) : '';
        $token      = isset( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : '';

        // HARDENING (1): Length limits to mitigate storage/processing DoS via oversized strings.
        $site_key   = substr( $site_key, 0, 200 );
        $secret_key = substr( $secret_key, 0, 200 );
        $token      = substr( $token, 0, 4000 );

        if ( '' === $site_key || '' === $secret_key ) {
            wp_send_json_error(
                array( 'message' => __( 'Please enter both Site Key and Secret Key.', 'webart-login-shield-recaptcha' ) ),
                400
            );
        }

        if ( '' === $token ) {
            wp_send_json_error(
                array( 'message' => __( 'reCAPTCHA response is missing. Please complete the verification checkbox.', 'webart-login-shield-recaptcha' ) ),
                400
            );
        }

        // HARDENING (2): Validate + bound remote IP before using it (and before logging).
        $remote_ip_raw = function_exists( 'lgre_get_client_ip' ) ? lgre_get_client_ip() : '';
        $remote_ip_raw = is_string( $remote_ip_raw ) ? trim( $remote_ip_raw ) : '';
        $remote_ip_raw = sanitize_text_field( $remote_ip_raw );
        $remote_ip_raw = substr( $remote_ip_raw, 0, 45 );

        $remote_ip = ( '' !== $remote_ip_raw && false !== filter_var( $remote_ip_raw, FILTER_VALIDATE_IP ) )
            ? $remote_ip_raw
            : '';

        $result = lgre_verify_recaptcha_token( $token, $secret_key, $remote_ip );

        if ( ! empty( $result['success'] ) ) {
            update_option( LGRE_OPTION_SITE_KEY, (string) $site_key, false );
            update_option( LGRE_OPTION_SECRET_KEY, (string) $secret_key, false );

            $fingerprint = lgre_recaptcha_keys_fingerprint( $site_key, $secret_key );
            lgre_set_recaptcha_verification_state( true, $fingerprint );

            update_option( LGRE_OPTION_RECAPTCHA_ENABLED, '1', false );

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
                    'message' => isset( $result['message'] )
                        ? (string) $result['message']
                        : __( 'Verification succeeded. reCAPTCHA has been enabled.', 'webart-login-shield-recaptcha' ),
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

if ( ! has_action( 'wp_ajax_lgre_verify_recaptcha_admin', 'lgre_ajax_verify_recaptcha_admin' ) ) {
    add_action( 'wp_ajax_lgre_verify_recaptcha_admin', 'lgre_ajax_verify_recaptcha_admin' );
}
