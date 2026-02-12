<?php
/**
 * Helper functions for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

if ( ! function_exists( 'lgre_update_option_noautoload' ) ) {
    /**
     * Update an option while keeping autoload disabled.
     *
     * @param string $option_name Option name.
     * @param mixed  $value       Value to store.
     * @return void
     */
    function lgre_update_option_noautoload( $option_name, $value ) {
        $option_name = is_string( $option_name ) ? trim( $option_name ) : '';
        if ( '' === $option_name ) {
            return;
        }

        $missing  = '__lgre_missing__';
        $existing = get_option( $option_name, $missing );

        if ( $missing === $existing ) {
            if ( true === add_option( $option_name, $value, '', 'no' ) ) {
                return;
            }
        }

        update_option( $option_name, $value, false );
    }
}

if ( ! function_exists( 'lgre_get_site_key' ) ) {
    function lgre_get_site_key() {
        $key = get_option( LGRE_OPTION_SITE_KEY, '' );
        return is_string( $key ) ? trim( $key ) : '';
    }
}

if ( ! function_exists( 'lgre_get_secret_key' ) ) {
    function lgre_get_secret_key() {
        $key = get_option( LGRE_OPTION_SECRET_KEY, '' );
        return is_string( $key ) ? trim( $key ) : '';
    }
}

if ( ! function_exists( 'lgre_is_recaptcha_enabled' ) ) {
    function lgre_is_recaptcha_enabled() {
        $value = get_option( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
        return '1' === (string) $value;
    }
}

if ( ! function_exists( 'lgre_is_elementor_forms_recaptcha_enabled' ) ) {
    function lgre_is_elementor_forms_recaptcha_enabled() {
        $value = get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' );
        return '1' === (string) $value;
    }
}

if ( ! function_exists( 'lgre_get_login_url' ) ) {
    function lgre_get_login_url() {
        $url = get_option( LGRE_OPTION_LOGIN_URL, '' );
        $url = is_string( $url ) ? trim( $url ) : '';
        return ( '' !== $url ) ? esc_url_raw( $url ) : '';
    }
}

if ( ! function_exists( 'lgre_get_logout_redirect_url' ) ) {
    function lgre_get_logout_redirect_url() {
        $url = get_option( LGRE_OPTION_LOGOUT_REDIRECT, '' );
        $url = is_string( $url ) ? trim( $url ) : '';
        return ( '' !== $url ) ? esc_url_raw( $url ) : '';
    }
}

if ( ! function_exists( 'lgre_get_delete_data_flag' ) ) {
    function lgre_get_delete_data_flag() {
        $value = get_option( LGRE_OPTION_DELETE_DATA, '0' );
        return '1' === (string) $value;
    }
}

if ( ! function_exists( 'lgre_login_protect_enabled' ) ) {
    function lgre_login_protect_enabled() {
        $value = get_option( LGRE_OPTION_LOGIN_PROTECT_ENABLED, '0' );
        return '1' === (string) $value;
    }
}

if ( ! function_exists( 'lgre_is_rest_protection_enabled' ) ) {
    function lgre_is_rest_protection_enabled() {
        $value = get_option( LGRE_OPTION_PROTECT_REST, '0' );
        return '1' === (string) $value;
    }
}

if ( ! function_exists( 'lgre_is_xmlrpc_protection_enabled' ) ) {
    function lgre_is_xmlrpc_protection_enabled() {
        $value = get_option( LGRE_OPTION_PROTECT_XMLRPC, '0' );
        return '1' === (string) $value;
    }
}

if ( ! function_exists( 'lgre_get_login_protect_max_attempts' ) ) {
    function lgre_get_login_protect_max_attempts() {
        return absint( get_option( LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS, 5 ) );
    }
}

if ( ! function_exists( 'lgre_get_login_protect_time_window' ) ) {
    function lgre_get_login_protect_time_window() {
        return absint( get_option( LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW, 15 ) );
    }
}

if ( ! function_exists( 'lgre_get_login_protect_lockout_time' ) ) {
    function lgre_get_login_protect_lockout_time() {
        return absint( get_option( LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME, 30 ) );
    }
}

if ( ! function_exists( 'lgre_get_login_protect_message' ) ) {
    function lgre_get_login_protect_message() {
        $stored          = get_option( LGRE_OPTION_LOGIN_PROTECT_MESSAGE, '' );
        $default_message = __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );

        if ( '' === $stored ) {
            return $default_message;
        }

        return is_string( $stored ) ? $stored : $default_message;
    }
}

if ( ! function_exists( 'lgre_get_login_protect_whitelist_raw' ) ) {
    function lgre_get_login_protect_whitelist_raw() {
        $raw = get_option( LGRE_OPTION_LOGIN_PROTECT_WHITELIST, '' );
        $raw = is_string( $raw ) ? $raw : '';

        // HARDENING (1/4): bound textarea size (defense-in-depth).
        if ( strlen( $raw ) > 50000 ) {
            $raw = substr( $raw, 0, 50000 );
        }

        return $raw;
    }
}

if ( ! function_exists( 'lgre_normalize_ip_list' ) ) {
    /**
     * Normalize a newline-separated IP list into valid IPs (exact match only).
     *
     * Supports optional note format: "IP | reason" (reason is ignored for matching).
     *
     * @param string $raw Raw textarea input.
     * @return string[]
     */
    function lgre_normalize_ip_list( $raw ) {
        $lines = preg_split( '/\r\n|\r|\n/', (string) $raw );
        $ips   = array();

        if ( ! is_array( $lines ) ) {
            return array();
        }

        // HARDENING (2/4): bound number of processed entries (defense-in-depth).
        $max_entries = 500;
        $count       = 0;

        foreach ( $lines as $line ) {
            if ( $count >= $max_entries ) {
                break;
            }

            $line = trim( (string) $line );
            if ( '' === $line ) {
                continue;
            }

            $ip = $line;

            if ( false !== strpos( $ip, '|' ) ) {
                $parts = explode( '|', $ip, 2 );
                $ip    = isset( $parts[0] ) ? trim( (string) $parts[0] ) : '';
            }

            $ip = substr( $ip, 0, 45 );

            if ( '' === $ip ) {
                continue;
            }
            if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                continue;
            }

            $ips[] = $ip;
            $count++;
        }

        return $ips;
    }
}

if ( ! function_exists( 'lgre_get_login_protect_whitelisted_ips' ) ) {
    function lgre_get_login_protect_whitelisted_ips() {
        return lgre_normalize_ip_list( lgre_get_login_protect_whitelist_raw() );
    }
}

if ( ! function_exists( 'lgre_is_login_protect_ip_whitelisted' ) ) {
    function lgre_is_login_protect_ip_whitelisted( $ip ) {
        if ( ! is_string( $ip ) || '' === trim( $ip ) ) {
            return false;
        }

        $whitelist = lgre_get_login_protect_whitelisted_ips();
        if ( empty( $whitelist ) ) {
            return false;
        }

        return in_array( $ip, $whitelist, true );
    }
}

if ( ! function_exists( 'lgre_get_whitelisted_ips' ) ) {
    function lgre_get_whitelisted_ips() {
        return lgre_get_login_protect_whitelisted_ips();
    }
}

if ( ! function_exists( 'lgre_is_ip_whitelisted' ) ) {
    function lgre_is_ip_whitelisted( $ip ) {
        return lgre_is_login_protect_ip_whitelisted( $ip );
    }
}

if ( ! function_exists( 'lgre_get_recaptcha_whitelist_raw' ) ) {
    function lgre_get_recaptcha_whitelist_raw() {
        $raw = get_option( LGRE_OPTION_RECAPTCHA_WHITELIST, '' );
        $raw = is_string( $raw ) ? $raw : '';

        // HARDENING (1/4): bound textarea size (defense-in-depth).
        if ( strlen( $raw ) > 50000 ) {
            $raw = substr( $raw, 0, 50000 );
        }

        return $raw;
    }
}

if ( ! function_exists( 'lgre_get_recaptcha_whitelisted_ips' ) ) {
    function lgre_get_recaptcha_whitelisted_ips() {
        return lgre_normalize_ip_list( lgre_get_recaptcha_whitelist_raw() );
    }
}

if ( ! function_exists( 'lgre_is_recaptcha_ip_whitelisted' ) ) {
    function lgre_is_recaptcha_ip_whitelisted( $ip ) {
        if ( ! is_string( $ip ) || '' === trim( $ip ) ) {
            return false;
        }

        $whitelist = lgre_get_recaptcha_whitelisted_ips();
        if ( empty( $whitelist ) ) {
            return false;
        }

        return in_array( $ip, $whitelist, true );
    }
}

if ( ! function_exists( 'lgre_extract_first_valid_ip_from_list' ) ) {
    function lgre_extract_first_valid_ip_from_list( $value ) {
        $value = is_string( $value ) ? trim( $value ) : '';
        if ( '' === $value ) {
            return '';
        }

        // Defense-in-depth: bound header size to avoid pathological payloads.
        if ( strlen( $value ) > 2048 ) {
            $value = substr( $value, 0, 2048 );
        }

        $ip_list = array_map( 'trim', explode( ',', $value ) );

        foreach ( $ip_list as $candidate ) {
            if ( '' === $candidate ) {
                continue;
            }
            if ( false !== filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
                return $candidate;
            }
        }

        return '';
    }
}

if ( ! function_exists( 'lgre_get_client_ip' ) ) {
    /**
     * Resolve the client IP address.
     *
     * Trusts proxy headers only when allowed by the 'lgre_trust_proxy_headers' filter.
     *
     * @return string
     */
    function lgre_get_client_ip() {
        $remote_addr = '';
        if ( isset( $_SERVER['REMOTE_ADDR'] ) ) {
            $remote_addr = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
            $remote_addr = trim( (string) $remote_addr );
        }

        $trust_proxy = (bool) apply_filters( 'lgre_trust_proxy_headers', false, $remote_addr );

        if ( ! $trust_proxy ) {
            if ( '' !== $remote_addr && false !== filter_var( $remote_addr, FILTER_VALIDATE_IP ) ) {
                return (string) apply_filters( 'lgre_get_client_ip', $remote_addr );
            }
            return (string) apply_filters( 'lgre_get_client_ip', '' );
        }

        $x_forwarded_for = '';
        if ( isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
            $x_forwarded_for = sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) );
            $x_forwarded_for = trim( (string) $x_forwarded_for );
        }

        $client_ip = '';
        if ( isset( $_SERVER['HTTP_CLIENT_IP'] ) ) {
            $client_ip = sanitize_text_field( wp_unslash( $_SERVER['HTTP_CLIENT_IP'] ) );
            $client_ip = trim( (string) $client_ip );
        }

        $ip = lgre_extract_first_valid_ip_from_list( $x_forwarded_for );

        if ( '' === $ip ) {
            $ip = lgre_extract_first_valid_ip_from_list( $client_ip );
        }

        if ( '' === $ip && '' !== $remote_addr && false !== filter_var( $remote_addr, FILTER_VALIDATE_IP ) ) {
            $ip = $remote_addr;
        }

        return (string) apply_filters( 'lgre_get_client_ip', $ip );
    }
}

if ( ! function_exists( 'lgre_get_login_protect_state' ) ) {
    function lgre_get_login_protect_state() {
        if ( function_exists( 'lgre_get_raw_login_protect_state' ) ) {
            $state = lgre_get_raw_login_protect_state();
            return is_array( $state ) ? $state : array();
        }

        $state = get_option( LGRE_OPTION_LOGIN_PROTECT_STATE, array() );
        return is_array( $state ) ? $state : array();
    }
}

if ( ! function_exists( 'lgre_save_login_protect_state' ) ) {
    function lgre_save_login_protect_state( array $state ) {
        if ( function_exists( 'lgre_set_raw_login_protect_state' ) ) {
            lgre_set_raw_login_protect_state( $state );
            return;
        }

        lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state );
    }
}

if ( ! function_exists( 'lgre_is_ip_locked' ) ) {
    function lgre_is_ip_locked( $ip ) {
        $ip = is_string( $ip ) ? trim( $ip ) : '';
        if ( '' === $ip ) {
            return false;
        }

        $state = lgre_get_login_protect_state();

        if ( function_exists( 'lgre_is_ip_currently_locked' ) ) {
            return (bool) lgre_is_ip_currently_locked( $ip, $state );
        }

        if ( empty( $state[ $ip ] ) || empty( $state[ $ip ]['lockout_until'] ) ) {
            return false;
        }

        return current_time( 'timestamp' ) < (int) $state[ $ip ]['lockout_until'];
    }
}

if ( ! function_exists( 'lgre_reset_ip_lock' ) ) {
    function lgre_reset_ip_lock( $ip ) {
        $ip    = is_string( $ip ) ? trim( $ip ) : '';
        $state = lgre_get_login_protect_state();

        if ( '' === $ip ) {
            lgre_save_login_protect_state( array() );
            return;
        }

        if ( isset( $state[ $ip ] ) ) {
            unset( $state[ $ip ] );
            lgre_save_login_protect_state( $state );
        }
    }
}

if ( ! function_exists( 'lgre_register_failed_attempt' ) ) {
    function lgre_register_failed_attempt( $ip, $username = null, $email = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed
        $ip       = is_string( $ip ) ? trim( $ip ) : '';
        $username = ( null !== $username ) ? (string) $username : '';

        if ( '' === $ip ) {
            return;
        }

        if ( function_exists( 'lgre_register_failed_login_attempt' ) ) {
            $source = function_exists( 'lgre_get_request_source' ) ? lgre_get_request_source() : 'wp-login';
            lgre_register_failed_login_attempt( $ip, $username, (string) $source );
        }
    }
}

if ( ! function_exists( 'lgre_register_successful_login' ) ) {
    function lgre_register_successful_login( $ip, $username = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found
        $ip = is_string( $ip ) ? trim( $ip ) : '';
        if ( '' === $ip ) {
            return;
        }

        if ( function_exists( 'lgre_reset_login_attempts_for_ip' ) ) {
            lgre_reset_login_attempts_for_ip( $ip );
            return;
        }

        $state = lgre_get_login_protect_state();
        if ( isset( $state[ $ip ] ) ) {
            unset( $state[ $ip ] );
            lgre_save_login_protect_state( $state );
        }
    }
}

if ( ! function_exists( 'lgre_login_blocked' ) ) {
    function lgre_login_blocked( $ip, $username, $source ) {
        lgre_log_event(
            'blocked_login',
            array(
                'ip'       => $ip,
                'username' => (string) $username,
                'source'   => (string) $source,
            )
        );
    }
}

if ( ! function_exists( 'lgre_attempts_remaining' ) ) {
    function lgre_attempts_remaining( $ip ) {
        $max_attempts = (int) lgre_get_login_protect_max_attempts();

        if ( $max_attempts <= 0 ) {
            return null;
        }

        $ip = is_string( $ip ) ? trim( $ip ) : '';
        if ( '' === $ip ) {
            return $max_attempts;
        }

        $state    = lgre_get_login_protect_state();
        $attempts = 0;

        if ( isset( $state[ $ip ] ) && is_array( $state[ $ip ] ) && isset( $state[ $ip ]['attempts'] ) ) {
            $attempts = (int) $state[ $ip ]['attempts'];
        }

        return max( 0, $max_attempts - $attempts );
    }
}

if ( ! function_exists( 'lgre_log_event' ) ) {
    function lgre_log_event( $type, array $data = array() ) {
        $event_log = get_option( LGRE_OPTION_EVENT_LOG, array() );
        $event_log = is_array( $event_log ) ? $event_log : array();

        $type = sanitize_key( (string) $type );

        $event = array(
            'time' => current_time( 'timestamp' ),
            'type' => $type,
        );

        if ( isset( $data['ip'] ) ) {
            $ip = is_string( $data['ip'] ) ? trim( $data['ip'] ) : (string) $data['ip'];

            // HARDENING (3/4): bound stored IP string to avoid log bloat (defense-in-depth).
            if ( strlen( $ip ) > 128 ) {
                $ip = substr( $ip, 0, 128 );
            }

            $event['ip'] = $ip;
        }
        if ( isset( $data['username'] ) ) {
            $event['username'] = sanitize_text_field( substr( (string) $data['username'], 0, 100 ) );
        }
        if ( isset( $data['source'] ) ) {
            $event['source'] = sanitize_key( (string) $data['source'] );
        }

        $event_log[] = $event;

        $max_events = 30;
        if ( $max_events > 0 && count( $event_log ) > $max_events ) {
            $event_log = array_slice( $event_log, -$max_events, null, true );
        }

        lgre_update_option_noautoload( LGRE_OPTION_EVENT_LOG, $event_log );
    }
}

if ( ! function_exists( 'lgre_maybe_set_last_recaptcha_issue' ) ) {
    function lgre_maybe_set_last_recaptcha_issue( $code, $message ) {
        if ( function_exists( 'lgre_set_last_recaptcha_issue' ) ) {
            lgre_set_last_recaptcha_issue( $code, $message );
        }
    }
}

if ( ! function_exists( 'lgre_set_last_recaptcha_issue' ) ) {
    function lgre_set_last_recaptcha_issue( $code, $message ) {
        $code    = (string) $code;
        $message = (string) $message;

        if ( '' === $code ) {
            delete_option( LGRE_OPTION_LAST_RECAPTCHA_ISSUE );
            return;
        }

        // HARDENING (4/4): bound diagnostic payload to avoid DB bloat (defense-in-depth).
        if ( strlen( $code ) > 50 ) {
            $code = substr( $code, 0, 50 );
        }
        if ( strlen( $message ) > 200 ) {
            $message = substr( $message, 0, 200 );
        }

        $data = array(
            'code'    => sanitize_key( $code ),
            'message' => sanitize_text_field( $message ),
            'time'    => current_time( 'timestamp' ),
        );

        lgre_update_option_noautoload( LGRE_OPTION_LAST_RECAPTCHA_ISSUE, $data );
    }
}

if ( ! function_exists( 'lgre_get_last_recaptcha_issue' ) ) {
    /**
     * @return array{code:string,message:string,time:int}|array
     */
    function lgre_get_last_recaptcha_issue() {
        $data = get_option( LGRE_OPTION_LAST_RECAPTCHA_ISSUE, array() );

        if ( ! is_array( $data ) ) {
            return array();
        }

        $data = wp_parse_args(
            $data,
            array(
                'code'    => '',
                'message' => '',
                'time'    => 0,
            )
        );

        if ( '' === (string) $data['code'] ) {
            return array();
        }

        return $data;
    }
}

if ( ! function_exists( 'lgre_is_elementor_login_page' ) ) {
    function lgre_is_elementor_login_page() {
        $login_url = lgre_get_login_url();

        if ( '' === $login_url ) {
            return false;
        }

        /**
         * FIX (PHPCS): sanitize + unslash REQUEST_URI at the point of access.
         * We only use it for path comparison (no output).
         */
        $request_uri_raw = isset( $_SERVER['REQUEST_URI'] )
            ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) )
            : '';

        // Strip ASCII control characters (defense-in-depth).
        $request_uri_raw = preg_replace( '/[\x00-\x1F\x7F]/u', '', (string) $request_uri_raw );
        $request_uri_raw = is_string( $request_uri_raw ) ? $request_uri_raw : '';

        if ( '' === $request_uri_raw ) {
            return false;
        }

        // Ensure relative URL format for parsing.
        if ( '/' !== substr( $request_uri_raw, 0, 1 ) ) {
            $request_uri_raw = '/' . ltrim( $request_uri_raw, '/' );
        }

        $current_parts = wp_parse_url( $request_uri_raw );
        $current_path  = isset( $current_parts['path'] ) ? (string) $current_parts['path'] : '';

        if ( '' === $current_path ) {
            return false;
        }

        $login_parts = wp_parse_url( $login_url );
        $login_path  = isset( $login_parts['path'] ) ? (string) $login_parts['path'] : '';

        $normalize_path = static function ( $path ) {
            $path = '/' . trim( (string) $path, '/' );
            return '/' === $path ? $path : rtrim( $path, '/' );
        };

        return $normalize_path( $login_path ) === $normalize_path( $current_path );
    }
}

if ( ! function_exists( 'lgre_verify_recaptcha_token' ) ) {
    /**
     * Verify a reCAPTCHA v2 token (admin/shared helper).
     *
     * @param string $token      g-recaptcha-response token.
     * @param string $secret_key Secret key.
     * @param string $remote_ip  Remote IP (optional).
     * @return array{success:bool,message:string,error_codes:string[]}
     */
    function lgre_verify_recaptcha_token( $token, $secret_key, $remote_ip = '' ) {
        $token      = is_string( $token ) ? trim( $token ) : '';
        $secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';
        $remote_ip  = is_string( $remote_ip ) ? trim( $remote_ip ) : '';

        if ( '' === $token || '' === $secret_key ) {
            return array(
                'success'     => false,
                'message'     => __( 'Missing reCAPTCHA token or secret key.', 'webart-login-shield-recaptcha' ),
                'error_codes' => array( 'missing-input' ),
            );
        }

        if ( strlen( $token ) > 8192 ) {
            $token = substr( $token, 0, 8192 );
        }

        $body = array(
            'secret'   => $secret_key,
            'response' => $token,
        );

        if ( '' !== $remote_ip && false !== filter_var( $remote_ip, FILTER_VALIDATE_IP ) ) {
            $body['remoteip'] = $remote_ip;
        }

        $response = wp_remote_post(
            'https://www.google.com/recaptcha/api/siteverify',
            array(
                'timeout'   => 10,
                'body'      => $body,
                'sslverify' => true,
            )
        );

        if ( is_wp_error( $response ) ) {
            lgre_maybe_set_last_recaptcha_issue( 'http_error', $response->get_error_message() );

            return array(
                'success'     => false,
                'message'     => __( 'Could not reach reCAPTCHA verification server.', 'webart-login-shield-recaptcha' ),
                'error_codes' => array( 'http_error' ),
            );
        }

        $code = (int) wp_remote_retrieve_response_code( $response );
        $raw  = wp_remote_retrieve_body( $response );

        if ( $code < 200 || $code >= 300 ) {
            lgre_maybe_set_last_recaptcha_issue( 'http_error', 'HTTP ' . $code );

            return array(
                'success'     => false,
                'message'     => __( 'reCAPTCHA verification returned an unexpected response.', 'webart-login-shield-recaptcha' ),
                'error_codes' => array( 'bad_http_status' ),
            );
        }

        $data = json_decode( (string) $raw, true );

        if ( ! is_array( $data ) ) {
            lgre_maybe_set_last_recaptcha_issue( 'http_error', 'Invalid JSON' );

            return array(
                'success'     => false,
                'message'     => __( 'Invalid response from reCAPTCHA verification server.', 'webart-login-shield-recaptcha' ),
                'error_codes' => array( 'invalid_json' ),
            );
        }

        $success     = ! empty( $data['success'] );
        $error_codes = array();

        if ( ! empty( $data['error-codes'] ) && is_array( $data['error-codes'] ) ) {
            $error_codes = array_map( 'sanitize_text_field', $data['error-codes'] );
        }

        if ( $success ) {
            lgre_maybe_set_last_recaptcha_issue( '', '' );

            return array(
                'success'     => true,
                'message'     => __( 'Verification succeeded.', 'webart-login-shield-recaptcha' ),
                'error_codes' => array(),
            );
        }

        $msg = __( 'Verification failed. Please check your keys, domain configuration, and try again.', 'webart-login-shield-recaptcha' );
        lgre_maybe_set_last_recaptcha_issue( 'config_error', $msg );

        return array(
            'success'     => false,
            'message'     => $msg,
            'error_codes' => $error_codes,
        );
    }
}
