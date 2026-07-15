<?php
/**
 * Authentication and protection logic for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Fix historical autoload flags for heavy options (admin-only, one-time).
 *
 * @return void
 */
function lgre_maybe_fix_autoload_flags() {

    if ( ! is_admin() ) {
        return;
    }

    $cap = ( is_multisite() && is_network_admin() ) ? 'manage_network_options' : 'manage_options';
    if ( ! current_user_can( $cap ) ) {
        return;
    }

    $schema_version = '2';
    $done           = get_option( 'lgre_autoload_fix_done', '0' );
    if ( $schema_version === (string) $done ) {
        return;
    }

    $targets = array(
        LGRE_OPTION_LOGIN_PROTECT_STATE,
        LGRE_OPTION_EVENT_LOG,
    );

    foreach ( $targets as $option_name ) {
        if ( ! lgre_set_option_noautoload( $option_name ) ) {
            return;
        }
    }

    update_option( 'lgre_autoload_fix_done', $schema_version, false );
}
add_action( 'admin_init', 'lgre_maybe_fix_autoload_flags' );

if ( ! function_exists( 'lgre_ip_in_list' ) ) {
    /**
     * Check if IP is in a newline-separated list (exact IP match only).
     *
     * @param string $ip       IP address.
     * @param string $raw_list Newline-separated IPs.
     * @return bool
     */
    function lgre_ip_in_list( $ip, $raw_list ) {
        $ip = trim( (string) $ip );

        if ( '' === $ip || '' === trim( (string) $raw_list ) ) {
            return false;
        }

        $ips = lgre_normalize_ip_list( $raw_list );

        if ( empty( $ips ) ) {
            return false;
        }

        return in_array( $ip, $ips, true );
    }
}

if ( ! function_exists( 'lgre_is_ip_whitelisted_for_login_protect' ) ) {
    /**
     * Check if IP is whitelisted for Login Protect.
     *
     * @param string $ip IP address.
     * @return bool
     */
    function lgre_is_ip_whitelisted_for_login_protect( $ip ) {
        if ( '' === $ip ) {
            return false;
        }

        $raw = lgre_get_login_protect_whitelist_raw();
        return lgre_ip_in_list( $ip, $raw );
    }
}

if ( ! function_exists( 'lgre_is_ip_whitelisted_for_recaptcha' ) ) {
    /**
     * Check if IP is whitelisted for reCAPTCHA.
     *
     * @param string $ip IP address.
     * @return bool
     */
    function lgre_is_ip_whitelisted_for_recaptcha( $ip ) {
        if ( '' === $ip ) {
            return false;
        }

        $raw = lgre_get_recaptcha_whitelist_raw();
        return lgre_ip_in_list( $ip, $raw );
    }
}

if ( ! function_exists( 'lgre_is_wp_login_post_attempt' ) ) {
    /**
     * True only for a real wp-login.php login POST attempt.
     *
     * @return bool
     */
    function lgre_is_wp_login_post_attempt() {

        if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
            return false;
        }
        if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
            return false;
        }

        global $pagenow;

        $serving_proxy = ( defined( 'LGRE_SERVING_LOGIN_PROXY' ) && LGRE_SERVING_LOGIN_PROXY )
            || ( defined( 'LGRE_ELEMENTOR_LOGIN_AJAX' ) && LGRE_ELEMENTOR_LOGIN_AJAX );
        $is_wp_login   = ( isset( $pagenow ) && 'wp-login.php' === (string) $pagenow );

        if ( ! $serving_proxy && ! $is_wp_login ) {
            return false;
        }

        $method = '';
        if ( isset( $_SERVER['REQUEST_METHOD'] ) ) {
            $method = strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
        }

        if ( 'POST' !== $method ) {
            return false;
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing
        $action   = isset( $_POST['action'] ) ? sanitize_key( wp_unslash( $_POST['action'] ) ) : '';
        $has_user = isset( $_POST['log'] );
        $has_pass = isset( $_POST['pwd'] );
        // phpcs:enable WordPress.Security.NonceVerification.Missing

        if ( strlen( $action ) > 40 ) {
            $action = substr( $action, 0, 40 );
        }

        if ( in_array( $action, array( 'lostpassword', 'retrievepassword', 'resetpass', 'rp', 'register', 'logout' ), true ) ) {
            return false;
        }

        return ( $has_user && $has_pass );
    }
}

if ( ! function_exists( 'lgre_verify_recaptcha_response' ) ) {
    /**
     * Verify reCAPTCHA response with Google.
     *
     * @param string $token         Sanitized token value.
     * @param string $remote_ip     Client IP.
     * @param bool   $token_present Whether the POST field existed at all.
     * @return true|WP_Error
     */
    function lgre_verify_recaptcha_response( $token, $remote_ip, $token_present = true ) {

        if ( ! $token_present ) {
            return new WP_Error(
                'lgre_recaptcha_missing',
                __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' )
            );
        }

        if ( '' === trim( (string) $token ) ) {
            return new WP_Error(
                'lgre_recaptcha_missing',
                __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' )
            );
        }

        $secret = lgre_get_secret_key();
        if ( '' === trim( (string) $secret ) ) {
            $message = __( 'reCAPTCHA configuration error. Secret key is missing.', 'webart-login-shield-recaptcha' );

            lgre_maybe_set_last_recaptcha_issue( 'config_error', $message );

            return new WP_Error(
                'lgre_recaptcha_config_error',
                $message
            );
        }

        $body = array(
            'secret'   => $secret,
            'response' => $token,
        );

        if ( is_string( $remote_ip ) && '' !== $remote_ip && false !== filter_var( $remote_ip, FILTER_VALIDATE_IP ) ) {
            $body['remoteip'] = $remote_ip;
        }

        $response = wp_remote_post(
            'https://www.google.com/recaptcha/api/siteverify',
            array(
                'timeout'            => 5,
                'redirection'        => 0,
                'user-agent'         => 'Web-Art Login Shield with reCAPTCHA (WordPress)',
                'body'               => $body,
                'sslverify'          => true,
                'reject_unsafe_urls' => true,
                'headers'            => array(
                    'Accept' => 'application/json',
                ),
            )
        );

        if ( is_wp_error( $response ) ) {
            $message = __( 'Could not contact the reCAPTCHA verification server.', 'webart-login-shield-recaptcha' );

            lgre_maybe_set_last_recaptcha_issue( 'http_error', $message );

            return new WP_Error(
                'lgre_recaptcha_http_error',
                $message
            );
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( 200 !== $code ) {
            $message = __( 'Unexpected response from the reCAPTCHA verification server.', 'webart-login-shield-recaptcha' );

            lgre_maybe_set_last_recaptcha_issue( 'http_error', $message );

            return new WP_Error(
                'lgre_recaptcha_http_error',
                $message
            );
        }

        $raw_body = wp_remote_retrieve_body( $response );
        $body     = json_decode( (string) $raw_body, true );

        if ( ! is_array( $body ) ) {
            $message = __( 'Invalid response from the reCAPTCHA verification server.', 'webart-login-shield-recaptcha' );

            lgre_maybe_set_last_recaptcha_issue( 'http_error', $message );

            return new WP_Error(
                'lgre_recaptcha_http_error',
                $message
            );
        }

        if ( ! empty( $body['success'] ) ) {
            $hostname = isset( $body['hostname'] ) && is_string( $body['hostname'] ) ? $body['hostname'] : '';

            if ( ! lgre_is_recaptcha_hostname_allowed( $hostname ) ) {
                $message = __( 'reCAPTCHA verification failed. Please try again.', 'webart-login-shield-recaptcha' );

                return new WP_Error(
                    'lgre_recaptcha_failed',
                    $message
                );
            }

            lgre_maybe_set_last_recaptcha_issue( '', '' );
            return true;
        }

        $error_codes = isset( $body['error-codes'] ) ? (array) $body['error-codes'] : array();

        $config_error_codes = array(
            'invalid-input-secret',
            'missing-input-secret',
        );

        $user_error_codes = array(
            'missing-input-response',
            'timeout-or-duplicate',
            'invalid-input-response',
        );

        $config_hits = array_intersect( $config_error_codes, $error_codes );
        $user_hits   = array_intersect( $user_error_codes, $error_codes );

        if ( ! empty( $config_hits ) ) {
            $message = __( 'reCAPTCHA configuration error. Please check your keys and allowed domains.', 'webart-login-shield-recaptcha' );

            lgre_maybe_set_last_recaptcha_issue( 'config_error', $message );

            return new WP_Error(
                'lgre_recaptcha_config_error',
                $message
            );
        }

        if ( ! empty( $user_hits ) ) {
            return new WP_Error(
                'lgre_recaptcha_failed',
                __( 'reCAPTCHA verification failed. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        return new WP_Error(
            'lgre_recaptcha_failed',
            __( 'reCAPTCHA verification failed. Please try again.', 'webart-login-shield-recaptcha' )
        );
    }
}

if ( ! function_exists( 'lgre_login_protect_applies_for_source' ) ) {
    /**
     * Check if Login Protect should apply for the current context.
     *
     * @param string $source 'wp-login', 'rest', 'xmlrpc'.
     * @return bool
     */
    function lgre_login_protect_applies_for_source( $source ) {
        if ( 'rest' === $source ) {
            return (bool) lgre_is_rest_protection_enabled();
        }

        if ( 'xmlrpc' === $source ) {
            return (bool) lgre_is_xmlrpc_protection_enabled();
        }

        return true;
    }
}

if ( ! function_exists( 'lgre_login_protect_is_effectively_enabled' ) ) {
    /**
     * Check whether Login Protect can create lockouts.
     *
     * @return bool
     */
    function lgre_login_protect_is_effectively_enabled() {
        return lgre_login_protect_enabled()
            && (int) lgre_get_login_protect_max_attempts() > 0
            && (int) lgre_get_login_protect_lockout_time() > 0;
    }
}

if ( ! function_exists( 'lgre_get_request_source' ) ) {
    /**
     * Get request source identifier for logging.
     *
     * @return string 'wp-login'|'elementor'|'rest'|'xmlrpc'
     */
    function lgre_get_request_source() {
        if ( defined( 'LGRE_ELEMENTOR_LOGIN_AJAX' ) && LGRE_ELEMENTOR_LOGIN_AJAX ) {
            return 'elementor';
        }

        if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
            return 'rest';
        }

        if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
            return 'xmlrpc';
        }

        return 'wp-login';
    }
}

if ( ! function_exists( 'lgre_get_raw_login_protect_state' ) ) {
    /**
     * Get current Login Protect state (raw array).
     *
     * @return array
     */
    function lgre_get_raw_login_protect_state() {
        $state = get_option( LGRE_OPTION_LOGIN_PROTECT_STATE, array() );
        return is_array( $state ) ? $state : array();
    }
}

if ( ! function_exists( 'lgre_set_raw_login_protect_state' ) ) {
    /**
     * Save Login Protect state under the shared state lock.
     *
     * @param array $state State array.
     * @return bool|WP_Error
     */
    function lgre_set_raw_login_protect_state( $state ) {
        $state = is_array( $state ) ? $state : array();

        if ( ! function_exists( 'lgre_acquire_option_lock' ) || ! function_exists( 'lgre_get_login_protect_lock_option' ) ) {
            return new WP_Error(
                'lgre_login_protect_busy',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        $lock_option = lgre_get_login_protect_lock_option();
        $lock        = lgre_acquire_option_lock( $lock_option, 2.0, 30 );

        if ( false === $lock ) {
            return new WP_Error(
                'lgre_login_protect_busy',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        try {
            $state = lgre_prune_login_protect_state( $state, time() );

            return lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state );
        } finally {
            lgre_release_option_lock( $lock_option, $lock );
        }
    }
}

if ( ! function_exists( 'lgre_is_ip_currently_locked' ) ) {
    /**
     * Check if IP is currently locked.
     *
     * @param string $ip    IP address.
     * @param array  $state Login Protect state.
     * @return bool
     */
    function lgre_is_ip_currently_locked( $ip, $state ) {
        if ( '' === $ip || empty( $state[ $ip ] ) ) {
            return false;
        }

        $entry         = $state[ $ip ];
        $lockout_until = isset( $entry['lockout_until'] ) ? (int) $entry['lockout_until'] : 0;

        if ( $lockout_until <= 0 ) {
            return false;
        }

        $now = time();
        return ( $lockout_until > $now );
    }
}

if ( ! function_exists( 'lgre_login_protect_is_required_for_request' ) ) {
    /**
     * Check whether the current authentication request requires Login Protect.
     *
     * @param string $source Request source.
     * @return bool
     */
    function lgre_login_protect_is_required_for_request( $source ) {
        if ( ! lgre_login_protect_is_effectively_enabled() || ! lgre_login_protect_applies_for_source( $source ) ) {
            return false;
        }

        if ( in_array( $source, array( 'rest', 'xmlrpc' ), true ) ) {
            return true;
        }

        return lgre_is_wp_login_post_attempt();
    }
}

if ( ! function_exists( 'lgre_login_protect_applies_to_request' ) ) {
    /**
     * Check whether Login Protect applies to the current request and IP.
     *
     * @param string $ip     Client IP.
     * @param string $source Request source.
     * @return bool
     */
    function lgre_login_protect_applies_to_request( $ip, $source ) {
        return lgre_login_protect_is_required_for_request( $source )
            && '' !== $ip
            && false !== filter_var( $ip, FILTER_VALIDATE_IP )
            && ! lgre_is_ip_whitelisted_for_login_protect( $ip );
    }
}

if ( ! function_exists( 'lgre_set_login_protect_response_headers' ) ) {
    /**
     * Set response headers for an interactive Login Protect rejection.
     *
     * @param int    $status_code HTTP status code.
     * @param int    $retry_after Retry delay in seconds.
     * @param string $source      Request source.
     * @return void
     */
    function lgre_set_login_protect_response_headers( $status_code, $retry_after, $source ) {
        if ( in_array( $source, array( 'rest', 'xmlrpc' ), true ) || ! lgre_is_wp_login_post_attempt() || headers_sent() ) {
            return;
        }

        status_header( absint( $status_code ) );
        header( 'Retry-After: ' . absint( $retry_after ) );
        nocache_headers();
    }
}

if ( ! function_exists( 'lgre_login_protect_request_reservation_state' ) ) {
    /**
     * Track whether this PHP request owns an active reservation for an IP.
     *
     * The state lock protects shared storage, while this request-local marker
     * prevents duplicate preflight callbacks from incrementing the counter.
     *
     * @param string $ip        Client IP.
     * @param string $operation Operation: has, set, or clear.
     * @return bool
     */
    function lgre_login_protect_request_reservation_state( $ip, $operation = 'has' ) {
        static $active = array();

        $ip        = is_string( $ip ) ? trim( $ip ) : '';
        $operation = sanitize_key( (string) $operation );

        if ( '' === $ip ) {
            return false;
        }

        if ( 'set' === $operation ) {
            $active[ $ip ] = true;
            return true;
        }

        if ( 'clear' === $operation ) {
            unset( $active[ $ip ] );
            return false;
        }

        return ! empty( $active[ $ip ] );
    }
}

if ( ! function_exists( 'lgre_consume_login_protect_entry_reservation' ) ) {
    /**
     * Consume one in-flight reservation from a normalized state entry.
     *
     * @param array $entry Login Protect entry.
     * @param int   $now   Current Unix timestamp.
     * @return array
     */
    function lgre_consume_login_protect_entry_reservation( array $entry, $now ) {
        $now               = max( 0, (int) $now );
        $reservation_until = isset( $entry['reservation_until'] ) ? max( 0, (int) $entry['reservation_until'] ) : 0;
        $reservation_count = isset( $entry['reservation_count'] ) ? max( 0, (int) $entry['reservation_count'] ) : 0;

        if ( $reservation_until <= $now || $reservation_count <= 0 ) {
            $entry['reservation_until'] = 0;
            $entry['reservation_count'] = 0;
            return $entry;
        }

        --$reservation_count;

        $entry['reservation_count'] = $reservation_count;
        if ( $reservation_count <= 0 ) {
            $entry['reservation_until'] = 0;
        }

        return $entry;
    }
}

if ( ! function_exists( 'lgre_prepare_login_protect_request' ) ) {
    /**
     * Atomically verify that an IP can be tracked before password verification.
     *
     * Every in-flight authentication owns one reservation, including requests
     * for IPs that already have a failure history. Active entries therefore
     * cannot be evicted while password verification is still running.
     *
     * @param string $ip Client IP.
     * @return array|WP_Error
     */
    function lgre_prepare_login_protect_request( $ip ) {
        if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return new WP_Error(
                'lgre_login_protect_invalid_ip',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        $lock_option = lgre_get_login_protect_lock_option();
        $lock        = lgre_acquire_option_lock( $lock_option, 2.0, 30 );

        if ( false === $lock ) {
            return new WP_Error(
                'lgre_login_protect_busy',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        try {
            $state = lgre_get_raw_login_protect_state();
            $now   = time();
            $state = lgre_prune_login_protect_state( $state, $now );

            // wp_authenticate_user and authenticate may both invoke preflight
            // during one login. Reuse this request's still-active reservation
            // so a concurrent lockout cannot change the result mid-verification.
            if ( lgre_login_protect_request_reservation_state( $ip ) ) {
                $owned_entry             = isset( $state[ $ip ] ) && is_array( $state[ $ip ] ) ? $state[ $ip ] : array();
                $owned_reservation_until = isset( $owned_entry['reservation_until'] ) ? (int) $owned_entry['reservation_until'] : 0;
                $owned_reservation_count = isset( $owned_entry['reservation_count'] ) ? (int) $owned_entry['reservation_count'] : 0;

                if ( $owned_reservation_count > 0 && $owned_reservation_until > $now ) {
                    return array(
                        'tracked' => true,
                    );
                }

                lgre_login_protect_request_reservation_state( $ip, 'clear' );
            }

            if ( isset( $state[ $ip ] ) && lgre_is_ip_currently_locked( $ip, $state ) ) {
                $lockout_until = isset( $state[ $ip ]['lockout_until'] ) ? (int) $state[ $ip ]['lockout_until'] : 0;

                return new WP_Error(
                    'lgre_ip_locked',
                    lgre_get_login_protect_message(),
                    array(
                        'lockout_until'     => $lockout_until,
                        'remaining_seconds' => max( 0, $lockout_until - $now ),
                    )
                );
            }

            if ( ! isset( $state[ $ip ] ) ) {
                if ( count( $state ) >= lgre_get_login_protect_max_state_entries() ) {
                    $eviction = lgre_evict_oldest_inactive_login_protect_entry( $state, $now );

                    if ( empty( $eviction['evicted'] ) || ! isset( $eviction['state'] ) || ! is_array( $eviction['state'] ) ) {
                        return new WP_Error(
                            'lgre_login_protect_capacity',
                            __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
                        );
                    }

                    $state = $eviction['state'];
                }

                $state[ $ip ] = array(
                    'attempts'          => 0,
                    'last_attempt'      => 0,
                    'lockout_until'     => 0,
                    'reservation_until' => 0,
                    'reservation_count' => 0,
                    'last_username'     => '',
                    'timestamp_version' => lgre_get_timestamp_storage_version(),
                );
            }

            $entry         = $state[ $ip ];
            $current_count = isset( $entry['reservation_count'] ) ? max( 0, (int) $entry['reservation_count'] ) : 0;

            if ( $current_count >= 100000 ) {
                return new WP_Error(
                    'lgre_login_protect_capacity',
                    __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
                );
            }

            $entry['reservation_count'] = $current_count + 1;
            $entry['reservation_until'] = max(
                isset( $entry['reservation_until'] ) ? (int) $entry['reservation_until'] : 0,
                $now + 120
            );
            $state[ $ip ] = $entry;

            if ( ! lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state ) ) {
                return new WP_Error(
                    'lgre_login_protect_write_failed',
                    __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
                );
            }

            lgre_login_protect_request_reservation_state( $ip, 'set' );

            return array(
                'tracked' => true,
            );
        } finally {
            lgre_release_option_lock( $lock_option, $lock );
        }
    }
}

if ( ! function_exists( 'lgre_release_login_protect_reservation' ) ) {
    /**
     * Remove this request's unused pre-authentication reservation.
     *
     * @param string $ip Client IP.
     * @return bool|WP_Error
     */
    function lgre_release_login_protect_reservation( $ip ) {
        if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return false;
        }

        if ( ! lgre_login_protect_request_reservation_state( $ip ) ) {
            return true;
        }

        $lock_option = lgre_get_login_protect_lock_option();
        $lock        = lgre_acquire_option_lock( $lock_option, 2.0, 30 );

        if ( false === $lock ) {
            return new WP_Error(
                'lgre_login_protect_busy',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        $updated = false;

        try {
            $state = lgre_get_raw_login_protect_state();
            $now   = time();
            $state = lgre_prune_login_protect_state( $state, $now );

            if ( ! isset( $state[ $ip ] ) || ! is_array( $state[ $ip ] ) ) {
                $updated = true;
            } else {
                $entry = lgre_consume_login_protect_entry_reservation( $state[ $ip ], $now );

                $attempts          = isset( $entry['attempts'] ) ? (int) $entry['attempts'] : 0;
                $lockout_until     = isset( $entry['lockout_until'] ) ? (int) $entry['lockout_until'] : 0;
                $reservation_until = isset( $entry['reservation_until'] ) ? (int) $entry['reservation_until'] : 0;
                $reservation_count = isset( $entry['reservation_count'] ) ? (int) $entry['reservation_count'] : 0;

                if ( $attempts <= 0 && $lockout_until <= $now && ( $reservation_count <= 0 || $reservation_until <= $now ) ) {
                    unset( $state[ $ip ] );
                } else {
                    $state[ $ip ] = $entry;
                }

                $updated = lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state );
            }
        } finally {
            lgre_release_option_lock( $lock_option, $lock );
        }

        if ( $updated ) {
            lgre_login_protect_request_reservation_state( $ip, 'clear' );
        }

        return $updated;
    }
}

if ( ! function_exists( 'lgre_register_failed_login_attempt' ) ) {
    /**
     * Register a failed login attempt atomically.
     *
     * @param string $ip       IP address.
     * @param string $username Username.
     * @param string $source   Source identifier.
     * @return array|WP_Error
     */
    function lgre_register_failed_login_attempt( $ip, $username, $source ) {
        if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return new WP_Error(
                'lgre_login_protect_invalid_ip',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        $max_attempts = (int) lgre_get_login_protect_max_attempts();
        $lockout_time = (int) lgre_get_login_protect_lockout_time();

        if ( $max_attempts <= 0 || $lockout_time <= 0 ) {
            lgre_release_login_protect_reservation( $ip );

            return array(
                'attempts'      => 0,
                'remaining'     => 0,
                'locked'        => false,
                'newly_locked'  => false,
                'lockout_until' => 0,
            );
        }

        $lock_option = lgre_get_login_protect_lock_option();
        $lock        = lgre_acquire_option_lock( $lock_option, 2.0, 30 );

        if ( false === $lock ) {
            return new WP_Error(
                'lgre_login_protect_busy',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        $username_safe = sanitize_text_field( substr( (string) $username, 0, 100 ) );
        $source_safe   = sanitize_key( (string) $source );
        $newly_locked  = false;
        $result        = array();

        try {
            $state = lgre_get_raw_login_protect_state();
            $now   = time();
            $state = lgre_prune_login_protect_state( $state, $now );

            if ( ! isset( $state[ $ip ] ) && count( $state ) >= lgre_get_login_protect_max_state_entries() ) {
                $eviction = lgre_evict_oldest_inactive_login_protect_entry( $state, $now );

                if ( empty( $eviction['evicted'] ) || ! isset( $eviction['state'] ) || ! is_array( $eviction['state'] ) ) {
                    return new WP_Error(
                        'lgre_login_protect_capacity',
                        __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
                    );
                }

                $state = $eviction['state'];
            }

            if ( empty( $state[ $ip ] ) || ! is_array( $state[ $ip ] ) ) {
                $state[ $ip ] = array(
                    'attempts'          => 0,
                    'last_attempt'      => 0,
                    'lockout_until'     => 0,
                    'reservation_until' => 0,
                    'reservation_count' => 0,
                    'last_username'     => '',
                    'timestamp_version' => lgre_get_timestamp_storage_version(),
                );
            }

            $entry               = $state[ $ip ];
            $consume_reservation = lgre_login_protect_request_reservation_state( $ip );
            $lockout_until       = isset( $entry['lockout_until'] ) ? (int) $entry['lockout_until'] : 0;

            if ( $lockout_until > $now ) {
                if ( $consume_reservation ) {
                    $entry        = lgre_consume_login_protect_entry_reservation( $entry, $now );
                    $state[ $ip ] = $entry;

                    if ( ! lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state ) ) {
                        return new WP_Error(
                            'lgre_login_protect_write_failed',
                            __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
                        );
                    }

                    lgre_login_protect_request_reservation_state( $ip, 'clear' );
                }

                return array(
                    'attempts'      => isset( $entry['attempts'] ) ? max( 0, (int) $entry['attempts'] ) : $max_attempts,
                    'remaining'     => 0,
                    'locked'        => true,
                    'newly_locked'  => false,
                    'lockout_until' => $lockout_until,
                );
            }

            if ( $lockout_until > 0 ) {
                $entry['attempts']      = 0;
                $entry['lockout_until'] = 0;
                $entry['last_username'] = '';
            }

            $time_window = (int) lgre_get_login_protect_time_window();
            if ( $time_window > 0 && ! empty( $entry['last_attempt'] ) ) {
                $diff = $now - (int) $entry['last_attempt'];
                if ( $diff > ( $time_window * 60 ) ) {
                    $entry['attempts'] = 0;
                }
            }

            $entry['attempts']      = isset( $entry['attempts'] ) ? ( (int) $entry['attempts'] + 1 ) : 1;
            $entry['last_attempt']  = $now;
            $entry['last_username'] = '';

            if ( $consume_reservation ) {
                $entry = lgre_consume_login_protect_entry_reservation( $entry, $now );
            }

            $entry['timestamp_version'] = lgre_get_timestamp_storage_version();

            if ( $entry['attempts'] >= $max_attempts ) {
                $entry['lockout_until'] = $now + ( $lockout_time * 60 );
                $entry['last_username'] = $username_safe;
                $newly_locked           = true;
            }

            $state[ $ip ] = $entry;
            $state        = lgre_prune_login_protect_state( $state, $now );

            if ( ! lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state ) ) {
                return new WP_Error(
                    'lgre_login_protect_write_failed',
                    __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
                );
            }

            if ( $consume_reservation ) {
                lgre_login_protect_request_reservation_state( $ip, 'clear' );
            }

            $result = array(
                'attempts'      => max( 0, (int) $entry['attempts'] ),
                'remaining'     => max( 0, $max_attempts - (int) $entry['attempts'] ),
                'locked'        => ! empty( $entry['lockout_until'] ) && (int) $entry['lockout_until'] > $now,
                'newly_locked'  => $newly_locked,
                'lockout_until' => isset( $entry['lockout_until'] ) ? (int) $entry['lockout_until'] : 0,
            );
        } finally {
            lgre_release_option_lock( $lock_option, $lock );
        }

        if ( $newly_locked ) {
            lgre_log_event(
                'ip_locked',
                array(
                    'ip'       => $ip,
                    'username' => $username_safe,
                    'source'   => $source_safe,
                )
            );
        }

        return $result;
    }
}

if ( ! function_exists( 'lgre_reset_login_attempts_for_ip' ) ) {
    /**
     * Reset failure state after successful authentication without deleting
     * reservations owned by other concurrent requests from the same IP.
     *
     * @param string $ip IP address.
     * @return bool|WP_Error
     */
    function lgre_reset_login_attempts_for_ip( $ip ) {
        if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return false;
        }

        $lock_option = lgre_get_login_protect_lock_option();
        $lock        = lgre_acquire_option_lock( $lock_option, 2.0, 30 );

        if ( false === $lock ) {
            return new WP_Error(
                'lgre_login_protect_busy',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        $updated = false;

        try {
            $state = lgre_get_raw_login_protect_state();
            $now   = time();
            $state = lgre_prune_login_protect_state( $state, $now );

            if ( ! isset( $state[ $ip ] ) || ! is_array( $state[ $ip ] ) ) {
                $updated = true;
            } else {
                $entry = $state[ $ip ];

                if ( lgre_login_protect_request_reservation_state( $ip ) ) {
                    $entry = lgre_consume_login_protect_entry_reservation( $entry, $now );
                }

                $entry['attempts']          = 0;
                $entry['last_attempt']      = 0;
                $entry['lockout_until']     = 0;
                $entry['last_username']     = '';
                $entry['timestamp_version'] = lgre_get_timestamp_storage_version();

                $reservation_until = isset( $entry['reservation_until'] ) ? (int) $entry['reservation_until'] : 0;
                $reservation_count = isset( $entry['reservation_count'] ) ? (int) $entry['reservation_count'] : 0;

                if ( $reservation_count > 0 && $reservation_until > $now ) {
                    $state[ $ip ] = $entry;
                } else {
                    unset( $state[ $ip ] );
                }

                $updated = lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state );
            }
        } finally {
            lgre_release_option_lock( $lock_option, $lock );
        }

        if ( $updated ) {
            lgre_login_protect_request_reservation_state( $ip, 'clear' );
        }

        return $updated;
    }
}

if ( ! function_exists( 'lgre_verify_login_recaptcha_for_request' ) ) {
    /**
     * Verify reCAPTCHA for one interactive login authentication attempt.
     *
     * @param string $username Submitted username or email.
     * @param string $phase    Verification phase: prepare, consume, or direct.
     * @return true|WP_Error
     */
    function lgre_verify_login_recaptcha_for_request( $username, $phase = 'direct' ) {
        static $cached_results = array();

        $ip            = lgre_get_client_ip();
        $source        = lgre_get_request_source();
        $is_rest       = ( 'rest' === $source );
        $is_xml        = ( 'xmlrpc' === $source );
        $username_safe = sanitize_text_field( substr( (string) $username, 0, 100 ) );

        $applies = lgre_is_recaptcha_enabled()
            && ! lgre_is_ip_whitelisted_for_recaptcha( $ip )
            && ! $is_rest
            && ! $is_xml
            && lgre_is_wp_login_post_attempt();

        if ( ! $applies ) {
            return true;
        }

        $phase = in_array( $phase, array( 'prepare', 'consume', 'direct' ), true ) ? $phase : 'direct';

        // phpcs:disable WordPress.Security.NonceVerification.Missing
        $status        = isset( $_POST['lgre_recaptcha_status'] ) ? sanitize_text_field( wp_unslash( $_POST['lgre_recaptcha_status'] ) ) : '';
        $token_present = isset( $_POST['g-recaptcha-response'] );
        $token         = $token_present ? sanitize_text_field( wp_unslash( $_POST['g-recaptcha-response'] ) ) : '';
        // phpcs:enable WordPress.Security.NonceVerification.Missing

        if ( strlen( $status ) > 50 ) {
            $status = substr( $status, 0, 50 );
        }
        if ( strlen( $token ) > 8192 ) {
            $token = substr( $token, 0, 8192 );
        }

        $cache_key = hash(
            'sha256',
            implode(
                '|',
                array(
                    $source,
                    $ip,
                    $username_safe,
                    $status,
                    $token_present ? '1' : '0',
                    hash( 'sha256', $token ),
                )
            )
        );

        if ( 'consume' === $phase && ! empty( $cached_results[ $cache_key ] ) ) {
            $result = array_pop( $cached_results[ $cache_key ] );

            if ( empty( $cached_results[ $cache_key ] ) ) {
                unset( $cached_results[ $cache_key ] );
            }

            return $result;
        }

        $result = ( static function () use ( $ip, $source, $username_safe, $status, $token_present, $token ) {


            $generic_user_message = __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' );

            if ( 'widget_error' === $status ) {
                lgre_log_event(
                    'captcha_failed',
                    array(
                        'ip'       => $ip,
                        'username' => $username_safe,
                        'source'   => $source,
                    )
                );

                return new WP_Error(
                    'lgre_recaptcha_failed',
                    $generic_user_message
                );
            }

            if ( lgre_is_recaptcha_v3() ) {
                if ( ! $token_present || '' === $token ) {
                    lgre_log_event(
                        'captcha_missing',
                        array(
                            'ip'       => $ip,
                            'username' => $username_safe,
                            'source'   => $source,
                        )
                    );

                    return new WP_Error(
                        'lgre_recaptcha_missing',
                        __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' )
                    );
                }

                $v3_verified = ( defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) && '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, '0' ) );
                $secret_key  = lgre_get_recaptcha_v3_secret_key();

                if ( ! $v3_verified || '' === $secret_key ) {
                    $issue_message = __( 'reCAPTCHA configuration error. Please check your keys and allowed domains.', 'webart-login-shield-recaptcha' );

                    lgre_maybe_set_last_recaptcha_issue( 'config_error', $issue_message );

                    lgre_log_event(
                        'captcha_failed',
                        array(
                            'ip'       => $ip,
                            'username' => $username_safe,
                            'source'   => $source,
                        )
                    );

                    return new WP_Error(
                        'lgre_recaptcha_failed',
                        $generic_user_message
                    );
                }

                $verify_result = lgre_verify_recaptcha_v3_response(
                    $token,
                    $secret_key,
                    'wp_login',
                    lgre_get_recaptcha_v3_score_threshold(),
                    $ip
                );

                if ( empty( $verify_result['success'] ) ) {
                    $error_codes = array();
                    if ( isset( $verify_result['error_codes'] ) && is_array( $verify_result['error_codes'] ) ) {
                        $error_codes = array_map( 'sanitize_key', $verify_result['error_codes'] );
                    }

                    if ( in_array( 'missing-input', $error_codes, true ) || in_array( 'missing-input-response', $error_codes, true ) ) {
                        lgre_log_event(
                            'captcha_missing',
                            array(
                                'ip'       => $ip,
                                'username' => $username_safe,
                                'source'   => $source,
                            )
                        );

                        return new WP_Error(
                            'lgre_recaptcha_missing',
                            __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' )
                        );
                    }

                    lgre_log_event(
                        'captcha_failed',
                        array(
                            'ip'       => $ip,
                            'username' => $username_safe,
                            'source'   => $source,
                        )
                    );

                    return new WP_Error(
                        'lgre_recaptcha_failed',
                        $generic_user_message
                    );
                }
            } else {
                $verify_result = lgre_verify_recaptcha_response( $token, $ip, $token_present );

                if ( is_wp_error( $verify_result ) ) {
                    $error_code = $verify_result->get_error_code();

                    if ( in_array( $error_code, array( 'lgre_recaptcha_config_error', 'lgre_recaptcha_http_error' ), true ) ) {
                        lgre_log_event(
                            'captcha_failed',
                            array(
                                'ip'       => $ip,
                                'username' => $username_safe,
                                'source'   => $source,
                            )
                        );

                        return new WP_Error(
                            'lgre_recaptcha_failed',
                            $generic_user_message
                        );
                    }

                    if ( 'lgre_recaptcha_missing' === $error_code ) {
                        lgre_log_event(
                            'captcha_missing',
                            array(
                                'ip'       => $ip,
                                'username' => $username_safe,
                                'source'   => $source,
                            )
                        );

                        return new WP_Error(
                            'lgre_recaptcha_missing',
                            $verify_result->get_error_message()
                        );
                    }

                    lgre_log_event(
                        'captcha_failed',
                        array(
                            'ip'       => $ip,
                            'username' => $username_safe,
                            'source'   => $source,
                        )
                    );

                    return new WP_Error(
                        'lgre_recaptcha_failed',
                        $verify_result->get_error_message()
                    );
                }
            }

            return true;
        } )();

        if ( 'prepare' === $phase ) {
            if ( ! isset( $cached_results[ $cache_key ] ) || ! is_array( $cached_results[ $cache_key ] ) ) {
                $cached_results[ $cache_key ] = array();
            }

            $cached_results[ $cache_key ][] = $result;
        }

        return $result;
    }
}

if ( ! function_exists( 'lgre_wp_authenticate_user_recaptcha_gate' ) ) {
    /**
     * Reject locked or untrackable IPs and invalid reCAPTCHA before password hashing.
     *
     * @param WP_User|WP_Error $user     User object or previous error.
     * @param string           $password Submitted password.
     * @return WP_User|WP_Error
     */
    function lgre_wp_authenticate_user_recaptcha_gate( $user, $password ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed
        if ( is_wp_error( $user ) || ! $user instanceof WP_User ) {
            return $user;
        }
        $ip               = lgre_get_client_ip();
        $source           = lgre_get_request_source();
        $protect_required = lgre_login_protect_is_required_for_request( $source );

        if ( $protect_required && ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) ) {
            lgre_set_login_protect_response_headers( 503, 2, $source );

            return new WP_Error(
                'lgre_login_protect_busy',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        $applies = $protect_required && ! lgre_is_ip_whitelisted_for_login_protect( $ip );

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Authentication POST data is read-only and validated by the login flow.
        $username = isset( $_POST['log'] ) ? sanitize_text_field( wp_unslash( $_POST['log'] ) ) : ( isset( $user->user_login ) ? (string) $user->user_login : '' );
        $username = substr( $username, 0, 100 );
        $result   = lgre_verify_login_recaptcha_for_request( $username, 'prepare' );

        if ( is_wp_error( $result ) ) {
            return $result;
        }

        if ( $applies ) {
            $preflight = lgre_prepare_login_protect_request( $ip );

            if ( is_wp_error( $preflight ) ) {
                if ( 'lgre_ip_locked' === $preflight->get_error_code() ) {
                    $data              = $preflight->get_error_data();
                    $remaining_seconds = is_array( $data ) && isset( $data['remaining_seconds'] ) ? (int) $data['remaining_seconds'] : 0;
                    $message           = $preflight->get_error_message();

                    if ( '' === trim( (string) $message ) ) {
                        $message = __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
                    }

                    lgre_set_login_protect_response_headers( 429, $remaining_seconds, $source );

                    return new WP_Error( 'lgre_ip_locked', $message, $data );
                }

                lgre_set_login_protect_response_headers( 503, 2, $source );

                return new WP_Error(
                    'lgre_login_protect_busy',
                    __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
                );
            }
        }

        return $user;
    }
}
add_filter( 'wp_authenticate_user', 'lgre_wp_authenticate_user_recaptcha_gate', 1, 2 );

if ( ! function_exists( 'lgre_authenticate_security_layer' ) ) {
    /**
     * Main authentication filter: reCAPTCHA + Login Protect.
     *
     * @param WP_User|WP_Error|null $user     User object or error.
     * @param string                $username Username/email.
     * @param string                $password Password.
     * @return WP_User|WP_Error|null
     */
    function lgre_authenticate_security_layer( $user, $username, $password ) {

        $credential_error_codes = array(
            'invalid_username',
            'incorrect_password',
            'invalid_email',
        );
        /**
         * Filter additional authentication error codes treated as credential failures.
         *
         * @param string[]              $additional_codes Additional error codes.
         * @param WP_User|WP_Error|null $user             Authentication result.
         * @param string                $username         Submitted username or email.
         */
        $additional_codes = apply_filters( 'lgre_login_protect_credential_error_codes', array(), $user, $username );

        if ( is_array( $additional_codes ) ) {
            foreach ( $additional_codes as $additional_code ) {
                $additional_code = sanitize_key( (string) $additional_code );
                if ( '' !== $additional_code ) {
                    $credential_error_codes[] = $additional_code;
                }
            }
        }

        $credential_error_codes = array_values( array_unique( $credential_error_codes ) );
        $ip               = lgre_get_client_ip();
        $source           = lgre_get_request_source();
        $username_safe    = sanitize_text_field( substr( (string) $username, 0, 100 ) );
        $protect_required = lgre_login_protect_is_required_for_request( $source );

        if ( $protect_required && ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) ) {
            lgre_set_login_protect_response_headers( 503, 2, $source );

            return new WP_Error(
                'lgre_login_protect_busy',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        $applies                   = $protect_required && ! lgre_is_ip_whitelisted_for_login_protect( $ip );
        $lockout_triggered_request = false;

        $recaptcha_result = lgre_verify_login_recaptcha_for_request( $username, 'consume' );
        if ( is_wp_error( $recaptcha_result ) ) {
            return $recaptcha_result;
        }

        if ( $applies ) {
            $preflight = lgre_prepare_login_protect_request( $ip );

            if ( is_wp_error( $preflight ) ) {
                if ( 'lgre_ip_locked' === $preflight->get_error_code() ) {
                    $data              = $preflight->get_error_data();
                    $remaining_seconds = is_array( $data ) && isset( $data['remaining_seconds'] ) ? (int) $data['remaining_seconds'] : 0;
                    $message           = $preflight->get_error_message();

                    if ( '' === trim( (string) $message ) ) {
                        $message = __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
                    }

                    lgre_set_login_protect_response_headers( 429, $remaining_seconds, $source );

                    return new WP_Error( 'lgre_ip_locked', $message, $data );
                }

                lgre_set_login_protect_response_headers( 503, 2, $source );

                return new WP_Error(
                    'lgre_login_protect_busy',
                    __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
                );
            }
        }

        if ( $applies && is_wp_error( $user ) ) {
            $error_codes = $user->get_error_codes();
            $error_codes = is_array( $error_codes ) ? array_map( 'sanitize_key', $error_codes ) : array();
            $matches     = array_values( array_intersect( $credential_error_codes, $error_codes ) );
            $primary_code = ! empty( $matches ) ? (string) $matches[0] : $user->get_error_code();

            if ( ! empty( $matches ) ) {
                $registration = lgre_register_failed_login_attempt( $ip, $username_safe, $source );

                if ( is_wp_error( $registration ) ) {
                    lgre_set_login_protect_response_headers( 503, 2, $source );

                    $user = new WP_Error(
                        'lgre_login_protect_busy',
                        __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
                    );
                } else {
                    $remaining_after = isset( $registration['remaining'] ) ? (int) $registration['remaining'] : 0;
                    $is_locked       = ! empty( $registration['locked'] );

                    if ( $is_locked ) {
                        $lockout_until     = isset( $registration['lockout_until'] ) ? (int) $registration['lockout_until'] : 0;
                        $remaining_seconds = max( 0, $lockout_until - time() );

                        lgre_set_login_protect_response_headers( 429, $remaining_seconds, $source );

                        $lockout_message = lgre_get_login_protect_message();
                        if ( '' === trim( (string) $lockout_message ) ) {
                            $lockout_message = __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
                        }

                        $lockout_triggered_request = ! empty( $registration['newly_locked'] );
                        $user                      = new WP_Error( 'lgre_ip_locked', $lockout_message );
                    } elseif ( $remaining_after > 0 ) {
                        $message = $user->get_error_message( $primary_code );

                        if ( '' !== $message ) {
                            if ( $remaining_after > 1 ) {
                                $message .= ' ' . sprintf(
                                    /* translators: %d: number of remaining login attempts */
                                    __( 'You have %d login attempt(s) remaining.', 'webart-login-shield-recaptcha' ),
                                    $remaining_after
                                );
                            } else {
                                $message .= ' ' . __(
                                    'You have 1 login attempt remaining before your IP is temporarily locked.',
                                    'webart-login-shield-recaptcha'
                                );
                            }

                            $user->remove( $primary_code );
                            $user->add( $primary_code, $message );
                        }
                    }
                }
            } else {
                lgre_release_login_protect_reservation( $ip );

                if ( '' !== $username || '' !== $password ) {
                    lgre_log_event(
                        'login_protect_skipped_noncredential',
                        array(
                            'ip'       => $ip,
                            'username' => $username_safe,
                            'source'   => $source,
                        )
                    );
                }
            }
        }

        if ( is_wp_error( $user ) ) {
            $error_codes = $user->get_error_codes();
            $error_codes = is_array( $error_codes ) ? array_map( 'sanitize_key', $error_codes ) : array();
            $is_credential_failure = ! empty( array_intersect( $credential_error_codes, $error_codes ) );
            $is_new_lockout        = $lockout_triggered_request && in_array( 'lgre_ip_locked', $error_codes, true );

            if ( $is_credential_failure || $is_new_lockout ) {
                lgre_log_event(
                    'failed_login',
                    array(
                        'ip'       => $ip,
                        'username' => $username_safe,
                        'source'   => $source,
                    )
                );
            }

            return $user;
        }

        if ( $applies ) {
            if ( $user instanceof WP_User ) {
                lgre_reset_login_attempts_for_ip( $ip );
            } else {
                lgre_release_login_protect_reservation( $ip );
            }
        }

        if ( $user instanceof WP_User ) {
            lgre_log_event(
                'login_success',
                array(
                    'ip'       => $ip,
                    'username' => $username_safe,
                    'source'   => $source,
                )
            );
        }

        return $user;
    }
}

add_filter( 'authenticate', 'lgre_authenticate_security_layer', PHP_INT_MAX, 3 );

if ( ! function_exists( 'lgre_application_password_login_protect_context' ) ) {
    /**
     * Store per-request Login Protect context for REST Application Passwords.
     *
     * @param array|null $context Context to store.
     * @return array|null
     */
    function lgre_application_password_login_protect_context( $context = null ) {
        static $stored_context = null;

        if ( func_num_args() > 0 ) {
            $stored_context = is_array( $context ) ? $context : null;
        }

        return $stored_context;
    }
}

if ( ! function_exists( 'lgre_prepare_application_password_login_protect' ) ) {
    /**
     * Reserve Login Protect state before REST Application Password authentication.
     *
     * @param int|false $input_user Existing user ID or false.
     * @return int|false
     */
    function lgre_prepare_application_password_login_protect( $input_user ) {
        if ( ! empty( $input_user ) || lgre_application_password_login_protect_context() ) {
            return $input_user;
        }

        if ( ! defined( 'REST_REQUEST' ) || ! REST_REQUEST ) {
            return $input_user;
        }

        if ( ! isset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] ) ) {
            return $input_user;
        }

        if (
            ! function_exists( 'wp_is_application_passwords_available' ) ||
            ! wp_is_application_passwords_available() ||
            ! class_exists( 'WP_Application_Passwords' ) ||
            ! WP_Application_Passwords::is_in_use()
        ) {
            return $input_user;
        }

        $source = 'rest';
        if ( ! lgre_login_protect_is_required_for_request( $source ) ) {
            return $input_user;
        }

        $ip       = lgre_get_client_ip();
        $username = sanitize_text_field( wp_unslash( (string) $_SERVER['PHP_AUTH_USER'] ) );
        $username = substr( $username, 0, 100 );

        if ( '' !== $ip && false !== filter_var( $ip, FILTER_VALIDATE_IP ) && lgre_is_ip_whitelisted_for_login_protect( $ip ) ) {
            return $input_user;
        }

        $context = array(
            'applies'         => true,
            'handled'         => false,
            'ip'              => $ip,
            'preflight_error' => null,
            'source'          => $source,
            'username'        => $username,
        );

        if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            $context['preflight_error'] = new WP_Error(
                'lgre_login_protect_busy',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        } else {
            $preflight = lgre_prepare_login_protect_request( $ip );
            if ( is_wp_error( $preflight ) ) {
                $context['preflight_error'] = $preflight;
            }
        }

        lgre_application_password_login_protect_context( $context );

        return $input_user;
    }
}
add_filter( 'determine_current_user', 'lgre_prepare_application_password_login_protect', 19 );

if ( ! function_exists( 'lgre_cleanup_unused_application_password_login_protect_reservation' ) ) {
    /**
     * Release an unused reservation when another authentication method resolved the user.
     *
     * @param int|false $input_user Existing user ID or false.
     * @return int|false
     */
    function lgre_cleanup_unused_application_password_login_protect_reservation( $input_user ) {
        $context = lgre_application_password_login_protect_context();

        if (
            empty( $input_user ) ||
            ! is_array( $context ) ||
            empty( $context['applies'] ) ||
            ! empty( $context['handled'] )
        ) {
            return $input_user;
        }

        $context['handled'] = true;
        lgre_application_password_login_protect_context( $context );

        $ip = isset( $context['ip'] ) ? (string) $context['ip'] : '';
        lgre_release_login_protect_reservation( $ip );

        return $input_user;
    }
}
add_filter( 'determine_current_user', 'lgre_cleanup_unused_application_password_login_protect_reservation', 21 );

if ( ! function_exists( 'lgre_cleanup_rejected_application_password_api_request' ) ) {
    /**
     * Release an unused reservation when Application Passwords reject the request context.
     *
     * @param bool $is_api_request Whether Application Passwords may authenticate the request.
     * @return bool
     */
    function lgre_cleanup_rejected_application_password_api_request( $is_api_request ) {
        if ( $is_api_request ) {
            return $is_api_request;
        }

        $context = lgre_application_password_login_protect_context();

        if (
            ! is_array( $context ) ||
            empty( $context['applies'] ) ||
            ! empty( $context['handled'] )
        ) {
            return $is_api_request;
        }

        $context['handled'] = true;
        lgre_application_password_login_protect_context( $context );

        $ip = isset( $context['ip'] ) ? (string) $context['ip'] : '';
        lgre_release_login_protect_reservation( $ip );

        return $is_api_request;
    }
}
add_filter( 'application_password_is_api_request', 'lgre_cleanup_rejected_application_password_api_request', PHP_INT_MAX );

if ( ! function_exists( 'lgre_set_application_password_login_protect_error' ) ) {
    /**
     * Replace an Application Password error with a Login Protect response.
     *
     * @param WP_Error $error         Error returned by WordPress.
     * @param WP_Error $protect_error Login Protect error.
     * @return void
     */
    function lgre_set_application_password_login_protect_error( $error, $protect_error ) {
        if ( ! is_wp_error( $error ) || ! is_wp_error( $protect_error ) ) {
            return;
        }

        foreach ( $error->get_error_codes() as $code ) {
            $error->remove( $code );
        }

        $protect_code = $protect_error->get_error_code();
        $message      = $protect_error->get_error_message();
        $data         = $protect_error->get_error_data();
        $data         = is_array( $data ) ? $data : array();

        if ( 'lgre_ip_locked' === $protect_code ) {
            if ( '' === trim( (string) $message ) ) {
                $message = __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
            }

            $data['status'] = 429;
            $error->add( 'lgre_ip_locked', $message, $data );
            return;
        }

        $data['status'] = 503;
        $error->add(
            'lgre_login_protect_busy',
            __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' ),
            $data
        );
    }
}

if ( ! function_exists( 'lgre_block_application_password_when_login_protect_rejects' ) ) {
    /**
     * Block a valid Application Password when Login Protect preflight rejected the request.
     *
     * @param WP_Error $error    Authentication error container.
     * @param WP_User  $user     User being authenticated.
     * @param array    $item     Application Password details.
     * @param string   $password Raw Application Password.
     * @return void
     */
    function lgre_block_application_password_when_login_protect_rejects( $error, $user, $item, $password ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed
        $context = lgre_application_password_login_protect_context();

        if ( ! is_array( $context ) || empty( $context['applies'] ) || ! is_wp_error( $context['preflight_error'] ) ) {
            return;
        }

        lgre_set_application_password_login_protect_error( $error, $context['preflight_error'] );
    }
}
add_action( 'wp_authenticate_application_password_errors', 'lgre_block_application_password_when_login_protect_rejects', 1, 4 );

if ( ! function_exists( 'lgre_handle_application_password_failed_authentication' ) ) {
    /**
     * Register failed REST Application Password authentication attempts.
     *
     * @param WP_Error $error Authentication error.
     * @return void
     */
    function lgre_handle_application_password_failed_authentication( $error ) {
        $context = lgre_application_password_login_protect_context();

        if (
            ! is_wp_error( $error ) ||
            ! is_array( $context ) ||
            empty( $context['applies'] ) ||
            ! empty( $context['handled'] )
        ) {
            return;
        }

        $context['handled'] = true;
        lgre_application_password_login_protect_context( $context );

        if ( is_wp_error( $context['preflight_error'] ) ) {
            lgre_set_application_password_login_protect_error( $error, $context['preflight_error'] );
            return;
        }

        $ip       = isset( $context['ip'] ) ? (string) $context['ip'] : '';
        $source   = isset( $context['source'] ) ? sanitize_key( (string) $context['source'] ) : 'rest';
        $username = isset( $context['username'] ) ? sanitize_text_field( (string) $context['username'] ) : '';
        $codes    = array_map( 'sanitize_key', $error->get_error_codes() );
        $matches  = array_values( array_intersect( array( 'invalid_username', 'invalid_email', 'incorrect_password' ), $codes ) );

        if ( empty( $matches ) ) {
            lgre_release_login_protect_reservation( $ip );

            if ( '' !== $username ) {
                lgre_log_event(
                    'login_protect_skipped_noncredential',
                    array(
                        'ip'       => $ip,
                        'username' => $username,
                        'source'   => $source,
                    )
                );
            }

            return;
        }

        $registration = lgre_register_failed_login_attempt( $ip, $username, $source );

        if ( is_wp_error( $registration ) ) {
            lgre_set_application_password_login_protect_error( $error, $registration );
            return;
        }

        $remaining = isset( $registration['remaining'] ) ? (int) $registration['remaining'] : 0;
        $is_locked = ! empty( $registration['locked'] );

        if ( $is_locked ) {
            $lockout_until = isset( $registration['lockout_until'] ) ? (int) $registration['lockout_until'] : 0;
            $lock_error    = new WP_Error(
                'lgre_ip_locked',
                lgre_get_login_protect_message(),
                array(
                    'lockout_until'     => $lockout_until,
                    'remaining_seconds' => max( 0, $lockout_until - time() ),
                )
            );

            lgre_set_application_password_login_protect_error( $error, $lock_error );
        } elseif ( $remaining > 0 ) {
            $primary_code = (string) $matches[0];
            $message      = $error->get_error_message( $primary_code );
            $data         = $error->get_error_data( $primary_code );

            if ( '' !== $message ) {
                if ( $remaining > 1 ) {
                    $message .= ' ' . sprintf(
                        /* translators: %d: number of remaining login attempts */
                        __( 'You have %d login attempt(s) remaining.', 'webart-login-shield-recaptcha' ),
                        $remaining
                    );
                } else {
                    $message .= ' ' . __(
                        'You have 1 login attempt remaining before your IP is temporarily locked.',
                        'webart-login-shield-recaptcha'
                    );
                }

                $error->remove( $primary_code );
                $error->add( $primary_code, $message, $data );
            }
        }

        lgre_log_event(
            'failed_login',
            array(
                'ip'       => $ip,
                'username' => $username,
                'source'   => $source,
            )
        );
    }
}
add_action( 'application_password_failed_authentication', 'lgre_handle_application_password_failed_authentication', 1 );

if ( ! function_exists( 'lgre_handle_application_password_success' ) ) {
    /**
     * Reset Login Protect state after successful REST Application Password authentication.
     *
     * @param WP_User $user User who authenticated.
     * @param array   $item Application Password details.
     * @return void
     */
    function lgre_handle_application_password_success( $user, $item ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed
        $context = lgre_application_password_login_protect_context();

        if ( ! is_array( $context ) || empty( $context['applies'] ) || ! empty( $context['handled'] ) ) {
            return;
        }

        $context['handled'] = true;
        lgre_application_password_login_protect_context( $context );

        $ip       = isset( $context['ip'] ) ? (string) $context['ip'] : '';
        $source   = isset( $context['source'] ) ? sanitize_key( (string) $context['source'] ) : 'rest';
        $username = isset( $context['username'] ) ? sanitize_text_field( (string) $context['username'] ) : '';

        lgre_reset_login_attempts_for_ip( $ip );

        lgre_log_event(
            'login_success',
            array(
                'ip'       => $ip,
                'username' => $username,
                'source'   => $source,
            )
        );
    }
}
add_action( 'application_password_did_authenticate', 'lgre_handle_application_password_success', 1, 2 );
