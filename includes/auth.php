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

    $done = get_option( 'lgre_autoload_fix_done', '0' );
    if ( '1' === (string) $done ) {
        return;
    }

    global $wpdb;

    $targets = array(
        LGRE_OPTION_LOGIN_PROTECT_STATE,
        LGRE_OPTION_EVENT_LOG,
    );

    foreach ( $targets as $option_name ) {
        $wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->options,
            array( 'autoload' => 'no' ),
            array(
                'option_name' => $option_name,
                'autoload'    => 'yes',
            ),
            array( '%s' ),
            array( '%s', '%s' )
        );
    }

    wp_cache_delete( 'alloptions', 'options' );

    update_option( 'lgre_autoload_fix_done', '1', false );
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

        $serving_proxy = ( defined( 'LGRE_SERVING_LOGIN_PROXY' ) && LGRE_SERVING_LOGIN_PROXY );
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
            $message = __( 'reCAPTCHA configuration error. Please check your keys and allowed domains.', 'webart-login-shield-recaptcha' );

            lgre_maybe_set_last_recaptcha_issue( 'config_error', $message );

            return new WP_Error(
                'lgre_recaptcha_config_error',
                $message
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
            lgre_maybe_set_last_recaptcha_issue( '', '' );
            return true;
        }

        $error_codes = isset( $body['error-codes'] ) ? (array) $body['error-codes'] : array();

        $config_error_codes = array(
            'invalid-input-secret',
            'missing-input-secret',
            'bad-request',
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

        $message = __( 'reCAPTCHA configuration error. Please check your keys and allowed domains.', 'webart-login-shield-recaptcha' );

        lgre_maybe_set_last_recaptcha_issue( 'config_error', $message );

        return new WP_Error(
            'lgre_recaptcha_config_error',
            $message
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

if ( ! function_exists( 'lgre_get_request_source' ) ) {
    /**
     * Get request source identifier for logging.
     *
     * @return string 'wp-login'|'rest'|'xmlrpc'
     */
    function lgre_get_request_source() {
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
     * Save Login Protect state (autoload disabled).
     *
     * @param array $state State array.
     * @return void
     */
    function lgre_set_raw_login_protect_state( $state ) {
        if ( ! is_array( $state ) ) {
            $state = array();
        }

        $option_name = LGRE_OPTION_LOGIN_PROTECT_STATE;

        $existing = get_option( $option_name, '__lgre_missing__' );

        if ( '__lgre_missing__' === $existing ) {
            if ( add_option( $option_name, $state, '', 'no' ) ) {
                return;
            }
        }

        update_option( $option_name, $state, false );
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

        $now = current_time( 'timestamp' );
        return ( $lockout_until > $now );
    }
}

if ( ! function_exists( 'lgre_register_failed_login_attempt' ) ) {
    /**
     * Register a failed login attempt for IP.
     *
     * @param string $ip       IP address.
     * @param string $username Username.
     * @param string $source   Source identifier.
     * @return void
     */
    function lgre_register_failed_login_attempt( $ip, $username, $source ) {
        if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return;
        }

        $max_attempts = (int) lgre_get_login_protect_max_attempts();
        $lockout_time = (int) lgre_get_login_protect_lockout_time();

        if ( $max_attempts <= 0 || $lockout_time <= 0 ) {
            return;
        }

        $username_safe = sanitize_text_field( substr( (string) $username, 0, 100 ) );

        $state = lgre_get_raw_login_protect_state();

        if ( empty( $state[ $ip ] ) || ! is_array( $state[ $ip ] ) ) {
            $state[ $ip ] = array(
                'attempts'      => 0,
                'last_attempt'  => 0,
                'lockout_until' => 0,
                'last_username' => '',
            );
        }

        $entry       = $state[ $ip ];
        $now         = current_time( 'timestamp' );
        $time_window = (int) lgre_get_login_protect_time_window();

        $lockout_until = isset( $entry['lockout_until'] ) ? (int) $entry['lockout_until'] : 0;
        if ( $lockout_until > 0 && $lockout_until <= $now ) {
            $entry['attempts']      = 0;
            $entry['lockout_until'] = 0;
        }

        if ( $time_window > 0 && ! empty( $entry['last_attempt'] ) ) {
            $diff = $now - (int) $entry['last_attempt'];
            if ( $diff > ( $time_window * 60 ) ) {
                $entry['attempts'] = 0;
            }
        }

        $entry['attempts']      = isset( $entry['attempts'] ) ? ( (int) $entry['attempts'] + 1 ) : 1;
        $entry['last_attempt']  = $now;
        $entry['last_username'] = $username_safe;

        if ( $entry['attempts'] >= $max_attempts ) {
            $entry['lockout_until'] = $now + ( $lockout_time * 60 );

            lgre_log_event(
                'ip_locked',
                array(
                    'ip'       => $ip,
                    'username' => $username_safe,
                    'source'   => $source,
                )
            );
        }

        $state[ $ip ] = $entry;

        $ttl_seconds = 7 * DAY_IN_SECONDS;
        $max_ips     = 1000;

        foreach ( $state as $state_ip => $state_entry ) {
            $last_attempt  = isset( $state_entry['last_attempt'] ) ? (int) $state_entry['last_attempt'] : 0;
            $lockout_until = isset( $state_entry['lockout_until'] ) ? (int) $state_entry['lockout_until'] : 0;

            if ( $lockout_until > 0 && $now < $lockout_until ) {
                continue;
            }

            if ( $last_attempt > 0 && ( $now - $last_attempt ) > $ttl_seconds ) {
                unset( $state[ $state_ip ] );
            }
        }

        if ( count( $state ) > $max_ips ) {
            uasort(
                $state,
                static function ( $a, $b ) {
                    $a_time = isset( $a['last_attempt'] ) ? (int) $a['last_attempt'] : 0;
                    $b_time = isset( $b['last_attempt'] ) ? (int) $b['last_attempt'] : 0;
                    if ( $a_time === $b_time ) {
                        return 0;
                    }
                    return ( $a_time < $b_time ) ? -1 : 1;
                }
            );

            $state = array_slice( $state, -$max_ips, null, true );
        }

        lgre_set_raw_login_protect_state( $state );
    }
}

if ( ! function_exists( 'lgre_reset_login_attempts_for_ip' ) ) {
    /**
     * Reset login attempts for IP on successful login.
     *
     * @param string $ip IP address.
     * @return void
     */
    function lgre_reset_login_attempts_for_ip( $ip ) {
        if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return;
        }

        $state = lgre_get_raw_login_protect_state();

        if ( empty( $state[ $ip ] ) || ! is_array( $state[ $ip ] ) ) {
            return;
        }

        $state[ $ip ]['attempts']      = 0;
        $state[ $ip ]['last_attempt']  = 0;
        $state[ $ip ]['lockout_until'] = 0;

        lgre_set_raw_login_protect_state( $state );
    }
}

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

        $ip            = lgre_get_client_ip();
        $source        = lgre_get_request_source();
        $is_rest       = ( 'rest' === $source );
        $is_xml        = ( 'xmlrpc' === $source );
        $username_safe = sanitize_text_field( substr( (string) $username, 0, 100 ) );

        $login_protect_applies = lgre_login_protect_enabled()
            && lgre_login_protect_applies_for_source( $source )
            && ! lgre_is_ip_whitelisted_for_login_protect( $ip );

        $state                     = null;
        $lockout_triggered_request  = false;

        if ( $login_protect_applies && ! $is_rest && ! $is_xml && lgre_is_wp_login_post_attempt() ) {
            $state = lgre_get_raw_login_protect_state();

            if ( lgre_is_ip_currently_locked( $ip, $state ) ) {
                $lockout_until     = ( isset( $state[ $ip ] ) && is_array( $state[ $ip ] ) && isset( $state[ $ip ]['lockout_until'] ) ) ? (int) $state[ $ip ]['lockout_until'] : 0;
                $remaining_seconds = max( 0, (int) ( $lockout_until - current_time( 'timestamp' ) ) );

                if ( ! headers_sent() ) {
                    status_header( 429 );
                    header( 'Retry-After: ' . absint( $remaining_seconds ) );
                    nocache_headers();
                }

                $message = lgre_get_login_protect_message();
                if ( '' === trim( (string) $message ) ) {
                    $message = __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
                }

                return new WP_Error(
                    'lgre_ip_locked',
                    $message
                );
            }
        }

        if (
            lgre_is_recaptcha_enabled() &&
            ! lgre_is_ip_whitelisted_for_recaptcha( $ip ) &&
            ! $is_rest &&
            ! $is_xml &&
            lgre_is_wp_login_post_attempt()
        ) {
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

            $generic_user_message = __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' );

            if ( 'widget_error' === $status ) {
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

        if ( $login_protect_applies ) {
            if ( null === $state ) {
                $state = lgre_get_raw_login_protect_state();
            }

            if ( lgre_is_ip_currently_locked( $ip, $state ) ) {
                $message = lgre_get_login_protect_message();
                if ( '' === trim( (string) $message ) ) {
                    $message = __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
                }

                $user = new WP_Error(
                    'lgre_ip_locked',
                    $message
                );
            } else {
                if ( is_wp_error( $user ) ) {
                    $primary_code = $user->get_error_code();

                    if ( in_array( $primary_code, $credential_error_codes, true ) ) {
                        $max_attempts = (int) lgre_get_login_protect_max_attempts();

                        if ( $max_attempts > 0 ) {
                            $attempts_before = 0;
                            $now             = current_time( 'timestamp' );
                            $time_window     = (int) lgre_get_login_protect_time_window();

                            if ( isset( $state[ $ip ] ) && is_array( $state[ $ip ] ) ) {
                                $entry          = $state[ $ip ];
                                $attempts_before = isset( $entry['attempts'] ) ? (int) $entry['attempts'] : 0;

                                $lockout_until = isset( $entry['lockout_until'] ) ? (int) $entry['lockout_until'] : 0;
                                if ( $lockout_until > 0 && $lockout_until <= $now ) {
                                    $attempts_before = 0;
                                } elseif ( $time_window > 0 && ! empty( $entry['last_attempt'] ) ) {
                                    $diff = $now - (int) $entry['last_attempt'];
                                    if ( $diff > ( $time_window * 60 ) ) {
                                        $attempts_before = 0;
                                    }
                                }
                            }

                            $attempts_after  = $attempts_before + 1;
                            $remaining_after = $max_attempts - $attempts_after;

                            if ( $remaining_after > 0 ) {
                                $message = $user->get_error_message( $primary_code );

                                if ( '' !== $message ) {
                                    if ( $remaining_after > 1 ) {
                                        $message .= ' ' . sprintf(
                                            /* translators: %d: number of remaining login attempts */
                                            __( 'You have %d login attempt(s) remaining.', 'webart-login-shield-recaptcha' ),
                                            (int) $remaining_after
                                        );
                                    } elseif ( 1 === $remaining_after ) {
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

                        lgre_register_failed_login_attempt( $ip, $username_safe, $source );

                        $state = lgre_get_raw_login_protect_state();

                        if ( ! $is_rest && ! $is_xml && lgre_is_wp_login_post_attempt() && lgre_is_ip_currently_locked( $ip, $state ) ) {
                            $lockout_until     = ( isset( $state[ $ip ] ) && is_array( $state[ $ip ] ) && isset( $state[ $ip ]['lockout_until'] ) ) ? (int) $state[ $ip ]['lockout_until'] : 0;
                            $remaining_seconds = max( 0, (int) ( $lockout_until - current_time( 'timestamp' ) ) );

                            if ( ! headers_sent() ) {
                                status_header( 429 );
                                header( 'Retry-After: ' . absint( $remaining_seconds ) );
                                nocache_headers();
                            }

                            $lockout_message = lgre_get_login_protect_message();
                            if ( '' === trim( (string) $lockout_message ) ) {
                                $lockout_message = __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
                            }

                            $lockout_triggered_request = true;

                            $user->remove( $primary_code );
                            $user->add( 'lgre_ip_locked', $lockout_message );
                        }
                    } else {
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
                } elseif ( $user instanceof WP_User ) {
                    lgre_reset_login_attempts_for_ip( $ip );
                }
            }
        }

        if ( is_wp_error( $user ) ) {
            $error_code = $user->get_error_code();

            if ( in_array( $error_code, $credential_error_codes, true ) || ( 'lgre_ip_locked' === $error_code && $lockout_triggered_request ) ) {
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

add_filter( 'authenticate', 'lgre_authenticate_security_layer', 30, 3 );
