<?php
/**
 * Helper functions for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

if ( ! function_exists( 'lgre_get_autoloaded_option_values' ) ) {
    /**
     * Get option autoload values treated as enabled by WordPress.
     *
     * @return string[]
     */
    function lgre_get_autoloaded_option_values() {
        $values = array( 'yes', 'on', 'auto-on', 'auto' );

        if ( function_exists( 'wp_autoload_values_to_autoload' ) ) {
            $values = apply_filters( 'wp_autoload_values_to_autoload', $values ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core hook.
        }

        $values = is_array( $values ) ? array_map( 'sanitize_key', $values ) : array();
        $values = array_values( array_intersect( $values, array( 'yes', 'on', 'auto-on', 'auto' ) ) );

        return ! empty( $values ) ? $values : array( 'yes' );
    }
}

if ( ! function_exists( 'lgre_set_option_noautoload' ) ) {
    /**
     * Ensure that an existing option is not autoloaded.
     *
     * @param string $option_name Option name.
     * @return bool
     */
    function lgre_set_option_noautoload( $option_name ) {
        global $wpdb;

        $option_name = is_string( $option_name ) ? trim( $option_name ) : '';
        if ( '' === $option_name || ! isset( $wpdb ) || ! is_object( $wpdb ) || empty( $wpdb->options ) ) {
            return false;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $autoload = $wpdb->get_var(
            $wpdb->prepare(
                "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s LIMIT 1",
                $option_name
            )
        );

        if ( null === $autoload ) {
            return true;
        }

        if ( ! in_array( (string) $autoload, lgre_get_autoloaded_option_values(), true ) ) {
            return true;
        }

        $updated = $wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->options,
            array( 'autoload' => 'no' ),
            array(
                'option_name' => $option_name,
                'autoload'    => (string) $autoload,
            ),
            array( '%s' ),
            array( '%s', '%s' )
        );

        if ( false === $updated ) {
            return false;
        }

        wp_cache_delete( $option_name, 'options' );
        wp_cache_delete( 'alloptions', 'options' );

        return true;
    }
}

if ( ! function_exists( 'lgre_update_option_noautoload' ) ) {
    /**
     * Update an option while keeping autoload disabled.
     *
     * @param string $option_name Option name.
     * @param mixed  $value       Value to store.
     * @return bool
     */
    function lgre_update_option_noautoload( $option_name, $value ) {
        $option_name = is_string( $option_name ) ? trim( $option_name ) : '';
        if ( '' === $option_name ) {
            return false;
        }

        $missing  = '__lgre_missing__';
        $existing = get_option( $option_name, $missing );

        if ( $missing === $existing ) {
            if ( true === add_option( $option_name, $value, '', 'no' ) ) {
                return true;
            }

            $existing = get_option( $option_name, $missing );
        }

        if ( $missing === $existing ) {
            return false;
        }

        if ( $existing !== $value ) {
            $updated = update_option( $option_name, $value, false );
            if ( ! $updated && get_option( $option_name, $missing ) !== $value ) {
                return false;
            }
        }

        return lgre_set_option_noautoload( $option_name );
    }
}

if ( ! function_exists( 'lgre_delete_option_if_value_matches' ) ) {
    /**
     * Delete an option only when its serialized value still matches.
     *
     * @param string $option_name  Option name.
     * @param mixed  $expected     Expected value.
     * @return bool
     */
    function lgre_delete_option_if_value_matches( $option_name, $expected ) {
        global $wpdb;

        $option_name = is_string( $option_name ) ? trim( $option_name ) : '';
        if ( '' === $option_name || ! isset( $wpdb ) || ! is_object( $wpdb ) || empty( $wpdb->options ) ) {
            return false;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $deleted = $wpdb->query(
            $wpdb->prepare(
                "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
                $option_name,
                maybe_serialize( $expected )
            )
        );

        if ( $deleted ) {
            wp_cache_delete( $option_name, 'options' );
            return true;
        }

        return false;
    }
}

if ( ! function_exists( 'lgre_acquire_option_lock' ) ) {
    /**
     * Acquire a short-lived database-backed option lock.
     *
     * @param string $option_name Lock option name.
     * @param float  $wait_seconds Maximum wait time.
     * @param int    $ttl_seconds Lock lifetime.
     * @return array|false Lock payload or false.
     */
    function lgre_acquire_option_lock( $option_name, $wait_seconds = 1.5, $ttl_seconds = 10 ) {
        $option_name = is_string( $option_name ) ? trim( $option_name ) : '';
        if ( '' === $option_name ) {
            return false;
        }

        $wait_seconds = max( 0.05, min( 5, (float) $wait_seconds ) );
        $ttl_seconds  = max( 2, min( 30, (int) $ttl_seconds ) );
        $deadline     = microtime( true ) + $wait_seconds;

        do {
            $lock = array(
                'token'   => wp_generate_uuid4(),
                'expires' => time() + $ttl_seconds,
            );

            if ( add_option( $option_name, $lock, '', 'no' ) ) {
                return $lock;
            }

            $current = get_option( $option_name, array() );
            if ( is_array( $current ) && isset( $current['expires'] ) && (int) $current['expires'] <= time() ) {
                lgre_delete_option_if_value_matches( $option_name, $current );
            }

            if ( microtime( true ) >= $deadline ) {
                break;
            }

            usleep( 20000 );
        } while ( true );

        return false;
    }
}

if ( ! function_exists( 'lgre_release_option_lock' ) ) {
    /**
     * Release an option lock owned by the current operation.
     *
     * @param string $option_name Lock option name.
     * @param array  $lock        Lock payload.
     * @return bool
     */
    function lgre_release_option_lock( $option_name, $lock ) {
        if ( ! is_array( $lock ) || empty( $lock['token'] ) ) {
            return false;
        }

        return lgre_delete_option_if_value_matches( $option_name, $lock );
    }
}

if ( ! function_exists( 'lgre_get_login_protect_lock_option' ) ) {
    /**
     * Get the Login Protect lock option name.
     *
     * @return string
     */
    function lgre_get_login_protect_lock_option() {
        return defined( 'LGRE_OPTION_LOGIN_PROTECT_LOCK' ) ? LGRE_OPTION_LOGIN_PROTECT_LOCK : 'lgre_login_protect_state_lock';
    }
}

if ( ! function_exists( 'lgre_get_event_log_lock_option' ) ) {
    /**
     * Get the event log lock option name.
     *
     * @return string
     */
    function lgre_get_event_log_lock_option() {
        return defined( 'LGRE_OPTION_EVENT_LOG_LOCK' ) ? LGRE_OPTION_EVENT_LOG_LOCK : 'lgre_event_log_lock';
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

if ( ! function_exists( 'lgre_normalize_recaptcha_type' ) ) {
    function lgre_normalize_recaptcha_type( $value ) {
        $value = is_string( $value ) ? sanitize_key( $value ) : '';

        if ( defined( 'LGRE_RECAPTCHA_TYPE_V3' ) && LGRE_RECAPTCHA_TYPE_V3 === $value ) {
            return LGRE_RECAPTCHA_TYPE_V3;
        }

        return defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox';
    }
}

if ( ! function_exists( 'lgre_get_recaptcha_type' ) ) {
    function lgre_get_recaptcha_type() {
        $default = defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox';
        $option  = defined( 'LGRE_OPTION_RECAPTCHA_TYPE' ) ? LGRE_OPTION_RECAPTCHA_TYPE : 'lgre_recaptcha_type';
        $value   = get_option( $option, $default );

        return lgre_normalize_recaptcha_type( $value );
    }
}

if ( ! function_exists( 'lgre_get_recaptcha_config_type' ) ) {
    function lgre_get_recaptcha_config_type() {
        $default = function_exists( 'lgre_get_recaptcha_type' ) ? lgre_get_recaptcha_type() : ( defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox' );
        $option  = defined( 'LGRE_OPTION_RECAPTCHA_CONFIG_TYPE' ) ? LGRE_OPTION_RECAPTCHA_CONFIG_TYPE : 'lgre_recaptcha_config_type';
        $value   = get_option( $option, $default );

        return lgre_normalize_recaptcha_type( $value );
    }
}

if ( ! function_exists( 'lgre_is_recaptcha_v2' ) ) {
    function lgre_is_recaptcha_v2() {
        return lgre_get_recaptcha_type() === ( defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox' );
    }
}

if ( ! function_exists( 'lgre_is_recaptcha_v3' ) ) {
    function lgre_is_recaptcha_v3() {
        return lgre_get_recaptcha_type() === ( defined( 'LGRE_RECAPTCHA_TYPE_V3' ) ? LGRE_RECAPTCHA_TYPE_V3 : 'v3_score' );
    }
}

if ( ! function_exists( 'lgre_get_recaptcha_v3_site_key' ) ) {
    function lgre_get_recaptcha_v3_site_key() {
        $option = defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) ? LGRE_OPTION_RECAPTCHA_V3_SITE_KEY : 'lgre_recaptcha_v3_site_key';
        $key    = get_option( $option, '' );
        return is_string( $key ) ? trim( $key ) : '';
    }
}

if ( ! function_exists( 'lgre_get_recaptcha_v3_secret_key' ) ) {
    function lgre_get_recaptcha_v3_secret_key() {
        $option = defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) ? LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY : 'lgre_recaptcha_v3_secret_key';
        $key    = get_option( $option, '' );
        return is_string( $key ) ? trim( $key ) : '';
    }
}

if ( ! function_exists( 'lgre_normalize_recaptcha_v3_score_threshold' ) ) {
    function lgre_normalize_recaptcha_v3_score_threshold( $value ) {
        $default = defined( 'LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD' ) ? LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD : '0.5';

        if ( is_string( $value ) ) {
            $value = str_replace( ',', '.', trim( $value ) );
        }

        if ( ! is_numeric( $value ) ) {
            $value = $default;
        }

        $value = (float) $value;

        if ( $value < 0 ) {
            $value = 0;
        } elseif ( $value > 1 ) {
            $value = 1;
        }

        return rtrim( rtrim( number_format( $value, 2, '.', '' ), '0' ), '.' );
    }
}

if ( ! function_exists( 'lgre_get_recaptcha_v3_score_threshold' ) ) {
    function lgre_get_recaptcha_v3_score_threshold() {
        $default = defined( 'LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD' ) ? LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD : '0.5';
        $option  = defined( 'LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD' ) ? LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD : 'lgre_recaptcha_v3_score_threshold';
        $value   = get_option( $option, $default );

        return (float) lgre_normalize_recaptcha_v3_score_threshold( $value );
    }
}

if ( ! function_exists( 'lgre_get_active_recaptcha_site_key' ) ) {
    function lgre_get_active_recaptcha_site_key() {
        return lgre_is_recaptcha_v3() ? lgre_get_recaptcha_v3_site_key() : lgre_get_site_key();
    }
}

if ( ! function_exists( 'lgre_get_active_recaptcha_secret_key' ) ) {
    function lgre_get_active_recaptcha_secret_key() {
        return lgre_is_recaptcha_v3() ? lgre_get_recaptcha_v3_secret_key() : lgre_get_secret_key();
    }
}

if ( ! function_exists( 'lgre_recaptcha_compute_fingerprint' ) ) {
    function lgre_recaptcha_compute_fingerprint( $site_key, $secret_key ) {
        $site_key   = is_string( $site_key ) ? trim( $site_key ) : '';
        $secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';

        return hash( 'sha256', $site_key . '|' . $secret_key );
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

if ( ! function_exists( 'lgre_get_client_ip' ) ) {
    /**
     * Resolve the client IP using the canonical request IP resolver.
     *
     * @return string
     */
    function lgre_get_client_ip() {
        $ip = function_exists( 'lgre_get_request_ip' ) ? lgre_get_request_ip() : '';
        $ip = is_string( $ip ) ? substr( trim( $ip ), 0, 45 ) : '';

        return ( '' !== $ip && false !== filter_var( $ip, FILTER_VALIDATE_IP ) ) ? $ip : '';
    }
}

if ( ! function_exists( 'lgre_get_timestamp_storage_version' ) ) {
    /**
     * Get the current stored timestamp schema version.
     *
     * @return int
     */
    function lgre_get_timestamp_storage_version() {
        return 2;
    }
}

if ( ! function_exists( 'lgre_get_login_protect_max_state_entries' ) ) {
    /**
     * Get the configured Login Protect state capacity.
     *
     * @return int
     */
    function lgre_get_login_protect_max_state_entries() {
        /**
         * Filter the configured Login Protect state capacity.
         *
         * @param int $max_ips Configured state capacity for admitting and pruning entries.
         */
        $max_ips = (int) apply_filters( 'lgre_login_protect_max_state_entries', 1000 );

        return max( 1, min( 10000, $max_ips ) );
    }
}

if ( ! function_exists( 'lgre_evict_oldest_inactive_login_protect_entry' ) ) {
    /**
     * Remove the oldest inactive Login Protect entry to make room for a new IP.
     *
     * Active lockouts and active reservations are never evicted.
     *
     * @param array $state State array.
     * @param int   $now   Current Unix timestamp.
     * @return array{state:array,evicted:bool}
     */
    function lgre_evict_oldest_inactive_login_protect_entry( array $state, $now ) {
        $now              = max( 0, (int) $now );
        $candidate_ip     = '';
        $candidate_time   = PHP_INT_MAX;

        foreach ( $state as $state_ip => $state_entry ) {
            if ( ! is_string( $state_ip ) || ! is_array( $state_entry ) ) {
                continue;
            }

            $lockout_until     = isset( $state_entry['lockout_until'] ) ? (int) $state_entry['lockout_until'] : 0;
            $reservation_until = isset( $state_entry['reservation_until'] ) ? (int) $state_entry['reservation_until'] : 0;
            $reservation_count = isset( $state_entry['reservation_count'] )
                ? max( 0, (int) $state_entry['reservation_count'] )
                : ( $reservation_until > $now ? 1 : 0 );

            if ( $lockout_until > $now || ( $reservation_count > 0 && $reservation_until > $now ) ) {
                continue;
            }

            $last_attempt = isset( $state_entry['last_attempt'] ) ? max( 0, (int) $state_entry['last_attempt'] ) : 0;

            if (
                '' === $candidate_ip
                || $last_attempt < $candidate_time
                || ( $last_attempt === $candidate_time && strcmp( $state_ip, $candidate_ip ) < 0 )
            ) {
                $candidate_ip   = $state_ip;
                $candidate_time = $last_attempt;
            }
        }

        if ( '' === $candidate_ip ) {
            return array(
                'state'   => $state,
                'evicted' => false,
            );
        }

        unset( $state[ $candidate_ip ] );

        return array(
            'state'   => $state,
            'evicted' => true,
        );
    }
}

if ( ! function_exists( 'lgre_prune_login_protect_state' ) ) {
    /**
     * Normalize, expire, and hard-limit Login Protect state entries.
     *
     * @param array    $state State array.
     * @param int|null $now   Current Unix timestamp.
     * @return array
     */
    function lgre_prune_login_protect_state( array $state, $now = null ) {
        $now = null === $now ? time() : max( 0, (int) $now );

        /**
         * Filter the retention period for inactive Login Protect entries.
         *
         * @param int $retention_seconds Retention period in seconds.
         */
        $retention_seconds = (int) apply_filters( 'lgre_login_protect_retention_seconds', 7 * DAY_IN_SECONDS );
        $retention_seconds = max( HOUR_IN_SECONDS, $retention_seconds );
        $max_ips           = lgre_get_login_protect_max_state_entries();
        $normalized        = array();

        foreach ( $state as $state_ip => $state_entry ) {
            $state_ip = is_string( $state_ip ) ? substr( trim( $state_ip ), 0, 45 ) : '';

            if ( '' === $state_ip || false === filter_var( $state_ip, FILTER_VALIDATE_IP ) || ! is_array( $state_entry ) ) {
                continue;
            }

            $attempts          = isset( $state_entry['attempts'] ) ? max( 0, min( 100000, (int) $state_entry['attempts'] ) ) : 0;
            $last_attempt      = isset( $state_entry['last_attempt'] ) ? max( 0, (int) $state_entry['last_attempt'] ) : 0;
            $lockout_until     = isset( $state_entry['lockout_until'] ) ? max( 0, (int) $state_entry['lockout_until'] ) : 0;
            $reservation_until = isset( $state_entry['reservation_until'] ) ? max( 0, (int) $state_entry['reservation_until'] ) : 0;
            $reservation_count = isset( $state_entry['reservation_count'] )
                ? max( 0, min( 100000, (int) $state_entry['reservation_count'] ) )
                : ( $reservation_until > $now ? 1 : 0 );
            $last_username     = isset( $state_entry['last_username'] ) ? sanitize_text_field( (string) $state_entry['last_username'] ) : '';
            $last_username     = substr( $last_username, 0, 100 );
            $timestamp_version = isset( $state_entry['timestamp_version'] ) ? max( 0, min( lgre_get_timestamp_storage_version(), (int) $state_entry['timestamp_version'] ) ) : 0;

            if ( $lockout_until <= $now ) {
                $last_username = '';
            }

            if ( $reservation_until <= $now || $reservation_count <= 0 ) {
                $reservation_until = 0;
                $reservation_count = 0;
            }

            $has_active_reservation = $reservation_count > 0 && $reservation_until > $now;

            if ( $attempts <= 0 && $lockout_until <= $now && ! $has_active_reservation ) {
                continue;
            }

            if ( $lockout_until <= $now && ! $has_active_reservation && ( $last_attempt <= 0 || ( $now - $last_attempt ) > $retention_seconds ) ) {
                continue;
            }

            $normalized[ $state_ip ] = array(
                'attempts'          => $attempts,
                'last_attempt'      => $last_attempt,
                'lockout_until'     => $lockout_until,
                'reservation_until' => $reservation_until,
                'reservation_count' => $reservation_count,
                'last_username'     => $last_username,
                'timestamp_version' => $timestamp_version,
            );
        }

        if ( count( $normalized ) <= $max_ips ) {
            return $normalized;
        }

        $active   = array();
        $inactive = array();

        foreach ( $normalized as $state_ip => $state_entry ) {
            $has_active_reservation = (int) $state_entry['reservation_count'] > 0 && (int) $state_entry['reservation_until'] > $now;

            if ( (int) $state_entry['lockout_until'] > $now || $has_active_reservation ) {
                $active[ $state_ip ] = $state_entry;
            } else {
                $inactive[ $state_ip ] = $state_entry;
            }
        }

        uasort(
            $active,
            static function ( $a, $b ) {
                $a_time = max( (int) $a['last_attempt'], (int) $a['lockout_until'], (int) $a['reservation_until'] );
                $b_time = max( (int) $b['last_attempt'], (int) $b['lockout_until'], (int) $b['reservation_until'] );

                return $b_time <=> $a_time;
            }
        );

        uasort(
            $inactive,
            static function ( $a, $b ) {
                return (int) $b['last_attempt'] <=> (int) $a['last_attempt'];
            }
        );

        $limited = $active;

        if ( count( $limited ) < $max_ips ) {
            $inactive_limit = $max_ips - count( $limited );
            $limited       += array_slice( $inactive, 0, $inactive_limit, true );
        }

        return $limited;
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

        return time() < (int) $state[ $ip ]['lockout_until'];
    }
}

if ( ! function_exists( 'lgre_reset_ip_lock' ) ) {
    function lgre_reset_ip_lock( $ip ) {
        $ip = is_string( $ip ) ? trim( $ip ) : '';

        if ( '' !== $ip && false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return false;
        }

        $lock_option = lgre_get_login_protect_lock_option();
        $lock        = lgre_acquire_option_lock( $lock_option );

        if ( false === $lock ) {
            return new WP_Error(
                'lgre_login_protect_busy',
                __( 'Login protection is temporarily unavailable. Please try again.', 'webart-login-shield-recaptcha' )
            );
        }

        try {
            $state = lgre_get_login_protect_state();

            if ( '' === $ip ) {
                $state = array();
            } elseif ( isset( $state[ $ip ] ) ) {
                unset( $state[ $ip ] );
            } else {
                return true;
            }

            return lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state );
        } finally {
            lgre_release_option_lock( $lock_option, $lock );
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
            return lgre_register_failed_login_attempt( $ip, $username, (string) $source );
        }

        return false;
    }
}

if ( ! function_exists( 'lgre_register_successful_login' ) ) {
    function lgre_register_successful_login( $ip, $username = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found
        return false;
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

if ( ! function_exists( 'lgre_get_event_log_retention_seconds' ) ) {
    /**
     * Get the event log retention period.
     *
     * @return int
     */
    function lgre_get_event_log_retention_seconds() {
        /**
         * Filter the event log retention period.
         *
         * @param int $retention_seconds Retention period in seconds.
         */
        $retention_seconds = (int) apply_filters( 'lgre_event_log_retention_seconds', 30 * DAY_IN_SECONDS );

        return max( DAY_IN_SECONDS, min( YEAR_IN_SECONDS, $retention_seconds ) );
    }
}

if ( ! function_exists( 'lgre_build_event_log_entry' ) ) {
    /**
     * Build a bounded event log entry.
     *
     * @param string $type Event type.
     * @param array  $data Event data.
     * @return array
     */
    function lgre_build_event_log_entry( $type, array $data = array() ) {
        $event = array(
            'time'              => time(),
            'type'              => sanitize_key( (string) $type ),
            'timestamp_version' => lgre_get_timestamp_storage_version(),
        );

        if ( isset( $data['ip'] ) ) {
            $ip = is_string( $data['ip'] ) ? substr( trim( $data['ip'] ), 0, 45 ) : '';
            if ( '' !== $ip && false !== filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                $event['ip'] = $ip;
            }
        }

        if ( isset( $data['username'] ) ) {
            $event['username'] = substr( sanitize_text_field( (string) $data['username'] ), 0, 100 );
        }

        if ( isset( $data['source'] ) ) {
            $event['source'] = sanitize_key( (string) $data['source'] );
        }

        return $event;
    }
}

if ( ! function_exists( 'lgre_prune_event_log' ) ) {
    /**
     * Normalize and prune event log entries.
     *
     * @param array    $event_log Event log.
     * @param int|null $now       Current Unix timestamp.
     * @return array
     */
    function lgre_prune_event_log( array $event_log, $now = null ) {
        $now               = null === $now ? time() : max( 0, (int) $now );
        $retention_seconds = lgre_get_event_log_retention_seconds();
        $normalized        = array();

        foreach ( $event_log as $event ) {
            if ( ! is_array( $event ) ) {
                continue;
            }

            $event_time = isset( $event['time'] ) ? max( 0, (int) $event['time'] ) : 0;
            $event_type = isset( $event['type'] ) ? sanitize_key( (string) $event['type'] ) : '';

            if ( $event_time <= 0 || '' === $event_type || ( $now - $event_time ) > $retention_seconds ) {
                continue;
            }

            $entry = array(
                'time'              => $event_time,
                'type'              => $event_type,
                'timestamp_version' => isset( $event['timestamp_version'] ) ? max( 0, min( lgre_get_timestamp_storage_version(), (int) $event['timestamp_version'] ) ) : 0,
            );

            if ( isset( $event['ip'] ) ) {
                $ip = is_string( $event['ip'] ) ? substr( trim( $event['ip'] ), 0, 45 ) : '';
                if ( '' !== $ip && false !== filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                    $entry['ip'] = $ip;
                }
            }

            if ( isset( $event['username'] ) ) {
                $entry['username'] = substr( sanitize_text_field( (string) $event['username'] ), 0, 100 );
            }

            if ( isset( $event['source'] ) ) {
                $entry['source'] = sanitize_key( (string) $event['source'] );
            }

            $normalized[] = $entry;
        }

        usort(
            $normalized,
            static function ( $a, $b ) {
                return (int) $a['time'] <=> (int) $b['time'];
            }
        );

        if ( count( $normalized ) > 30 ) {
            $normalized = array_slice( $normalized, -30 );
        }

        return array_values( $normalized );
    }
}

if ( ! function_exists( 'lgre_get_pending_event_log_prefix' ) ) {
    /**
     * Get the option prefix used for pending event log entries.
     *
     * @return string
     */
    function lgre_get_pending_event_log_prefix() {
        return 'lgre_event_log_pending_';
    }
}

if ( ! function_exists( 'lgre_get_pending_event_log_rows' ) ) {
    /**
     * Get pending event log options.
     *
     * @param int $limit Maximum rows.
     * @return array
     */
    function lgre_get_pending_event_log_rows( $limit = 100 ) {
        global $wpdb;

        $limit = max( 1, min( 1000, (int) $limit ) );
        if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || empty( $wpdb->options ) ) {
            return array();
        }

        $like = $wpdb->esc_like( lgre_get_pending_event_log_prefix() ) . '%';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s ORDER BY option_id ASC LIMIT %d",
                $like,
                $limit
            ),
            ARRAY_A
        );

        return is_array( $rows ) ? $rows : array();
    }
}

if ( ! function_exists( 'lgre_delete_pending_event_log_options' ) ) {
    /**
     * Delete pending event log options.
     *
     * @param string[] $option_names Option names.
     * @return void
     */
    function lgre_delete_pending_event_log_options( array $option_names ) {
        $prefix = lgre_get_pending_event_log_prefix();

        foreach ( $option_names as $option_name ) {
            $option_name = is_string( $option_name ) ? trim( $option_name ) : '';
            if ( 0 === strpos( $option_name, $prefix ) ) {
                delete_option( $option_name );
            }
        }
    }
}

if ( ! function_exists( 'lgre_trim_pending_event_log_options' ) ) {
    /**
     * Keep the pending event queue bounded.
     *
     * @param int $max_pending Maximum pending options.
     * @return void
     */
    function lgre_trim_pending_event_log_options( $max_pending = 100 ) {
        global $wpdb;

        $max_pending = max( 1, min( 500, (int) $max_pending ) );
        if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || empty( $wpdb->options ) ) {
            return;
        }

        $like = $wpdb->esc_like( lgre_get_pending_event_log_prefix() ) . '%';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $pending_count = (int) $wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s",
                $like
            )
        );

        while ( $pending_count > $max_pending ) {
            $delete_limit = min( 100, $pending_count - $max_pending );

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            $names = $wpdb->get_col(
                $wpdb->prepare(
                    "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s ORDER BY option_id ASC LIMIT %d",
                    $like,
                    $delete_limit
                )
            );

            if ( ! is_array( $names ) || empty( $names ) ) {
                break;
            }

            lgre_delete_pending_event_log_options( $names );
            $pending_count -= count( $names );
        }
    }
}

if ( ! function_exists( 'lgre_store_pending_event_log_entry' ) ) {
    /**
     * Store an event in a contention-safe pending option.
     *
     * @param array $event Event entry.
     * @return bool
     */
    function lgre_store_pending_event_log_entry( array $event ) {
        lgre_trim_pending_event_log_options( 99 );

        for ( $attempt = 0; $attempt < 3; $attempt++ ) {
            $suffix      = str_replace( '-', '', wp_generate_uuid4() );
            $option_name = lgre_get_pending_event_log_prefix() . substr( $suffix, 0, 32 );

            if ( add_option( $option_name, $event, '', 'no' ) ) {
                lgre_trim_pending_event_log_options( 100 );
                return true;
            }
        }

        return false;
    }
}

if ( ! function_exists( 'lgre_collect_pending_event_log_entries' ) ) {
    /**
     * Collect pending event entries without deleting them.
     *
     * @return array{events:array,option_names:string[]}
     */
    function lgre_collect_pending_event_log_entries() {
        $events       = array();
        $option_names = array();

        foreach ( lgre_get_pending_event_log_rows( 100 ) as $row ) {
            if ( ! is_array( $row ) || empty( $row['option_name'] ) ) {
                continue;
            }

            $event = isset( $row['option_value'] ) ? maybe_unserialize( $row['option_value'] ) : array();
            if ( ! is_array( $event ) ) {
                $option_names[] = (string) $row['option_name'];
                continue;
            }

            $events[]       = $event;
            $option_names[] = (string) $row['option_name'];
        }

        return array(
            'events'       => $events,
            'option_names' => $option_names,
        );
    }
}

if ( ! function_exists( 'lgre_log_event' ) ) {
    function lgre_log_event( $type, array $data = array() ) {
        $event       = lgre_build_event_log_entry( $type, $data );
        $lock_option = lgre_get_event_log_lock_option();
        $lock        = lgre_acquire_option_lock( $lock_option, 2.0, 15 );

        if ( false === $lock ) {
            return lgre_store_pending_event_log_entry( $event );
        }

        try {
            $event_log = get_option( LGRE_OPTION_EVENT_LOG, array() );
            $event_log = is_array( $event_log ) ? $event_log : array();
            $pending   = lgre_collect_pending_event_log_entries();

            if ( ! empty( $pending['events'] ) ) {
                $event_log = array_merge( $event_log, $pending['events'] );
            }

            $event_log[] = $event;
            $event_log   = lgre_prune_event_log( $event_log );
            $saved       = lgre_update_option_noautoload( LGRE_OPTION_EVENT_LOG, $event_log );

            if ( $saved ) {
                lgre_delete_pending_event_log_options( $pending['option_names'] );
                return true;
            }

            return lgre_store_pending_event_log_entry( $event );
        } finally {
            lgre_release_option_lock( $lock_option, $lock );
        }
    }
}

if ( ! function_exists( 'lgre_cleanup_event_log' ) ) {
    /**
     * Merge pending events and apply time and count retention.
     *
     * @return bool
     */
    function lgre_cleanup_event_log() {
        $lock_option = lgre_get_event_log_lock_option();
        $lock        = lgre_acquire_option_lock( $lock_option, 2.0, 15 );

        if ( false === $lock ) {
            return false;
        }

        try {
            $event_log = get_option( LGRE_OPTION_EVENT_LOG, array() );
            $event_log = is_array( $event_log ) ? $event_log : array();
            $pending   = lgre_collect_pending_event_log_entries();

            if ( ! empty( $pending['events'] ) ) {
                $event_log = array_merge( $event_log, $pending['events'] );
            }

            $event_log = lgre_prune_event_log( $event_log );
            $saved     = lgre_update_option_noautoload( LGRE_OPTION_EVENT_LOG, $event_log );

            if ( $saved ) {
                lgre_delete_pending_event_log_options( $pending['option_names'] );
            }

            return $saved;
        } finally {
            lgre_release_option_lock( $lock_option, $lock );
        }
    }
}

if ( ! function_exists( 'lgre_clear_event_log' ) ) {
    /**
     * Clear the event log and its pending queue under the write lock.
     *
     * @return bool
     */
    function lgre_clear_event_log() {
        $lock_option = lgre_get_event_log_lock_option();
        $lock        = lgre_acquire_option_lock( $lock_option, 2.0, 15 );

        if ( false === $lock ) {
            return false;
        }

        try {
            $saved   = lgre_update_option_noautoload( LGRE_OPTION_EVENT_LOG, array() );
            $pending = lgre_collect_pending_event_log_entries();

            if ( $saved ) {
                lgre_delete_pending_event_log_options( $pending['option_names'] );
            }

            return $saved;
        } finally {
            lgre_release_option_lock( $lock_option, $lock );
        }
    }
}

if ( ! function_exists( 'lgre_maybe_set_last_recaptcha_issue' ) ) {
    function lgre_maybe_set_last_recaptcha_issue( $code, $message ) {
        $code = (string) $code;

        if ( '' === $code && ! current_user_can( 'manage_options' ) && ! current_user_can( 'manage_network_options' ) ) {
            return;
        }

        if ( function_exists( 'lgre_set_last_recaptcha_issue' ) ) {
            lgre_set_last_recaptcha_issue( $code, $message );
        }
    }
}

if ( ! function_exists( 'lgre_set_last_recaptcha_issue' ) ) {
    function lgre_set_last_recaptcha_issue( $code, $message ) {
        $code    = (string) $code;
        $message = (string) $message;

        $existing = get_option( LGRE_OPTION_LAST_RECAPTCHA_ISSUE, array() );

        if ( '' === $code ) {
            if ( is_array( $existing ) && ! empty( $existing ) ) {
                delete_option( LGRE_OPTION_LAST_RECAPTCHA_ISSUE );
            }
            return;
        }

        
        if ( strlen( $code ) > 50 ) {
            $code = substr( $code, 0, 50 );
        }
        if ( strlen( $message ) > 200 ) {
            $message = substr( $message, 0, 200 );
        }

        $data = array(
            'code'              => sanitize_key( $code ),
            'message'           => sanitize_text_field( $message ),
            'time'              => time(),
            'timestamp_version' => lgre_get_timestamp_storage_version(),
        );

        $rate_limit = (int) apply_filters( 'lgre_recaptcha_issue_write_interval', 300 );
        $rate_limit = max( 30, min( HOUR_IN_SECONDS, $rate_limit ) );

        if (
            is_array( $existing )
            && isset( $existing['code'], $existing['message'], $existing['time'] )
            && hash_equals( (string) $existing['code'], (string) $data['code'] )
            && hash_equals( (string) $existing['message'], (string) $data['message'] )
            && ( time() - (int) $existing['time'] ) < $rate_limit
        ) {
            return;
        }

        lgre_update_option_noautoload( LGRE_OPTION_LAST_RECAPTCHA_ISSUE, $data );
    }
}

if ( ! function_exists( 'lgre_get_last_recaptcha_issue' ) ) {
    /**
     * @return array{code:string,message:string,time:int,timestamp_version:int}|array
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
         * Sanitize and unslash REQUEST_URI at the point of access.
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

if ( ! function_exists( 'lgre_normalize_recaptcha_hostname' ) ) {
    /**
     * Normalize and validate a reCAPTCHA hostname.
     *
     * @param string $hostname Hostname.
     * @return string
     */
    function lgre_normalize_recaptcha_hostname( $hostname ) {
        $hostname = is_string( $hostname ) ? strtolower( rtrim( trim( $hostname ), '.' ) ) : '';
        if ( '' === $hostname || strlen( $hostname ) > 253 ) {
            return '';
        }

        if ( function_exists( 'idn_to_ascii' ) ) {
            $flags   = defined( 'IDNA_DEFAULT' ) ? IDNA_DEFAULT : 0;
            $variant = defined( 'INTL_IDNA_VARIANT_UTS46' ) ? INTL_IDNA_VARIANT_UTS46 : 0;
            $ascii   = idn_to_ascii( $hostname, $flags, $variant );

            if ( is_string( $ascii ) && '' !== $ascii ) {
                $hostname = strtolower( $ascii );
            }
        }

        if ( false !== filter_var( $hostname, FILTER_VALIDATE_IP ) ) {
            return $hostname;
        }

        if ( false === filter_var( $hostname, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME ) ) {
            return '';
        }

        return $hostname;
    }
}

if ( ! function_exists( 'lgre_get_allowed_recaptcha_hostnames' ) ) {
    /**
     * Get trusted WordPress hostnames for reCAPTCHA verification.
     *
     * @return string[]
     */
    function lgre_get_allowed_recaptcha_hostnames() {
        $urls = array( home_url( '/' ), site_url( '/' ) );

        if ( is_multisite() ) {
            $urls[] = network_home_url( '/' );
            $urls[] = network_site_url( '/' );
        }

        $hostnames = array();
        foreach ( $urls as $url ) {
            $host = wp_parse_url( $url, PHP_URL_HOST );
            $host = lgre_normalize_recaptcha_hostname( $host );

            if ( '' !== $host ) {
                $hostnames[] = $host;
            }
        }

        /**
         * Filter trusted hostnames accepted for reCAPTCHA tokens.
         *
         * @param string[] $hostnames Trusted hostnames.
         */
        $hostnames = apply_filters( 'lgre_allowed_recaptcha_hostnames', $hostnames );
        $hostnames = is_array( $hostnames ) ? $hostnames : array();
        $normalized = array();

        foreach ( $hostnames as $hostname ) {
            $hostname = lgre_normalize_recaptcha_hostname( $hostname );
            if ( '' !== $hostname ) {
                $normalized[ $hostname ] = true;
            }
        }

        return array_keys( $normalized );
    }
}

if ( ! function_exists( 'lgre_is_recaptcha_hostname_allowed' ) ) {
    /**
     * Check whether a reCAPTCHA hostname is trusted.
     *
     * @param string $hostname Hostname.
     * @return bool
     */
    function lgre_is_recaptcha_hostname_allowed( $hostname ) {
        $hostname = lgre_normalize_recaptcha_hostname( $hostname );

        if ( '' === $hostname ) {
            return false;
        }

        return in_array( $hostname, lgre_get_allowed_recaptcha_hostnames(), true );
    }
}

if ( ! function_exists( 'lgre_verify_recaptcha_v3_response' ) ) {
    /**
     * Verify a reCAPTCHA v3 token.
     *
     * @param string     $token            reCAPTCHA token.
     * @param string     $secret_key       Secret key.
     * @param string     $expected_action  Expected v3 action.
     * @param float|null $score_threshold  Minimum accepted score.
     * @param string     $remote_ip        Remote IP (optional).
     * @return array{success:bool,message:string,error_codes:string[],score:float,action:string,hostname:string}
     */
    function lgre_verify_recaptcha_v3_response( $token, $secret_key, $expected_action, $score_threshold = null, $remote_ip = '' ) {
        $token           = is_string( $token ) ? trim( $token ) : '';
        $secret_key      = is_string( $secret_key ) ? trim( $secret_key ) : '';
        $expected_action = is_string( $expected_action ) ? sanitize_key( $expected_action ) : '';
        $remote_ip       = is_string( $remote_ip ) ? trim( $remote_ip ) : '';

        $result = array(
            'success'     => false,
            'message'     => '',
            'error_codes' => array(),
            'score'       => 0.0,
            'action'      => '',
            'hostname'    => '',
        );

        if ( '' === $token || '' === $secret_key || '' === $expected_action ) {
            $result['message']     = __( 'Missing reCAPTCHA token, secret key, or action.', 'webart-login-shield-recaptcha' );
            $result['error_codes'] = array( 'missing-input' );
            return $result;
        }

        if ( strlen( $token ) > 8192 ) {
            $token = substr( $token, 0, 8192 );
        }

        if ( null === $score_threshold ) {
            $score_threshold = lgre_get_recaptcha_v3_score_threshold();
        }

        $score_threshold = (float) lgre_normalize_recaptcha_v3_score_threshold( $score_threshold );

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
                'timeout'            => 10,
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
            lgre_maybe_set_last_recaptcha_issue( 'http_error', $response->get_error_message() );

            $result['message']     = __( 'Could not reach reCAPTCHA verification server.', 'webart-login-shield-recaptcha' );
            $result['error_codes'] = array( 'http_error' );
            return $result;
        }

        $code = (int) wp_remote_retrieve_response_code( $response );
        $raw  = wp_remote_retrieve_body( $response );

        if ( $code < 200 || $code >= 300 ) {
            lgre_maybe_set_last_recaptcha_issue( 'http_error', 'HTTP ' . $code );

            $result['message']     = __( 'reCAPTCHA verification returned an unexpected response.', 'webart-login-shield-recaptcha' );
            $result['error_codes'] = array( 'bad_http_status' );
            return $result;
        }

        $data = json_decode( (string) $raw, true );

        if ( ! is_array( $data ) ) {
            lgre_maybe_set_last_recaptcha_issue( 'http_error', 'Invalid JSON' );

            $result['message']     = __( 'Invalid response from reCAPTCHA verification server.', 'webart-login-shield-recaptcha' );
            $result['error_codes'] = array( 'invalid_json' );
            return $result;
        }

        $error_codes = array();
        if ( ! empty( $data['error-codes'] ) && is_array( $data['error-codes'] ) ) {
            $error_codes = array_map( 'sanitize_text_field', $data['error-codes'] );
        }

        $success  = ! empty( $data['success'] );
        $action   = isset( $data['action'] ) && is_string( $data['action'] ) ? sanitize_key( $data['action'] ) : '';
        $hostname = isset( $data['hostname'] ) && is_string( $data['hostname'] ) ? sanitize_text_field( $data['hostname'] ) : '';
        $score    = isset( $data['score'] ) && is_numeric( $data['score'] ) ? (float) $data['score'] : 0.0;

        $result['error_codes'] = $error_codes;
        $result['score']       = $score;
        $result['action']      = $action;
        $result['hostname']    = $hostname;

        if ( ! $success ) {
            $config_error_codes = array( 'missing-input-secret', 'invalid-input-secret' );
            $msg                = __( 'reCAPTCHA verification failed. Please try again.', 'webart-login-shield-recaptcha' );

            if ( ! empty( array_intersect( $config_error_codes, $error_codes ) ) ) {
                $msg = __( 'Verification failed. Please check your keys, domain configuration, and try again.', 'webart-login-shield-recaptcha' );
                lgre_maybe_set_last_recaptcha_issue( 'config_error', $msg );
            }

            $result['message'] = $msg;
            return $result;
        }

        if ( ! lgre_is_recaptcha_hostname_allowed( $hostname ) ) {
            $msg = __( 'reCAPTCHA hostname verification failed.', 'webart-login-shield-recaptcha' );
            $result['message']     = $msg;
            $result['error_codes'] = array_merge( $result['error_codes'], array( 'hostname_mismatch' ) );
            return $result;
        }

        if ( '' === $action || ! hash_equals( $expected_action, $action ) ) {
            $msg = __( 'reCAPTCHA action verification failed.', 'webart-login-shield-recaptcha' );
            $result['message']     = $msg;
            $result['error_codes'] = array_merge( $result['error_codes'], array( 'action_mismatch' ) );
            return $result;
        }

        if ( $score < $score_threshold ) {
            $msg = __( 'reCAPTCHA score is below the configured threshold.', 'webart-login-shield-recaptcha' );
            $result['message']     = $msg;
            $result['error_codes'] = array_merge( $result['error_codes'], array( 'score_too_low' ) );
            return $result;
        }

        lgre_maybe_set_last_recaptcha_issue( '', '' );

        $result['success'] = true;
        $result['message'] = __( 'Verification succeeded.', 'webart-login-shield-recaptcha' );

        return $result;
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
                'timeout'            => 10,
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
        $hostname    = isset( $data['hostname'] ) && is_string( $data['hostname'] ) ? sanitize_text_field( $data['hostname'] ) : '';
        $error_codes = array();

        if ( ! empty( $data['error-codes'] ) && is_array( $data['error-codes'] ) ) {
            $error_codes = array_map( 'sanitize_text_field', $data['error-codes'] );
        }

        if ( $success && ! lgre_is_recaptcha_hostname_allowed( $hostname ) ) {
            $msg = __( 'reCAPTCHA hostname verification failed.', 'webart-login-shield-recaptcha' );
            lgre_maybe_set_last_recaptcha_issue( 'hostname_mismatch', $msg );

            return array(
                'success'     => false,
                'message'     => $msg,
                'error_codes' => array( 'hostname_mismatch' ),
            );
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

if ( ! function_exists( 'lgre_convert_legacy_local_timestamp_to_utc' ) ) {
    /**
     * Convert a legacy local pseudo-timestamp to a Unix timestamp.
     *
     * @param int $timestamp Legacy timestamp.
     * @return int
     */
    function lgre_convert_legacy_local_timestamp_to_utc( $timestamp ) {
        $timestamp = max( 0, (int) $timestamp );
        if ( 0 === $timestamp ) {
            return 0;
        }

        $timezone = function_exists( 'wp_timezone' ) ? wp_timezone() : new DateTimeZone( 'UTC' );
        $local     = gmdate( 'Y-m-d H:i:s', $timestamp );
        $date      = DateTimeImmutable::createFromFormat( '!Y-m-d H:i:s', $local, $timezone );

        return $date instanceof DateTimeImmutable ? $date->getTimestamp() : $timestamp;
    }
}

if ( ! function_exists( 'lgre_maybe_migrate_utc_timestamps' ) ) {
    /**
     * Migrate stored local pseudo-timestamps to Unix timestamps once.
     *
     * @return void
     */
    function lgre_maybe_migrate_utc_timestamps() {
        $option_name = defined( 'LGRE_OPTION_UTC_TIMESTAMPS_MIGRATED' ) ? LGRE_OPTION_UTC_TIMESTAMPS_MIGRATED : 'lgre_utc_timestamps_migrated';

        if ( '1' === (string) get_option( $option_name, '0' ) ) {
            return;
        }

        $state_lock_option = lgre_get_login_protect_lock_option();
        $state_lock        = lgre_acquire_option_lock( $state_lock_option, 2.0, 30 );

        if ( false === $state_lock ) {
            return;
        }

        $state_saved = false;

        try {
            $state = lgre_get_login_protect_state();

            foreach ( $state as $ip => $entry ) {
                if ( ! is_array( $entry ) ) {
                    continue;
                }

                if ( lgre_get_timestamp_storage_version() > (int) ( $entry['timestamp_version'] ?? 0 ) ) {
                    if ( ! empty( $entry['last_attempt'] ) ) {
                        $entry['last_attempt'] = lgre_convert_legacy_local_timestamp_to_utc( $entry['last_attempt'] );
                    }
                    if ( ! empty( $entry['lockout_until'] ) ) {
                        $entry['lockout_until'] = lgre_convert_legacy_local_timestamp_to_utc( $entry['lockout_until'] );
                    }

                    $entry['timestamp_version'] = lgre_get_timestamp_storage_version();
                }

                $state[ $ip ] = $entry;
            }

            $state       = lgre_prune_login_protect_state( $state, time() );
            $state_saved = lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state );
        } finally {
            lgre_release_option_lock( $state_lock_option, $state_lock );
        }

        if ( ! $state_saved ) {
            return;
        }

        $event_lock_option = lgre_get_event_log_lock_option();
        $event_lock        = lgre_acquire_option_lock( $event_lock_option, 2.0, 30 );

        if ( false === $event_lock ) {
            return;
        }

        $event_saved = false;

        try {
            $event_log = get_option( LGRE_OPTION_EVENT_LOG, array() );
            $event_log = is_array( $event_log ) ? $event_log : array();

            foreach ( $event_log as $index => $event ) {
                if ( ! is_array( $event ) || empty( $event['time'] ) ) {
                    continue;
                }

                if ( lgre_get_timestamp_storage_version() > (int) ( $event['timestamp_version'] ?? 0 ) ) {
                    $event['time']              = lgre_convert_legacy_local_timestamp_to_utc( $event['time'] );
                    $event['timestamp_version'] = lgre_get_timestamp_storage_version();
                }

                $event_log[ $index ] = $event;
            }

            $event_log   = lgre_prune_event_log( $event_log, time() );
            $event_saved = lgre_update_option_noautoload( LGRE_OPTION_EVENT_LOG, $event_log );
        } finally {
            lgre_release_option_lock( $event_lock_option, $event_lock );
        }

        if ( ! $event_saved ) {
            return;
        }

        $issue = get_option( LGRE_OPTION_LAST_RECAPTCHA_ISSUE, array() );
        if ( is_array( $issue ) && ! empty( $issue['time'] ) && lgre_get_timestamp_storage_version() > (int) ( $issue['timestamp_version'] ?? 0 ) ) {
            $issue['time']              = lgre_convert_legacy_local_timestamp_to_utc( $issue['time'] );
            $issue['timestamp_version'] = lgre_get_timestamp_storage_version();
            if ( ! lgre_update_option_noautoload( LGRE_OPTION_LAST_RECAPTCHA_ISSUE, $issue ) ) {
                return;
            }
        }

        lgre_update_option_noautoload( $option_name, '1' );
    }
}
add_action( 'init', 'lgre_maybe_migrate_utc_timestamps', -20 );

if ( ! function_exists( 'lgre_cleanup_security_state' ) ) {
    /**
     * Remove expired security state and prune the event log.
     *
     * @return bool
     */
    function lgre_cleanup_security_state() {
        $state_result = false;
        $lock_option  = lgre_get_login_protect_lock_option();
        $lock         = lgre_acquire_option_lock( $lock_option, 2.0, 30 );

        if ( false !== $lock ) {
            try {
                $state   = lgre_get_login_protect_state();
                $cleaned = lgre_prune_login_protect_state( $state );

                $state_result = ( $cleaned === $state )
                    ? true
                    : lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $cleaned );
            } finally {
                lgre_release_option_lock( $lock_option, $lock );
            }
        }

        $event_result = function_exists( 'lgre_cleanup_event_log' ) ? lgre_cleanup_event_log() : true;

        return (bool) ( $state_result && $event_result );
    }
}

if ( ! function_exists( 'lgre_ensure_cleanup_schedule' ) ) {
    /**
     * Ensure the daily cleanup event is scheduled.
     *
     * @return void
     */
    function lgre_ensure_cleanup_schedule() {
        if ( ! wp_next_scheduled( LGRE_CRON_CLEANUP_HOOK ) ) {
            wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', LGRE_CRON_CLEANUP_HOOK );
        }
    }
}

add_action( 'init', 'lgre_ensure_cleanup_schedule' );
add_action( LGRE_CRON_CLEANUP_HOOK, 'lgre_cleanup_security_state' );

