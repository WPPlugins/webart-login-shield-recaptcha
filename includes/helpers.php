<?php
/**
 * Provides option storage, security state, event logging, and reCAPTCHA helpers.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_get_autoloaded_option_values' ) ) {
	/**
	 * Gets the option autoload values recognized by this WordPress version.
	 *
	 * @return array Database values that indicate autoloaded options.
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
	 * Disables autoloading for an existing option and invalidates the relevant caches.
	 *
	 * @param string $option_name WordPress option to update.
	 * @return bool Whether autoloading is disabled.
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

if ( ! function_exists( 'lgre_set_option_autoload' ) ) {
	/**
	 * Enables autoloading for an existing option and invalidates the relevant caches.
	 *
	 * Used for small options read on every request, so they do not cost
	 * a separate database query each time.
	 *
	 * @param string $option_name WordPress option to update.
	 * @return bool Whether autoloading is enabled or the option does not exist.
	 */
	function lgre_set_option_autoload( $option_name ) {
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

		if ( null === $autoload || in_array( (string) $autoload, lgre_get_autoloaded_option_values(), true ) ) {
			return true;
		}

		$updated = $wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->options,
			array( 'autoload' => 'yes' ),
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
		wp_cache_delete( 'notoptions', 'options' );

		return true;
	}
}

if ( ! function_exists( 'lgre_update_option_noautoload' ) ) {
	/**
	 * Stores an option and ensures it is loaded only when requested.
	 *
	 * @param string $option_name WordPress option to update.
	 * @param mixed  $value       New option value.
	 * @return bool Whether the value and autoload state were saved.
	 */
	function lgre_update_option_noautoload( $option_name, $value ) {
		$option_name = is_string( $option_name ) ? trim( $option_name ) : '';
		if ( '' === $option_name ) {
			return false;
		}

		$missing  = '__lgre_missing__';
		$existing = get_option( $option_name, $missing );

		if ( $missing === $existing ) {
			if ( true === add_option( $option_name, $value, '', false ) ) {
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
	 * Deletes an option only if its serialized value still matches the expected value.
	 *
	 * @param string $option_name WordPress option name.
	 * @param mixed  $expected    Value the caller expects to find.
	 * @return bool Whether the matching value was removed.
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
	 * Acquires an expiring lock for an option without displacing another owner.
	 *
	 * @param string $option_name  Option used to hold the lock.
	 * @param float  $wait_seconds Maximum wait in seconds.
	 * @param int    $ttl_seconds  Lock lifetime in seconds.
	 * @return array|false Lock ownership record or false when acquisition fails.
	 */
	function lgre_acquire_option_lock( $option_name, $wait_seconds = 1.5, $ttl_seconds = 10 ) {
		global $wpdb;

		$option_name = is_string( $option_name ) ? trim( $option_name ) : '';
		if ( '' === $option_name || ! isset( $wpdb ) || ! is_object( $wpdb ) || empty( $wpdb->options ) ) {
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

			// A contender must never replace the current owner.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$inserted = $wpdb->query(
				$wpdb->prepare(
					"INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
					$option_name,
					maybe_serialize( $lock )
				)
			);
			if ( 1 === $inserted ) {
				if ( lgre_get_login_protect_lock_option() === $option_name ) {
					wp_cache_delete( LGRE_OPTION_LOGIN_PROTECT_STATE, 'options' );
					wp_cache_delete( 'notoptions', 'options' );
					$alloptions = wp_cache_get( 'alloptions', 'options' );
					if ( isset( $alloptions[ LGRE_OPTION_LOGIN_PROTECT_STATE ] ) ) {
						wp_cache_delete( 'alloptions', 'options' );
					}
				}
				return $lock;
			}
			if ( false === $inserted ) {
				return false;
			}

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$current = maybe_unserialize( $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", $option_name ) ) );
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
	 * Releases an option lock when the ownership record still matches.
	 *
	 * @param string $option_name Option used to hold the lock.
	 * @param array  $lock        Ownership record returned when acquiring the lock.
	 * @return bool Whether the lock was released.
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
	 * Gets the option name used to lock Login Protect state updates.
	 *
	 * @return string Lock option name.
	 */
	function lgre_get_login_protect_lock_option() {
		return defined( 'LGRE_OPTION_LOGIN_PROTECT_LOCK' ) ? LGRE_OPTION_LOGIN_PROTECT_LOCK : 'lgre_login_protect_state_lock';
	}
}

if ( ! function_exists( 'lgre_get_event_log_lock_option' ) ) {
	/**
	 * Gets the option name used to lock security log updates.
	 *
	 * @return string Lock option name.
	 */
	function lgre_get_event_log_lock_option() {
		return defined( 'LGRE_OPTION_EVENT_LOG_LOCK' ) ? LGRE_OPTION_EVENT_LOG_LOCK : 'lgre_event_log_lock';
	}
}

/**
 * Reads a reCAPTCHA setting, with a fallback for installations using individual options.
 *
 * @param string $name     Setting name.
 * @param mixed  $fallback Default for an unset setting.
 * @return mixed The setting's value.
 */
function lgre_get_recaptcha_option( $name, $fallback = false ) {
	$settings = get_option( LGRE_OPTION_RECAPTCHA_SETTINGS, false );
	if ( is_array( $settings ) ) {
		return is_string( $settings[ $name ] ?? null ) ? $settings[ $name ] : $fallback;
	}

	return get_option( $name, $fallback );
}

/**
 * Reads all settings needed to publish a complete reCAPTCHA configuration.
 *
 * @return array<string, string> Current configuration, including settings from older installations.
 */
function lgre_get_recaptcha_settings() {
	$stored   = get_option( LGRE_OPTION_RECAPTCHA_SETTINGS, false );
	$mode     = is_array( $stored )
		? lgre_normalize_recaptcha_type( $stored[ LGRE_OPTION_RECAPTCHA_TYPE ] ?? '' )
		: lgre_get_recaptcha_type();
	$defaults = array(
		LGRE_OPTION_RECAPTCHA_TYPE                    => $mode,
		LGRE_OPTION_RECAPTCHA_CONFIG_TYPE             => $mode,
		LGRE_OPTION_RECAPTCHA_ENABLED                 => '0',
		LGRE_OPTION_SITE_KEY                          => '',
		LGRE_OPTION_SECRET_KEY                        => '',
		LGRE_OPTION_RECAPTCHA_VERIFIED                => '0',
		LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT    => '',
		LGRE_OPTION_RECAPTCHA_V3_SITE_KEY             => '',
		LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY           => '',
		LGRE_OPTION_RECAPTCHA_V3_VERIFIED             => '0',
		LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT => '',
		LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD      => LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD,
	);

	foreach ( $defaults as $name => $default ) {
		$value             = is_array( $stored ) ? ( $stored[ $name ] ?? $default ) : get_option( $name, $default );
		$defaults[ $name ] = is_scalar( $value ) ? (string) $value : $default;
	}

	return $defaults;
}

if ( ! function_exists( 'lgre_get_site_key' ) ) {
	/**
	 * Gets the saved public key for reCAPTCHA v2.
	 *
	 * @return string Site key or an empty string.
	 */
	function lgre_get_site_key() {
		$key = lgre_get_recaptcha_option( LGRE_OPTION_SITE_KEY, '' );
		return is_string( $key ) ? trim( $key ) : '';
	}
}

if ( ! function_exists( 'lgre_get_secret_key' ) ) {
	/**
	 * Gets the saved private key for reCAPTCHA v2.
	 *
	 * @return string Secret key or an empty string.
	 */
	function lgre_get_secret_key() {
		$key = lgre_get_recaptcha_option( LGRE_OPTION_SECRET_KEY, '' );
		return is_string( $key ) ? trim( $key ) : '';
	}
}

if ( ! function_exists( 'lgre_normalize_recaptcha_type' ) ) {
	/**
	 * Normalizes a selected reCAPTCHA mode to one supported by the plugin.
	 *
	 * @param mixed $value Stored or submitted mode value.
	 * @return string Normalized reCAPTCHA mode.
	 */
	function lgre_normalize_recaptcha_type( $value ) {
		$value = is_string( $value ) ? sanitize_key( $value ) : '';

		if ( defined( 'LGRE_RECAPTCHA_TYPE_V3' ) && LGRE_RECAPTCHA_TYPE_V3 === $value ) {
			return LGRE_RECAPTCHA_TYPE_V3;
		}

		return defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox';
	}
}

if ( ! function_exists( 'lgre_get_recaptcha_type' ) ) {
	/**
	 * Reads the active reCAPTCHA mode used to protect requests.
	 *
	 * @return string Active reCAPTCHA mode.
	 */
	function lgre_get_recaptcha_type() {
		$default = defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox';
		$option  = defined( 'LGRE_OPTION_RECAPTCHA_TYPE' ) ? LGRE_OPTION_RECAPTCHA_TYPE : 'lgre_recaptcha_type';
		$value   = lgre_get_recaptcha_option( $option, $default );

		return lgre_normalize_recaptcha_type( $value );
	}
}

if ( ! function_exists( 'lgre_get_recaptcha_config_type' ) ) {
	/**
	 * Reads the reCAPTCHA mode selected for configuration in the settings UI.
	 *
	 * @return string Configuration mode.
	 */
	function lgre_get_recaptcha_config_type() {
		$default = function_exists( 'lgre_get_recaptcha_type' ) ? lgre_get_recaptcha_type() : ( defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox' );
		$option  = defined( 'LGRE_OPTION_RECAPTCHA_CONFIG_TYPE' ) ? LGRE_OPTION_RECAPTCHA_CONFIG_TYPE : 'lgre_recaptcha_config_type';
		$value   = lgre_get_recaptcha_option( $option, $default );

		return lgre_normalize_recaptcha_type( $value );
	}
}

if ( ! function_exists( 'lgre_is_recaptcha_v2' ) ) {
	/**
	 * Checks whether reCAPTCHA v2 is the active mode.
	 *
	 * @return bool Whether the active mode is v2.
	 */
	function lgre_is_recaptcha_v2() {
		return lgre_get_recaptcha_type() === ( defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox' );
	}
}

if ( ! function_exists( 'lgre_is_recaptcha_v3' ) ) {
	/**
	 * Checks whether reCAPTCHA v3 is the active mode.
	 *
	 * @return bool Whether the active mode is v3.
	 */
	function lgre_is_recaptcha_v3() {
		return lgre_get_recaptcha_type() === ( defined( 'LGRE_RECAPTCHA_TYPE_V3' ) ? LGRE_RECAPTCHA_TYPE_V3 : 'v3_score' );
	}
}

if ( ! function_exists( 'lgre_get_recaptcha_v3_site_key' ) ) {
	/**
	 * Gets the saved public key for reCAPTCHA v3.
	 *
	 * @return string Site key or an empty string.
	 */
	function lgre_get_recaptcha_v3_site_key() {
		$option = defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) ? LGRE_OPTION_RECAPTCHA_V3_SITE_KEY : 'lgre_recaptcha_v3_site_key';
		$key    = lgre_get_recaptcha_option( $option, '' );
		return is_string( $key ) ? trim( $key ) : '';
	}
}

if ( ! function_exists( 'lgre_get_recaptcha_v3_secret_key' ) ) {
	/**
	 * Gets the saved private key for reCAPTCHA v3.
	 *
	 * @return string Secret key or an empty string.
	 */
	function lgre_get_recaptcha_v3_secret_key() {
		$option = defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) ? LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY : 'lgre_recaptcha_v3_secret_key';
		$key    = lgre_get_recaptcha_option( $option, '' );
		return is_string( $key ) ? trim( $key ) : '';
	}
}

if ( ! function_exists( 'lgre_normalize_recaptcha_v3_score_threshold' ) ) {
	/**
	 * Bounds and formats a submitted reCAPTCHA score threshold for storage.
	 *
	 * @param mixed $value Stored or submitted threshold.
	 * @return string Normalized decimal threshold.
	 */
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
	/**
	 * Reads the minimum score accepted by the v3 validator.
	 *
	 * @return float Score threshold.
	 */
	function lgre_get_recaptcha_v3_score_threshold() {
		$default = defined( 'LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD' ) ? LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD : '0.5';
		$option  = defined( 'LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD' ) ? LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD : 'lgre_recaptcha_v3_score_threshold';
		$value   = lgre_get_recaptcha_option( $option, $default );

		return (float) lgre_normalize_recaptcha_v3_score_threshold( $value );
	}
}

if ( ! function_exists( 'lgre_get_active_recaptcha_site_key' ) ) {
	/**
	 * Gets the public key for the mode currently protecting requests.
	 *
	 * @return string Active site key or an empty string.
	 */
	function lgre_get_active_recaptcha_site_key() {
		return lgre_is_recaptcha_v3() ? lgre_get_recaptcha_v3_site_key() : lgre_get_site_key();
	}
}

if ( ! function_exists( 'lgre_get_active_recaptcha_secret_key' ) ) {
	/**
	 * Gets the private key for the mode currently protecting requests.
	 *
	 * @return string Active secret key or an empty string.
	 */
	function lgre_get_active_recaptcha_secret_key() {
		return lgre_is_recaptcha_v3() ? lgre_get_recaptcha_v3_secret_key() : lgre_get_secret_key();
	}
}

if ( ! function_exists( 'lgre_recaptcha_compute_fingerprint' ) ) {
	/**
	 * Computes the key-pair fingerprint used to invalidate stale verification.
	 *
	 * @param string $site_key   Public site key.
	 * @param string $secret_key Private reCAPTCHA key.
	 * @return string SHA-256 fingerprint.
	 */
	function lgre_recaptcha_compute_fingerprint( $site_key, $secret_key ) {
		$site_key   = is_string( $site_key ) ? trim( $site_key ) : '';
		$secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';

		return hash( 'sha256', $site_key . '|' . $secret_key );
	}
}

if ( ! function_exists( 'lgre_is_recaptcha_enabled' ) ) {
	/**
	 * Reads the setting that enables reCAPTCHA protection.
	 *
	 * @return bool Whether reCAPTCHA is enabled.
	 */
	function lgre_is_recaptcha_enabled() {
		$value = lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
		return '1' === (string) $value;
	}
}

if ( ! function_exists( 'lgre_get_logout_redirect_url' ) ) {
	/**
	 * Reads and sanitizes the Elementor logout redirect URL.
	 *
	 * @return string Redirect URL or an empty string.
	 */
	function lgre_get_logout_redirect_url() {
		$url = get_option( LGRE_OPTION_LOGOUT_REDIRECT, '' );
		$url = is_string( $url ) ? trim( $url ) : '';
		return ( '' !== $url ) ? esc_url_raw( $url ) : '';
	}
}

if ( ! function_exists( 'lgre_get_delete_data_flag' ) ) {
	/**
	 * Reads the site's opt-in to removing plugin data on uninstall.
	 *
	 * @return bool Whether data deletion is enabled.
	 */
	function lgre_get_delete_data_flag() {
		$value = get_option( LGRE_OPTION_DELETE_DATA, '0' );
		return '1' === (string) $value;
	}
}

if ( ! function_exists( 'lgre_login_protect_enabled' ) ) {
	/**
	 * Reads the Login Protect enable flag.
	 *
	 * @return bool Whether Login Protect is enabled.
	 */
	function lgre_login_protect_enabled() {
		$value = get_option( LGRE_OPTION_LOGIN_PROTECT_ENABLED, '0' );
		return '1' === (string) $value;
	}
}

if ( ! function_exists( 'lgre_is_rest_protection_enabled' ) ) {
	/**
	 * Reads the flag that extends Login Protect to REST authentication.
	 *
	 * @return bool Whether REST authentication protection is enabled.
	 */
	function lgre_is_rest_protection_enabled() {
		$value = get_option( LGRE_OPTION_PROTECT_REST, '0' );
		return '1' === (string) $value;
	}
}

if ( ! function_exists( 'lgre_is_xmlrpc_protection_enabled' ) ) {
	/**
	 * Reads the flag that extends Login Protect to XML-RPC authentication.
	 *
	 * @return bool Whether XML-RPC authentication protection is enabled.
	 */
	function lgre_is_xmlrpc_protection_enabled() {
		$value = get_option( LGRE_OPTION_PROTECT_XMLRPC, '0' );
		return '1' === (string) $value;
	}
}

if ( ! function_exists( 'lgre_get_login_protect_max_attempts' ) ) {
	/**
	 * Gets the number of failed attempts allowed before a lockout.
	 *
	 * @return int Maximum attempt count.
	 */
	function lgre_get_login_protect_max_attempts() {
		return absint( get_option( LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS, 5 ) );
	}
}

if ( ! function_exists( 'lgre_get_login_protect_time_window' ) ) {
	/**
	 * Gets the time window during which failed login attempts are counted.
	 *
	 * @return int Time window in minutes.
	 */
	function lgre_get_login_protect_time_window() {
		return absint( get_option( LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW, 15 ) );
	}
}

if ( ! function_exists( 'lgre_get_login_protect_lockout_time' ) ) {
	/**
	 * Gets the configured IP lockout duration.
	 *
	 * @return int Lockout duration in minutes.
	 */
	function lgre_get_login_protect_lockout_time() {
		return absint( get_option( LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME, 30 ) );
	}
}

if ( ! function_exists( 'lgre_get_login_protect_message' ) ) {
	/**
	 * Gets the configured lockout message or the translated default.
	 *
	 * @return string Lockout message.
	 */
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
	/**
	 * Reads the saved text for the Login Protect IP allowlist.
	 *
	 * @return string Stored allowlist text.
	 */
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
	 * Parses allowlist text into a bounded list of valid IP addresses.
	 *
	 * @param mixed $raw Raw allowlist value.
	 * @return array Validated addresses.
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

			if ( '' === $ip || strlen( $ip ) > 45 || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				continue;
			}

			$ips[] = $ip;
			++$count;
		}

		return $ips;
	}
}

if ( ! function_exists( 'lgre_get_login_protect_whitelisted_ips' ) ) {
	/**
	 * Parses the configured list of addresses exempt from Login Protect.
	 *
	 * @return array Validated IP addresses.
	 */
	function lgre_get_login_protect_whitelisted_ips() {
		return lgre_normalize_ip_list( lgre_get_login_protect_whitelist_raw() );
	}
}

if ( ! function_exists( 'lgre_is_login_protect_ip_whitelisted' ) ) {
	/**
	 * Checks whether the given address matches the Login Protect allowlist.
	 *
	 * @param mixed $ip Client IP address to check.
	 * @return bool Whether the address is exempt.
	 */
	function lgre_is_login_protect_ip_whitelisted( $ip ) {
		if ( ! is_string( $ip ) || '' === trim( $ip ) ) {
			return false;
		}

		$whitelist = lgre_get_login_protect_whitelisted_ips();
		if ( empty( $whitelist ) ) {
			return false;
		}

		if ( false === filter_var( trim( $ip ), FILTER_VALIDATE_IP ) ) {
			return false;
		}
		$packed = inet_pton( trim( $ip ) );
		foreach ( $whitelist as $allowed ) {
			if ( false !== filter_var( $allowed, FILTER_VALIDATE_IP ) && inet_pton( $allowed ) === $packed ) {
				return true;
			}
		}
		return false;
	}
}

if ( ! function_exists( 'lgre_get_recaptcha_whitelist_raw' ) ) {
	/**
	 * Reads the saved text for the reCAPTCHA IP allowlist.
	 *
	 * @return string Stored allowlist text.
	 */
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
	/**
	 * Parses the configured list of addresses exempt from reCAPTCHA.
	 *
	 * @return array Validated IP addresses.
	 */
	function lgre_get_recaptcha_whitelisted_ips() {
		return lgre_normalize_ip_list( lgre_get_recaptcha_whitelist_raw() );
	}
}

if ( ! function_exists( 'lgre_is_recaptcha_ip_whitelisted' ) ) {
	/**
	 * Checks whether the given address matches the reCAPTCHA allowlist.
	 *
	 * @param mixed $ip Client IP address to check.
	 * @return bool Whether the address is exempt.
	 */
	function lgre_is_recaptcha_ip_whitelisted( $ip ) {
		if ( ! is_string( $ip ) || '' === trim( $ip ) ) {
			return false;
		}

		$whitelist = lgre_get_recaptcha_whitelisted_ips();
		if ( empty( $whitelist ) ) {
			return false;
		}

		if ( false === filter_var( trim( $ip ), FILTER_VALIDATE_IP ) ) {
			return false;
		}
		$packed = inet_pton( trim( $ip ) );
		foreach ( $whitelist as $allowed ) {
			if ( false !== filter_var( $allowed, FILTER_VALIDATE_IP ) && inet_pton( $allowed ) === $packed ) {
				return true;
			}
		}
		return false;
	}
}

if ( ! function_exists( 'lgre_get_client_ip' ) ) {
	/**
	 * Resolves the client IP under the plugin's proxy configuration and validates it.
	 *
	 * @return string Validated address or an empty string.
	 */
	function lgre_get_client_ip() {
		$ip = function_exists( 'lgre_get_request_ip' ) ? lgre_get_request_ip() : '';
		$ip = is_string( $ip ) ? substr( trim( $ip ), 0, 45 ) : '';

		return ( '' !== $ip && false !== filter_var( $ip, FILTER_VALIDATE_IP ) ) ? $ip : '';
	}
}

if ( ! function_exists( 'lgre_get_timestamp_storage_version' ) ) {
	/**
	 * Gets the schema version for persisted security timestamps.
	 *
	 * @return int Current timestamp storage version.
	 */
	function lgre_get_timestamp_storage_version() {
		return 2;
	}
}

if ( ! function_exists( 'lgre_get_login_protect_max_state_entries' ) ) {
	/**
	 * Gets the configured bound on the number of tracked IP addresses.
	 *
	 * @return int Maximum number of state entries.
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

/**
 * Canonicalizes a client address so equivalent IP spellings use the same state entry.
 *
 * @param mixed $ip Client address to normalize.
 * @return string|false Canonical IP address, an empty string for invalid input, or false if conversion fails.
 */
function lgre_normalize_login_protect_ip( $ip ) {
	$ip = is_string( $ip ) ? trim( $ip ) : '';
	return false !== filter_var( $ip, FILTER_VALIDATE_IP ) ? inet_ntop( inet_pton( $ip ) ) : '';
}

if ( ! function_exists( 'lgre_evict_oldest_inactive_login_protect_entry' ) ) {
	/**
	 * Removes the oldest inactive IP entry to make room for a new one.
	 *
	 * @param array $state Security state keyed by IP address.
	 * @param int   $now   Current Unix timestamp used to check expiry.
	 * @return array Updated state and whether an entry was removed.
	 */
	function lgre_evict_oldest_inactive_login_protect_entry( array $state, $now ) {
		$now            = max( 0, (int) $now );
		$candidate_ip   = '';
		$candidate_time = PHP_INT_MAX;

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
	 * Normalizes active state and drops expired or excess attempt records.
	 *
	 * @param array    $state Stored attempt state keyed by address.
	 * @param int|null $now   Current Unix timestamp, or null to use the current time.
	 * @return array State after expiry and capacity checks.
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
		$window_seconds    = max( 0, (int) lgre_get_login_protect_time_window() ) * 60;
		$normalized        = array();

		foreach ( $state as $state_ip => $state_entry ) {
			$state_ip = lgre_normalize_login_protect_ip( $state_ip );

			if ( '' === $state_ip || ! is_array( $state_entry ) ) {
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

			// Older entries have no first-failure timestamp; retain their last known attempt.
			$window_started_at = isset( $state_entry['window_started_at'] ) ? max( 0, (int) $state_entry['window_started_at'] ) : $last_attempt;
			if ( $lockout_until <= $now ) {
				$last_username = '';
				if ( $lockout_until > 0 || ( $window_seconds > 0 && $window_started_at > 0 && $now - $window_started_at >= $window_seconds ) ) {
					$attempts          = 0;
					$last_attempt      = 0;
					$window_started_at = 0;
					$lockout_until     = 0;
				}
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

			// Legacy IPv6 spellings can hold separate attempts or reservations for one address.
			if ( isset( $normalized[ $state_ip ] ) ) {
				$previous          = $normalized[ $state_ip ];
				$attempts          = min( 100000, $attempts + $previous['attempts'] );
				$last_attempt      = max( $last_attempt, $previous['last_attempt'] );
				$reservation_until = max( $reservation_until, $previous['reservation_until'] );
				$reservation_count = min( 100000, $reservation_count + $previous['reservation_count'] );
				$timestamp_version = max( $timestamp_version, $previous['timestamp_version'] );
				if ( $previous['window_started_at'] > 0 ) {
					$window_started_at = $window_started_at > 0 ? min( $window_started_at, $previous['window_started_at'] ) : $previous['window_started_at'];
				}
				if ( $previous['lockout_until'] > $lockout_until ) {
					$lockout_until = $previous['lockout_until'];
					$last_username = $previous['last_username'];
				}
			}

			$normalized[ $state_ip ] = array(
				'attempts'          => $attempts,
				'last_attempt'      => $last_attempt,
				'window_started_at' => $window_started_at,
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
	/**
	 * Reads the saved IP attempt and lockout state.
	 *
	 * @return array Login Protect state keyed by address.
	 */
	function lgre_get_login_protect_state() {
		if ( function_exists( 'lgre_get_raw_login_protect_state' ) ) {
			$state = lgre_get_raw_login_protect_state();
			return is_array( $state ) ? $state : array();
		}

		$state = get_option( LGRE_OPTION_LOGIN_PROTECT_STATE, array() );
		return is_array( $state ) ? $state : array();
	}
}

if ( ! function_exists( 'lgre_reset_ip_lock' ) ) {
	/**
	 * Removes stored lockout state for one address while holding the state lock.
	 *
	 * @param string $ip Address to unblock.
	 * @return bool|WP_Error Whether the lockout was removed or a storage error.
	 */
	function lgre_reset_ip_lock( $ip ) {
		$ip      = is_string( $ip ) ? trim( $ip ) : '';
		$address = lgre_normalize_login_protect_ip( $ip );

		if ( '' !== $ip && '' === $address ) {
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
			} else {
				foreach ( array_keys( $state ) as $state_ip ) {
					if ( lgre_normalize_login_protect_ip( $state_ip ) === $address ) {
						unset( $state[ $state_ip ] );
					}
				}
			}

			return lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state );
		} finally {
			lgre_release_option_lock( $lock_option, $lock );
		}
	}
}

if ( ! function_exists( 'lgre_get_event_log_retention_seconds' ) ) {
	/**
	 * Gets the bounded retention period for security events.
	 *
	 * @return int Retention period in seconds.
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
	 * Builds a sanitized security event in the current timestamp format.
	 *
	 * @param string $type Security event type.
	 * @param array  $data Optional address, username, and source metadata.
	 * @return array Event ready for storage.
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

		if ( 'login_success' === $event['type'] && isset( $data['verified_user_id'] ) && is_int( $data['verified_user_id'] ) && $data['verified_user_id'] > 0 ) {
			$event['verified_user_id'] = $data['verified_user_id'];
		}

		return $event;
	}
}

if ( ! function_exists( 'lgre_prune_event_log' ) ) {
	/**
	 * Normalizes security events, removes expired entries, and bounds the history.
	 *
	 * @param array    $event_log Existing security event records.
	 * @param int|null $now       Current Unix timestamp, or null to use the current time.
	 * @return array Events retained for storage.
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

			if ( 'login_success' === ( $event['type'] ?? '' ) && isset( $event['verified_user_id'] ) && is_int( $event['verified_user_id'] ) && $event['verified_user_id'] > 0 ) {
				$entry['verified_user_id'] = $event['verified_user_id'];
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
	 * Gets the prefix for individually queued security event options.
	 *
	 * @return string Pending event option prefix.
	 */
	function lgre_get_pending_event_log_prefix() {
		return 'lgre_event_log_pending_';
	}
}

if ( ! function_exists( 'lgre_get_pending_event_log_rows' ) ) {
	/**
	 * Reads individually queued security event options in batches.
	 *
	 * @param int $limit Maximum rows to retrieve.
	 * @return array Pending option records.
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
	 * Removes the queued event options that have already been handled.
	 *
	 * @param array $option_names Pending option names to remove.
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
	 * Bounds the number of events waiting to be written to the main log.
	 *
	 * @param int $max_pending Maximum queued event count.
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
	 * Queues a security event when the main log cannot be updated immediately.
	 *
	 * @param array $event Sanitized event ready for storage.
	 * @return bool Whether the event was queued.
	 */
	function lgre_store_pending_event_log_entry( array $event ) {
		lgre_trim_pending_event_log_options( 99 );

		for ( $attempt = 0; $attempt < 3; $attempt++ ) {
			$suffix      = str_replace( '-', '', wp_generate_uuid4() );
			$option_name = lgre_get_pending_event_log_prefix() . substr( $suffix, 0, 32 );

			if ( add_option( $option_name, $event, '', false ) ) {
				lgre_trim_pending_event_log_options( 100 );
				return true;
			}
		}

		return false;
	}
}

if ( ! function_exists( 'lgre_collect_pending_event_log_entries' ) ) {
	/**
	 * Collects queued events and records the option names to delete after saving.
	 *
	 * @return array Queued events and the associated option names.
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
	/**
	 * Writes a security event to the log or queues it when immediate storage fails.
	 *
	 * @param string $type Security event type.
	 * @param array  $data Optional address, username, and source metadata.
	 * @return bool Whether the event was stored or queued.
	 */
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
	 * Prunes the stored event log and merges queued events.
	 *
	 * @return bool Whether the cleanup save succeeded.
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
	 * Clears the main log and its queued entries.
	 *
	 * @return bool Whether the log was cleared.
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
	/**
	 * Records the latest reCAPTCHA issue when the request can update the diagnostic state.
	 *
	 * @param string $code    Issue code.
	 * @param string $message Diagnostic message.
	 */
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
	/**
	 * Persists the latest reCAPTCHA issue for the settings page.
	 *
	 * @param string $code    Issue code.
	 * @param string $message Diagnostic message.
	 */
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

if ( ! function_exists( 'lgre_normalize_recaptcha_hostname' ) ) {
	/**
	 * Normalizes a hostname from the site configuration or a Google response.
	 *
	 * @param mixed $hostname Hostname value to normalize.
	 * @return string Canonical hostname or an empty string.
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
	 * Builds Google's acceptable hostname list for the current site.
	 *
	 * @return array Allowed normalized hostnames.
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
		$hostnames  = apply_filters( 'lgre_allowed_recaptcha_hostnames', $hostnames );
		$hostnames  = is_array( $hostnames ) ? $hostnames : array();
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
	 * Checks a verification response hostname against the current site's allowed hostnames.
	 *
	 * @param mixed $hostname Hostname from the verification response.
	 * @return bool Whether the hostname is accepted.
	 */
	function lgre_is_recaptcha_hostname_allowed( $hostname ) {
		$hostname = lgre_normalize_recaptcha_hostname( $hostname );

		if ( '' === $hostname ) {
			return false;
		}

		return in_array( $hostname, lgre_get_allowed_recaptcha_hostnames(), true );
	}
}

/**
 * Extracts sanitized Google error codes from a verification response.
 *
 * @param array $response Decoded Google verification response.
 * @return array Error codes or an empty array when there are no codes.
 */
function lgre_get_recaptcha_response_errors( array $response ) {
	if ( ! array_key_exists( 'error-codes', $response ) ) {
		return array();
	}

	if ( ! is_array( $response['error-codes'] ) ) {
		return array( 'invalid_error_codes' );
	}

	foreach ( $response['error-codes'] as $error_code ) {
		if ( ! is_string( $error_code ) || '' === sanitize_text_field( $error_code ) ) {
			return array( 'invalid_error_codes' );
		}
	}

	return array_map( 'sanitize_text_field', $response['error-codes'] );
}

/**
 * Validates an opaque reCAPTCHA token before any provider request.
 *
 * @param mixed $token   Submitted token, or null when the field is missing.
 * @param bool  $slashed Whether WordPress has slashed the request value.
 * @return string|WP_Error The original token or a public validation error.
 */
function lgre_validate_recaptcha_token( $token, $slashed = false ) {
	$token = $token ?? '';
	if ( is_string( $token ) ) {
		$token = $slashed ? wp_unslash( $token ) : $token;
		if ( strlen( $token ) <= 8192 ) {
			if ( '' === trim( $token ) ) {
				return new WP_Error( 'lgre_recaptcha_missing', __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' ) );
			}
			if ( sanitize_text_field( $token ) === $token ) {
				return $token;
			}
		}
	}

	return new WP_Error(
		'lgre_recaptcha_invalid_token',
		__( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' )
	);
}

if ( ! function_exists( 'lgre_verify_recaptcha_v3_response' ) ) {
	/**
	 * Verify a reCAPTCHA v3 token.
	 *
	 * @param mixed      $token            Submitted reCAPTCHA token.
	 * @param string     $secret_key       Secret key.
	 * @param string     $expected_action  Expected v3 action.
	 * @param float|null $score_threshold  Minimum accepted score.
	 * @param string     $remote_ip        Remote IP (optional).
	 * @return array{success:bool,message:string,error_codes:string[],score:float,action:string,hostname:string}
	 */
	function lgre_verify_recaptcha_v3_response( $token, $secret_key, $expected_action, $score_threshold = null, $remote_ip = '' ) {
		$token           = lgre_validate_recaptcha_token( $token );
		$secret_key      = is_string( $secret_key ) ? trim( $secret_key ) : '';
		$expected_action = is_string( $expected_action ) ? $expected_action : '';
		$remote_ip       = is_string( $remote_ip ) ? trim( $remote_ip ) : '';

		$result = array(
			'success'     => false,
			'message'     => '',
			'error_codes' => array(),
			'score'       => 0.0,
			'action'      => '',
			'hostname'    => '',
		);

		if ( is_wp_error( $token ) && 'lgre_recaptcha_missing' !== $token->get_error_code() ) {
			$result['message']     = $token->get_error_message();
			$result['error_codes'] = array( 'invalid-input-response' );
			return $result;
		}

		if ( is_wp_error( $token ) || '' === $secret_key || '' === $expected_action ) {
			$result['message']     = __( 'Missing reCAPTCHA token, secret key, or action.', 'webart-login-shield-recaptcha' );
			$result['error_codes'] = array( 'missing-input' );
			return $result;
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
				'timeout'             => 10,
				'redirection'         => 0,
				'user-agent'          => 'Web-Art Login Shield with reCAPTCHA (WordPress)',
				'body'                => $body,
				'sslverify'           => true,
				'reject_unsafe_urls'  => true,
				'limit_response_size' => 16 * KB_IN_BYTES,
				'headers'             => array(
					'Accept' => 'application/json',
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			$result['message']     = __( 'Could not reach reCAPTCHA verification server.', 'webart-login-shield-recaptcha' );
			$result['error_codes'] = array( 'http_error' );
			lgre_maybe_set_last_recaptcha_issue( 'http_error', $result['message'] );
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

		$data = json_decode( (string) $raw );

		if ( ! is_object( $data ) ) {
			lgre_maybe_set_last_recaptcha_issue( 'http_error', 'Invalid JSON' );

			$result['message']     = __( 'Invalid response from reCAPTCHA verification server.', 'webart-login-shield-recaptcha' );
			$result['error_codes'] = array( 'invalid_json' );
			return $result;
		}

		$data        = (array) $data;
		$error_codes = lgre_get_recaptcha_response_errors( $data );

		$success  = isset( $data['success'] ) && true === $data['success'];
		$action   = isset( $data['action'] ) && is_string( $data['action'] ) ? $data['action'] : '';
		$hostname = isset( $data['hostname'] ) && is_string( $data['hostname'] ) ? sanitize_text_field( $data['hostname'] ) : '';
		$score    = isset( $data['score'] ) && is_numeric( $data['score'] ) ? (float) $data['score'] : 0.0;

		$result['error_codes'] = $error_codes;
		$result['score']       = $score;
		$result['action']      = $action;
		$result['hostname']    = $hostname;

		// Google can return a score together with an over-quota error.
		if ( ! $success || $error_codes ) {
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
			$msg                   = __( 'reCAPTCHA hostname verification failed.', 'webart-login-shield-recaptcha' );
			$result['message']     = $msg;
			$result['error_codes'] = array_merge( $result['error_codes'], array( 'hostname_mismatch' ) );
			return $result;
		}

		if ( '' === $action || ! hash_equals( $expected_action, $action ) ) {
			$msg                   = __( 'reCAPTCHA action verification failed.', 'webart-login-shield-recaptcha' );
			$result['message']     = $msg;
			$result['error_codes'] = array_merge( $result['error_codes'], array( 'action_mismatch' ) );
			return $result;
		}

		if ( ! isset( $data['score'] )
			|| ( ! is_int( $data['score'] ) && ! is_float( $data['score'] ) )
			|| ! is_finite( $score ) || $score < 0 || $score > 1 ) {
			$result['message']     = __( 'Invalid response from reCAPTCHA verification server.', 'webart-login-shield-recaptcha' );
			$result['error_codes'] = array_merge( $result['error_codes'], array( 'invalid_score' ) );
			return $result;
		}

		if ( $score < $score_threshold ) {
			$msg                   = __( 'reCAPTCHA score is below the configured threshold.', 'webart-login-shield-recaptcha' );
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
	 * @param mixed  $token      Submitted reCAPTCHA token.
	 * @param string $secret_key Secret key.
	 * @param string $remote_ip  Remote IP (optional).
	 * @return array{success:bool,message:string,error_codes:string[]}
	 */
	function lgre_verify_recaptcha_token( $token, $secret_key, $remote_ip = '' ) {
		$token      = lgre_validate_recaptcha_token( $token );
		$secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';
		$remote_ip  = is_string( $remote_ip ) ? trim( $remote_ip ) : '';

		if ( is_wp_error( $token ) && 'lgre_recaptcha_missing' !== $token->get_error_code() ) {
			return array(
				'success'     => false,
				'message'     => $token->get_error_message(),
				'error_codes' => array( 'invalid-input-response' ),
			);
		}

		if ( is_wp_error( $token ) || '' === $secret_key ) {
			return array(
				'success'     => false,
				'message'     => __( 'Missing reCAPTCHA token or secret key.', 'webart-login-shield-recaptcha' ),
				'error_codes' => array( 'missing-input' ),
			);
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
				'timeout'             => 10,
				'redirection'         => 0,
				'user-agent'          => 'Web-Art Login Shield with reCAPTCHA (WordPress)',
				'body'                => $body,
				'sslverify'           => true,
				'reject_unsafe_urls'  => true,
				'limit_response_size' => 16 * KB_IN_BYTES,
				'headers'             => array(
					'Accept' => 'application/json',
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			$message = __( 'Could not reach reCAPTCHA verification server.', 'webart-login-shield-recaptcha' );
			lgre_maybe_set_last_recaptcha_issue( 'http_error', $message );

			return array(
				'success'     => false,
				'message'     => $message,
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

		$data = json_decode( (string) $raw );

		if ( ! is_object( $data ) ) {
			lgre_maybe_set_last_recaptcha_issue( 'http_error', 'Invalid JSON' );

			return array(
				'success'     => false,
				'message'     => __( 'Invalid response from reCAPTCHA verification server.', 'webart-login-shield-recaptcha' ),
				'error_codes' => array( 'invalid_json' ),
			);
		}

		$data        = (array) $data;
		$error_codes = lgre_get_recaptcha_response_errors( $data );
		$success     = isset( $data['success'] ) && true === $data['success'] && ! $error_codes;
		$hostname    = isset( $data['hostname'] ) && is_string( $data['hostname'] ) ? sanitize_text_field( $data['hostname'] ) : '';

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

		// Expired, reused or missing visitor tokens are not configuration problems.
		$user_error_codes = array( 'missing-input-response', 'timeout-or-duplicate', 'invalid-input-response' );
		$only_user_errors = ! empty( $error_codes ) && ! array_diff( $error_codes, $user_error_codes );

		if ( ! $only_user_errors ) {
			lgre_maybe_set_last_recaptcha_issue( 'config_error', $msg );
		}

		return array(
			'success'     => false,
			'message'     => $msg,
			'error_codes' => $error_codes,
		);
	}
}

if ( ! function_exists( 'lgre_convert_legacy_local_timestamp_to_utc' ) ) {
	/**
	 * Converts a legacy site-local timestamp to a Unix timestamp.
	 *
	 * @param int $timestamp Legacy local timestamp.
	 * @return int UTC timestamp, or zero for an invalid timestamp.
	 */
	function lgre_convert_legacy_local_timestamp_to_utc( $timestamp ) {
		$timestamp = max( 0, (int) $timestamp );
		if ( 0 === $timestamp ) {
			return 0;
		}

		$timezone = function_exists( 'wp_timezone' ) ? wp_timezone() : new DateTimeZone( 'UTC' );
		$local    = gmdate( 'Y-m-d H:i:s', $timestamp );
		$date     = DateTimeImmutable::createFromFormat( '!Y-m-d H:i:s', $local, $timezone );

		return $date instanceof DateTimeImmutable ? $date->getTimestamp() : $timestamp;
	}
}

if ( ! function_exists( 'lgre_maybe_migrate_utc_timestamps' ) ) {
	/**
	 * Migrates stored security timestamps to the current schema.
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

		update_option( $option_name, '1', true );
	}
}
add_action( 'init', 'lgre_maybe_migrate_utc_timestamps', -20 );

if ( ! function_exists( 'lgre_cleanup_security_state' ) ) {
	/**
	 * Prunes expired Login Protect state and security log entries.
	 *
	 * @return bool Whether both cleanup operations succeeded.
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
	 * Schedules recurring security maintenance when it is missing.
	 */
	function lgre_ensure_cleanup_schedule() {
		if ( ! wp_next_scheduled( LGRE_CRON_CLEANUP_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', LGRE_CRON_CLEANUP_HOOK );
		}
	}
}

add_action( 'init', 'lgre_ensure_cleanup_schedule' );
add_action( LGRE_CRON_CLEANUP_HOOK, 'lgre_cleanup_security_state' ); // @phpstan-ignore return.void (The cleanup function also reports success when called directly.)
