<?php
/**
 * Uninstall handler for Web-Art Login Shield with reCAPTCHA.
 *
 * Runs when the plugin is deleted from WordPress admin.
 * Deletes plugin data only when the user explicitly opted in via
 * the "lgre_delete_data_on_uninstall" option.
 *
 * Notes:
 * - This file must be standalone (no plugin constants/includes).
 * - Option names are hardcoded to match WordPress uninstall loading behavior.
 * - The plugin does not create custom database tables.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Defense-in-depth:
 * Validate option/meta keys before deleting to avoid edge cases if arrays are ever modified.
 *
 * @param mixed $key Key candidate.
 * @return string Sanitized key or empty string if invalid.
 */
if ( ! function_exists( 'lgre_uninstall_normalize_storage_key' ) ) {
	function lgre_uninstall_normalize_storage_key( $key ) {
		$key = is_string( $key ) ? trim( $key ) : '';
		if ( '' === $key ) {
			return '';
		}

		// Safety bound: WP option/meta keys are short; 191 is a common indexed length in WP.
		if ( strlen( $key ) > 191 ) {
			return '';
		}

		
		if ( ! preg_match( '/^[A-Za-z0-9_]+$/', $key ) ) {
			return '';
		}

		return $key;
	}
}

/**
 * Clear scheduled tasks and short-lived runtime locks for the current site.
 *
 * @return void
 */
if ( ! function_exists( 'lgre_uninstall_clear_runtime_state' ) ) {
	function lgre_uninstall_clear_runtime_state() {
		wp_clear_scheduled_hook( 'lgre_cleanup_security_state' );
		delete_option( 'lgre_login_protect_state_lock' );
		delete_option( 'lgre_event_log_lock' );
	}
}

/**
 * Normalize a LiteSpeed configuration list returned by its public API.
 *
 * @param mixed $value Configuration value.
 * @return array<int,string>
 */
if ( ! function_exists( 'lgre_uninstall_normalize_litespeed_configuration_list' ) ) {
	function lgre_uninstall_normalize_litespeed_configuration_list( $value ) {
		if ( is_string( $value ) ) {
			$value = preg_split( '/\r\n|\r|\n/', $value );
		}

		if ( ! is_array( $value ) ) {
			return array();
		}

		$normalized = array();

		foreach ( $value as $item ) {
			if ( ! is_scalar( $item ) ) {
				continue;
			}

			$item = trim( (string) $item );
			if ( '' === $item ) {
				continue;
			}

			$normalized[ $item ] = true;
		}

		return array_keys( $normalized );
	}
}


/**
 * Decode a LiteSpeed configuration list stored in a WordPress option.
 *
 * LiteSpeed Cache stores list configuration as JSON, while older or edge
 * states may already contain an array or a newline-delimited string.
 *
 * @param mixed $value Stored option value.
 * @param bool  $valid Whether the stored value could be decoded safely.
 * @return array<int,string>
 */
if ( ! function_exists( 'lgre_uninstall_decode_litespeed_stored_configuration_list' ) ) {
	function lgre_uninstall_decode_litespeed_stored_configuration_list( $value, &$valid ) {
		$valid = true;

		if ( is_array( $value ) ) {
			return lgre_uninstall_normalize_litespeed_configuration_list( $value );
		}

		if ( ! is_string( $value ) ) {
			$valid = false;
			return array();
		}

		$trimmed = trim( $value );
		if ( '' === $trimmed ) {
			return array();
		}

		if ( '[' === $trimmed[0] || '{' === $trimmed[0] ) {
			$decoded = json_decode( $trimmed, true );

			if ( JSON_ERROR_NONE !== json_last_error() || ! is_array( $decoded ) ) {
				$valid = false;
				return array();
			}

			return lgre_uninstall_normalize_litespeed_configuration_list( $decoded );
		}

		return lgre_uninstall_normalize_litespeed_configuration_list( $trimmed );
	}
}


/**
 * Verify LiteSpeed list changes against values persisted in WordPress.
 *
 * LiteSpeed's public filter may expose an updated in-memory value even when
 * the underlying option write failed. The uninstall marker is therefore
 * removed only after the stored options confirm the requested cleanup.
 *
 * @param array<string,array<string,array<int,string>>> $expectations Expected persisted state by configuration key.
 * @return bool True when every retained entry is present and every managed entry is absent.
 */
if ( ! function_exists( 'lgre_uninstall_verify_litespeed_persisted_configuration_state' ) ) {
	function lgre_uninstall_verify_litespeed_persisted_configuration_state( $expectations ) {
		$storage_options = array(
			'cache-exc'    => 'litespeed.conf.cache-exc',
			'cache-exc_qs' => 'litespeed.conf.cache-exc_qs',
		);

		if ( ! is_array( $expectations ) ) {
			return false;
		}

		foreach ( $storage_options as $config_key => $option_name ) {
			if ( empty( $expectations[ $config_key ] ) || ! is_array( $expectations[ $config_key ] ) ) {
				continue;
			}

			$required = isset( $expectations[ $config_key ]['required'] )
				? lgre_uninstall_normalize_litespeed_configuration_list( $expectations[ $config_key ]['required'] )
				: array();
			$absent   = isset( $expectations[ $config_key ]['absent'] )
				? lgre_uninstall_normalize_litespeed_configuration_list( $expectations[ $config_key ]['absent'] )
				: array();

			if ( empty( $required ) && empty( $absent ) ) {
				continue;
			}

			$missing = new stdClass();
			$stored  = get_option( $option_name, $missing );

			if ( $missing === $stored ) {
				if ( empty( $required ) ) {
					continue;
				}

				return false;
			}

			$valid   = false;
			$current = lgre_uninstall_decode_litespeed_stored_configuration_list( $stored, $valid );

			if ( ! $valid ) {
				return false;
			}

			if ( ! empty( array_diff( $required, $current ) ) ) {
				return false;
			}

			if ( ! empty( array_intersect( $absent, $current ) ) ) {
				return false;
			}
		}

		return true;
	}
}

/**
 * Remove plugin-owned exclusions directly from LiteSpeed's persisted options.
 *
 * This fallback is used only when LiteSpeed Cache is inactive and its public
 * configuration hooks are unavailable during plugin uninstall.
 *
 * @param array<string,array<int,string>> $managed Plugin-owned exclusions.
 * @return bool True when all persisted lists were cleaned or already absent.
 */
if ( ! function_exists( 'lgre_uninstall_cleanup_litespeed_exclusions_without_api' ) ) {
	function lgre_uninstall_cleanup_litespeed_exclusions_without_api( $managed ) {
		$storage_options = array(
			'cache-exc'    => 'litespeed.conf.cache-exc',
			'cache-exc_qs' => 'litespeed.conf.cache-exc_qs',
		);

		foreach ( $storage_options as $config_key => $option_name ) {
			if ( empty( $managed[ $config_key ] ) ) {
				continue;
			}

			$missing = new stdClass();
			$stored  = get_option( $option_name, $missing );

			if ( $missing === $stored ) {
				continue;
			}

			$valid   = false;
			$current = lgre_uninstall_decode_litespeed_stored_configuration_list( $stored, $valid );

			if ( ! $valid ) {
				return false;
			}

			$next = array_values( array_diff( $current, $managed[ $config_key ] ) );

			if ( $next === $current ) {
				continue;
			}

			$encoded = wp_json_encode( $next );
			if ( ! is_string( $encoded ) ) {
				return false;
			}

			update_option( $option_name, $encoded, false );

			$verified_stored = get_option( $option_name, $missing );
			if ( $missing === $verified_stored ) {
				return false;
			}

			$verified_valid = false;
			$verified       = lgre_uninstall_decode_litespeed_stored_configuration_list(
				$verified_stored,
				$verified_valid
			);

			if ( ! $verified_valid || $verified !== $next ) {
				return false;
			}
		}

		return true;
	}
}

/**
 * Normalize exclusions recorded as managed by this plugin.
 *
 * @param mixed $value Stored ownership marker.
 * @return array<string,array<int,string>>
 */
if ( ! function_exists( 'lgre_uninstall_normalize_litespeed_managed_exclusions' ) ) {
	function lgre_uninstall_normalize_litespeed_managed_exclusions( $value ) {
		$normalized = array(
			'cache-exc'    => array(),
			'cache-exc_qs' => array(),
		);

		if ( ! is_array( $value ) ) {
			return $normalized;
		}

		foreach ( array_keys( $normalized ) as $option ) {
			$entries = isset( $value[ $option ] )
				? lgre_uninstall_normalize_litespeed_configuration_list( $value[ $option ] )
				: array();

			foreach ( $entries as $entry ) {
				if ( 'cache-exc_qs' === $option ) {
					if ( 'lgre_login' === $entry ) {
						$normalized[ $option ][] = $entry;
					}
					continue;
				}

				if (
					strlen( $entry ) > 2048 ||
					0 !== strpos( $entry, '^/' ) ||
					'/' !== substr( $entry, -1 ) ||
					false !== strpos( $entry, '..' ) ||
					preg_match( '/[\x00-\x1F\x7F]/', $entry )
				) {
					continue;
				}

				$normalized[ $option ][] = $entry;
			}
		}

		return $normalized;
	}
}

/**
 * Delete and verify the LiteSpeed ownership marker for the current site.
 *
 * @param string $option_name Ownership marker option name.
 * @return bool True when the marker is no longer persisted.
 */
if ( ! function_exists( 'lgre_uninstall_delete_litespeed_ownership_marker' ) ) {
	function lgre_uninstall_delete_litespeed_ownership_marker( $option_name ) {
		delete_option( $option_name );

		$missing = new stdClass();

		return $missing === get_option( $option_name, $missing );
	}
}

/**
 * Remove only LiteSpeed exclusions recorded as plugin-owned for this site.
 *
 * The cleanup uses LiteSpeed Cache's public configuration API and preserves
 * every administrator rule not present in the ownership marker. Persisted
 * options are read back before the ownership marker is removed, preventing a
 * silent or partial LiteSpeed save failure from orphaning managed rules.
 *
 * @return bool True when cleanup was completed and verified, or no managed rules existed.
 */
if ( ! function_exists( 'lgre_uninstall_cleanup_litespeed_exclusions' ) ) {
	function lgre_uninstall_cleanup_litespeed_exclusions() {
		$option_name = 'lgre_adv_login_litespeed_managed_exclusions';
		$managed     = lgre_uninstall_normalize_litespeed_managed_exclusions(
			get_option( $option_name, array() )
		);

		if ( empty( $managed['cache-exc'] ) && empty( $managed['cache-exc_qs'] ) ) {
			return lgre_uninstall_delete_litespeed_ownership_marker( $option_name );
		}

		if ( false === has_filter( 'litespeed_conf' ) || false === has_action( 'litespeed_save_conf' ) ) {
			if ( ! lgre_uninstall_cleanup_litespeed_exclusions_without_api( $managed ) ) {
				return false;
			}

			return lgre_uninstall_delete_litespeed_ownership_marker( $option_name );
		}

		$updates      = array();
		$expectations = array();

		foreach ( array_keys( $managed ) as $option ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
			$current = apply_filters( 'litespeed_conf', $option );
			$current = lgre_uninstall_normalize_litespeed_configuration_list( $current );
			$next    = array_values( array_diff( $current, $managed[ $option ] ) );
			$changed = $next !== $current;

			if ( $changed ) {
				$updates[ $option ] = $next;
			}

			$expectations[ $option ] = array(
				'required' => $changed ? $next : array(),
				'absent'   => $managed[ $option ],
			);
		}

		if ( ! empty( $updates ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
			do_action( 'litespeed_save_conf', $updates );
		}

		if ( ! lgre_uninstall_verify_litespeed_persisted_configuration_state( $expectations ) ) {
			return false;
		}

		return lgre_uninstall_delete_litespeed_ownership_marker( $option_name );
	}
}

/**
 * Delete all plugin options for the current site.
 *
 * @param string[] $option_names List of option names to delete.
 * @return void
 */
if ( ! function_exists( 'lgre_uninstall_delete_site_options' ) ) {
	function lgre_uninstall_delete_site_options( $option_names ) {
		if ( ! is_array( $option_names ) ) {
			return;
		}

		foreach ( $option_names as $option_name ) {
			$option_name = lgre_uninstall_normalize_storage_key( $option_name );
			if ( '' === $option_name ) {
				continue;
			}
			delete_option( $option_name );
		}
	}
}

/**
 * Delete all plugin network options (site options).
 *
 * @param string[] $option_names List of site option names to delete.
 * @return void
 */
if ( ! function_exists( 'lgre_uninstall_delete_network_options' ) ) {
	function lgre_uninstall_delete_network_options( $option_names ) {
		if ( ! is_multisite() || ! is_array( $option_names ) ) {
			return;
		}

		foreach ( $option_names as $option_name ) {
			$option_name = lgre_uninstall_normalize_storage_key( $option_name );
			if ( '' === $option_name ) {
				continue;
			}
			delete_site_option( $option_name );
		}
	}
}

/**
 * Delete pending event log options for the current site.
 *
 * @return void
 */
if ( ! function_exists( 'lgre_uninstall_delete_pending_event_options' ) ) {
	function lgre_uninstall_delete_pending_event_options() {
		global $wpdb;

		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || empty( $wpdb->options ) ) {
			return;
		}

		$prefix = $wpdb->esc_like( 'lgre_event_log_pending_' ) . '%';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
				$prefix
			)
		);
	}
}

/**
 * Delete plugin transients for the current site using prefix cleanup.
 *
 * Note:
 * - WordPress stores transients as options: "_transient_{$key}" and "_transient_timeout_{$key}".
 * - Plugin transient keys start with "lgre_", so DB rows start with "_transient_lgre_".
 *
 * @return void
 */
if ( ! function_exists( 'lgre_uninstall_delete_site_transients' ) ) {
	function lgre_uninstall_delete_site_transients() {

		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || empty( $wpdb->options ) ) {
			return;
		}

		$prefix_transient         = $wpdb->esc_like( '_transient_lgre_' ) . '%';
		$prefix_transient_timeout = $wpdb->esc_like( '_transient_timeout_lgre_' ) . '%';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
				$prefix_transient,
				$prefix_transient_timeout
			)
		);
	}
}

/**
 * Delete plugin network transients (multisite) using prefix cleanup.
 *
 * Note:
 * - Network transients are stored in sitemeta as "_site_transient_{$key}" and "_site_transient_timeout_{$key}".
 * - Plugin transient keys start with "lgre_", so DB rows start with "_site_transient_lgre_".
 *
 * @return void
 */
if ( ! function_exists( 'lgre_uninstall_delete_network_transients' ) ) {
	function lgre_uninstall_delete_network_transients() {

		if ( ! is_multisite() ) {
			return;
		}

		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || empty( $wpdb->sitemeta ) ) {
			return;
		}

		$prefix_site_transient         = $wpdb->esc_like( '_site_transient_lgre_' ) . '%';
		$prefix_site_transient_timeout = $wpdb->esc_like( '_site_transient_timeout_lgre_' ) . '%';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->sitemeta} WHERE meta_key LIKE %s OR meta_key LIKE %s",
				$prefix_site_transient,
				$prefix_site_transient_timeout
			)
		);
	}
}

/**
 * Delete plugin user meta (admin notice state).
 *
 * Note: The conflict notice key is not under the "lgre_admin_" prefix.
 *
 * @return void
 */
if ( ! function_exists( 'lgre_uninstall_delete_user_meta' ) ) {
	function lgre_uninstall_delete_user_meta() {

		if ( ! function_exists( 'delete_metadata' ) ) {
			return;
		}

		global $wpdb;

		delete_metadata( 'user', 0, 'lgre_admin_conflict_notice_seen_v2', '', true );

		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || empty( $wpdb->usermeta ) ) {
			delete_metadata( 'user', 0, 'lgre_admin_setup_notice_dismissed', '', true );
			return;
		}

		$prefix = $wpdb->esc_like( 'lgre_admin_' ) . '%';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE %s",
				$prefix
			)
		);
	}
}

/**
 * Run uninstall routine for Web-Art Login Shield with reCAPTCHA.
 *
 * Deletes plugin data only if the user opted in via "lgre_delete_data_on_uninstall".
 * On multisite, the preference is evaluated per site.
 *
 * @return void
 */
if ( ! function_exists( 'lgre_uninstall_plugin' ) ) {
	function lgre_uninstall_plugin() {

		$lgre_options = array(
			'lgre_autoload_fix_done',
			'lgre_utc_timestamps_migrated',

			
			'lgre_recaptcha_site_key',
			'lgre_recaptcha_secret_key',
			'lgre_recaptcha_enabled',
			'lgre_recaptcha_type',
			'lgre_recaptcha_config_type',

			
			'lgre_recaptcha_verified',
			'lgre_recaptcha_verified_fingerprint',

			
			'lgre_recaptcha_v3_site_key',
			'lgre_recaptcha_v3_secret_key',
			'lgre_recaptcha_v3_verified',
			'lgre_recaptcha_v3_verified_fingerprint',
			'lgre_recaptcha_v3_score_threshold',

			
			'lgre_elementor_login_recaptcha_enabled',
			'lgre_elementor_forms_recaptcha_enabled',
			'lgre_elementor_login_align',
			'lgre_elementor_forms_align',
			'lgre_login_page_url',        
			'lgre_logout_redirect_url',

			
			'lgre_login_protect_enabled',
			'lgre_login_protect_max_attempts',
			'lgre_login_protect_time_window',
			'lgre_login_protect_lockout_time',
			'lgre_login_protect_message',
			'lgre_login_protect_whitelist',
			'lgre_login_protect_state',
			'lgre_protect_rest',
			'lgre_protect_xmlrpc',
			'lgre_recaptcha_whitelist',

			
			'lgre_advanced_section_enabled',
			'lgre_adv_login_url_enabled',        
			'lgre_adv_login_url_slug',
			'lgre_adv_protect_default_enabled',  
			'lgre_adv_protect_default_slug',
			'lgre_adv_schema_migrated',
			'lgre_adv_login_cache_guard_version',

			
			'lgre_ip_blocklist_enabled',
			'lgre_ip_blocklist',

			
			'lgre_event_log',
			'lgre_last_recaptcha_issue',
			'lgre_login_protect_state_lock',
			'lgre_event_log_lock',

			
			'lgre_delete_data_on_uninstall',
		);

		
		$lgre_options = array_values(
			array_filter(
				array_map( 'lgre_uninstall_normalize_storage_key', $lgre_options )
			)
		);

		$lgre_network_options = array();

		
		$lgre_network_options = is_array( $lgre_network_options )
			? array_values( array_filter( array_map( 'lgre_uninstall_normalize_storage_key', $lgre_network_options ) ) )
			: array();

		if ( is_multisite() && function_exists( 'get_sites' ) && function_exists( 'switch_to_blog' ) ) {

			$number       = 200;
			$offset       = 0;
			$any_opted_in = false;

			while ( true ) {
				$sites = get_sites(
					array(
						'fields' => 'ids',
						'number' => $number,
						'offset' => $offset,
					)
				);

				if ( empty( $sites ) || ! is_array( $sites ) ) {
					break;
				}

				foreach ( $sites as $site_id ) {
					$site_id = (int) $site_id;
					if ( $site_id <= 0 ) {
						continue;
					}

					switch_to_blog( $site_id );
					lgre_uninstall_cleanup_litespeed_exclusions();
					lgre_uninstall_clear_runtime_state();

					$delete_flag = (string) get_option( 'lgre_delete_data_on_uninstall', '0' );

					if ( '1' !== $delete_flag ) {
						delete_option( 'lgre_delete_data_on_uninstall' );
						restore_current_blog();
						continue;
					}

					$any_opted_in = true;

					lgre_uninstall_delete_site_options( $lgre_options );
					lgre_uninstall_delete_site_transients();
					lgre_uninstall_delete_pending_event_options();

					restore_current_blog();
				}

				if ( count( $sites ) < $number ) {
					break;
				}

				$offset += $number;
			}

			if ( $any_opted_in ) {
				lgre_uninstall_delete_network_transients();
				lgre_uninstall_delete_user_meta();
				lgre_uninstall_delete_network_options( $lgre_network_options );
			}

			return;
		}

		lgre_uninstall_cleanup_litespeed_exclusions();
		lgre_uninstall_clear_runtime_state();
		$delete_flag = (string) get_option( 'lgre_delete_data_on_uninstall', '0' );

		if ( '1' !== $delete_flag ) {
			delete_option( 'lgre_delete_data_on_uninstall' );
			return;
		}

		lgre_uninstall_delete_site_options( $lgre_options );
		lgre_uninstall_delete_site_transients();
		lgre_uninstall_delete_pending_event_options();
		lgre_uninstall_delete_user_meta();
		lgre_uninstall_delete_network_options( $lgre_network_options );
	}
}

lgre_uninstall_plugin();
