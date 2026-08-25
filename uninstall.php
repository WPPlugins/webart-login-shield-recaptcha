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
		delete_option( 'lgre_adv_login_litespeed_managed_exclusions' );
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
			'lgre_adv_login_litespeed_managed_exclusions',

			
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
