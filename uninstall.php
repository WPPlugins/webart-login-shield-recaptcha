<?php
/**
 * Removes Login Shield data during WordPress uninstall when deletion is enabled.
 *
 * WordPress loads this file independently, so option names are kept local.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_uninstall_normalize_storage_key' ) ) {
	/**
	 * Normalizes an uninstall storage identifier before composing a database key.
	 *
	 * @param mixed $key Storage identifier to validate.
	 * @return string Normalized identifier or an empty string.
	 */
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

if ( ! function_exists( 'lgre_uninstall_clear_runtime_state' ) ) {
	/**
	 * Clears the plugin's scheduled and temporary state during uninstall.
	 */
	function lgre_uninstall_clear_runtime_state() {
		wp_clear_scheduled_hook( 'lgre_cleanup_security_state' );
		delete_option( 'lgre_login_protect_state_lock' );
		delete_option( 'lgre_event_log_lock' );
		delete_option( 'lgre_adv_login_litespeed_managed_exclusions' );
	}
}

if ( ! function_exists( 'lgre_uninstall_delete_site_options' ) ) {
	/**
	 * Deletes the plugin options named in the current site's uninstall inventory.
	 *
	 * @param array $option_names Plugin option names to remove.
	 */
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

if ( ! function_exists( 'lgre_uninstall_delete_pending_event_options' ) ) {
	/**
	 * Removes pending security log entries from the current site.
	 */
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

if ( ! function_exists( 'lgre_uninstall_delete_site_transients' ) ) {
	/**
	 * Removes the plugin's site-level transient records.
	 */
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

if ( ! function_exists( 'lgre_uninstall_delete_network_transients' ) ) {
	/**
	 * Removes the plugin's network-level transient records.
	 */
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

// The conflict notice meta key does not use the lgre_admin_ prefix.
if ( ! function_exists( 'lgre_uninstall_delete_user_meta' ) ) {
	/**
	 * Removes plugin-owned user metadata according to the uninstall settings.
	 */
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

if ( ! function_exists( 'lgre_uninstall_plugin' ) ) {
	/**
	 * Runs the cleanup allowed by the saved deletion setting.
	 */
	function lgre_uninstall_plugin() {

		$lgre_options = array(
			'lgre_autoload_fix_done',
			'lgre_utc_timestamps_migrated',

			'lgre_recaptcha_site_key',
			'lgre_recaptcha_secret_key',
			'lgre_recaptcha_enabled',
			'lgre_recaptcha_type',
			'lgre_recaptcha_settings',
			'lgre_recaptcha_config_type',

			'lgre_recaptcha_verified',
			'lgre_recaptcha_verified_fingerprint',

			'lgre_recaptcha_v3_site_key',
			'lgre_recaptcha_v3_secret_key',
			'lgre_recaptcha_v3_verified',
			'lgre_recaptcha_v3_verified_fingerprint',
			'lgre_recaptcha_v3_score_threshold',

			'lgre_wp_registration_recaptcha_enabled',
			'lgre_wp_registration_align',
			'lgre_wp_comments_recaptcha_enabled',
			'lgre_wp_comments_align',
			'lgre_wc_reviews_recaptcha_enabled',
			'lgre_wc_reviews_align',
			'lgre_wc_registration_recaptcha_enabled',
			'lgre_wc_registration_align',
			'lgre_wc_login_recaptcha_enabled',
			'lgre_wc_login_align',
			'lgre_wc_password_reset_recaptcha_enabled',
			'lgre_wc_password_reset_align',
			'lgre_wc_logout_redirect_url',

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
	}
}

lgre_uninstall_plugin();
