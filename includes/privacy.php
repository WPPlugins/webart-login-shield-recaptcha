<?php
/**
 * Registers the WordPress personal data exporter, eraser, and privacy policy text.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_get_privacy_request_user_id' ) ) {
	/**
	 * Resolves the WordPress account for an email address from the privacy request.
	 *
	 * @param string $email_address Email address from the privacy request.
	 * @return int Account ID, or zero when no account matches.
	 */
	function lgre_get_privacy_request_user_id( $email_address ) {
		if ( ! is_email( $email_address ) ) {
			return 0;
		}

		$user = get_user_by( 'email', $email_address );
		return $user instanceof WP_User && 0 === strcasecmp( $user->user_email, $email_address ) ? (int) $user->ID : 0;
	}
}

if ( ! function_exists( 'lgre_privacy_event_belongs_to_user' ) ) {
	/**
	 * Matches events recorded with an authenticated account ID. Older events lack that proof.
	 *
	 * @param mixed $event   Stored or queued security event.
	 * @param int   $user_id Account ID resolved for the privacy request.
	 * @return bool Whether the event belongs to the account.
	 */
	function lgre_privacy_event_belongs_to_user( $event, $user_id ) {
		return $user_id > 0 && is_array( $event ) && 'login_success' === ( $event['type'] ?? '' ) && ( $event['verified_user_id'] ?? null ) === $user_id;
	}
}

if ( ! function_exists( 'lgre_privacy_format_timestamp' ) ) {
	/**
	 * Formats a stored security timestamp for the privacy export.
	 *
	 * @param int $timestamp Stored Unix timestamp.
	 * @return string Timestamp in the site's display format or an empty string.
	 */
	function lgre_privacy_format_timestamp( $timestamp ) {
		$timestamp = max( 0, (int) $timestamp );
		if ( 0 === $timestamp ) {
			return '';
		}

		return wp_date(
			get_option( 'date_format' ) . ' ' . get_option( 'time_format' ),
			$timestamp,
			wp_timezone()
		);
	}
}

if ( ! function_exists( 'lgre_build_privacy_event_export_item' ) ) {
	/**
	 * Builds a WordPress privacy export entry for one security event.
	 *
	 * @param array  $event    Stored event.
	 * @param string $item_key Unique key for the export item.
	 * @return array WordPress privacy export item.
	 */
	function lgre_build_privacy_event_export_item( array $event, $item_key ) {
		$data = array(
			array(
				'name'  => __( 'Event type', 'webart-login-shield-recaptcha' ),
				'value' => isset( $event['type'] ) ? sanitize_key( (string) $event['type'] ) : '',
			),
			array(
				'name'  => __( 'Login / email', 'webart-login-shield-recaptcha' ),
				'value' => isset( $event['username'] ) ? (string) $event['username'] : '',
			),
		);

		if ( ! empty( $event['ip'] ) ) {
			$data[] = array(
				'name'  => __( 'IP address', 'webart-login-shield-recaptcha' ),
				'value' => (string) $event['ip'],
			);
		}

		if ( ! empty( $event['source'] ) ) {
			$data[] = array(
				'name'  => __( 'Source', 'webart-login-shield-recaptcha' ),
				'value' => sanitize_key( (string) $event['source'] ),
			);
		}

		$event_time = lgre_privacy_format_timestamp( isset( $event['time'] ) ? $event['time'] : 0 );
		if ( '' !== $event_time ) {
			$data[] = array(
				'name'  => __( 'Event time', 'webart-login-shield-recaptcha' ),
				'value' => $event_time,
			);
		}

		return array(
			'group_id'    => 'webart-login-shield-security',
			'group_label' => __( 'Web-Art Login Shield security data', 'webart-login-shield-recaptcha' ),
			'item_id'     => 'event-' . hash( 'sha256', (string) $item_key . '|' . wp_json_encode( $event ) ),
			'data'        => $data,
		);
	}
}

if ( ! function_exists( 'lgre_register_privacy_exporter' ) ) {
	/**
	 * Registers the security data exporter with WordPress.
	 *
	 * @param array $exporters Exporters registered so far.
	 * @return array Updated exporter list.
	 */
	function lgre_register_privacy_exporter( $exporters ) {
		$exporters['webart-login-shield-recaptcha'] = array(
			'exporter_friendly_name' => __( 'Web-Art Login Shield security data', 'webart-login-shield-recaptcha' ),
			'callback'               => 'lgre_export_personal_data',
		);

		return $exporters;
	}
}
add_filter( 'wp_privacy_personal_data_exporters', 'lgre_register_privacy_exporter' );

if ( ! function_exists( 'lgre_export_personal_data' ) ) {
	/**
	 * Exports a page of security data associated with the requested account.
	 *
	 * @param string $email_address Email address from the privacy request.
	 * @param int    $page          Requested page, starting at one.
	 * @return array Export entries and whether pagination is complete.
	 */
	function lgre_export_personal_data( $email_address, $page = 1 ) {
		$page     = max( 1, (int) $page );
		$per_page = 50;
		$user_id  = lgre_get_privacy_request_user_id( $email_address );
		$items    = array();

		if ( $user_id <= 0 ) {
			return array(
				'data' => array(),
				'done' => true,
			);
		}

		$event_log = get_option( LGRE_OPTION_EVENT_LOG, array() );
		$event_log = is_array( $event_log ) ? $event_log : array();

		foreach ( $event_log as $index => $event ) {
			if ( ! lgre_privacy_event_belongs_to_user( $event, $user_id ) ) {
				continue;
			}

			$items[] = lgre_build_privacy_event_export_item( $event, 'stored-' . (string) $index );
		}

		if ( function_exists( 'lgre_get_pending_event_log_rows' ) ) {
			foreach ( lgre_get_pending_event_log_rows( 500 ) as $row ) {
				$event = isset( $row['option_value'] ) ? maybe_unserialize( $row['option_value'] ) : array();
				if ( ! lgre_privacy_event_belongs_to_user( $event, $user_id ) ) {
					continue;
				}

				$item_key = isset( $row['option_name'] ) ? (string) $row['option_name'] : wp_json_encode( $event );
				$items[]  = lgre_build_privacy_event_export_item( $event, 'pending-' . $item_key );
			}
		}

		$offset = ( $page - 1 ) * $per_page;
		$data   = array_slice( $items, $offset, $per_page );

		return array(
			'data' => $data,
			'done' => ( $offset + $per_page ) >= count( $items ),
		);
	}
}

if ( ! function_exists( 'lgre_register_privacy_eraser' ) ) {
	/**
	 * Registers the security data eraser with WordPress.
	 *
	 * @param array $erasers Erasers registered so far.
	 * @return array Updated eraser list.
	 */
	function lgre_register_privacy_eraser( $erasers ) {
		$erasers['webart-login-shield-recaptcha'] = array(
			'eraser_friendly_name' => __( 'Web-Art Login Shield security data', 'webart-login-shield-recaptcha' ),
			'callback'             => 'lgre_erase_personal_data',
		);

		return $erasers;
	}
}
add_filter( 'wp_privacy_personal_data_erasers', 'lgre_register_privacy_eraser' );

if ( ! function_exists( 'lgre_erase_personal_data' ) ) {
	/**
	 * Erases eligible security data associated with the requested account.
	 *
	 * @param string $email_address Email address from the privacy request.
	 * @param int    $page          Requested page, starting at one.
	 * @return array Removal status, messages, and pagination state.
	 */
	function lgre_erase_personal_data( $email_address, $page = 1 ) {
		$page    = max( 1, (int) $page );
		$user_id = lgre_get_privacy_request_user_id( $email_address );

		if ( $page > 1 || $user_id <= 0 ) {
			return array(
				'items_removed'  => false,
				'items_retained' => false,
				'messages'       => array(),
				'done'           => true,
			);
		}

		$items_removed  = false;
		$items_retained = false;
		$messages       = array();

		$event_lock_option = lgre_get_event_log_lock_option();
		$event_lock        = lgre_acquire_option_lock( $event_lock_option, 2.0, 15 );

		if ( false === $event_lock ) {
			$items_retained = true;
			$messages[]     = __( 'Security event data could not be updated because the event log was busy. Run the erasure request again.', 'webart-login-shield-recaptcha' );
		} else {
			try {
				$event_log = get_option( LGRE_OPTION_EVENT_LOG, array() );
				$event_log = is_array( $event_log ) ? $event_log : array();
				$filtered  = array();
				$changed   = false;

				foreach ( $event_log as $event ) {
					if ( lgre_privacy_event_belongs_to_user( $event, $user_id ) ) {
						$changed = true;
						continue;
					}

					$filtered[] = $event;
				}

				if ( $changed ) {
					if ( lgre_update_option_noautoload( LGRE_OPTION_EVENT_LOG, $filtered ) ) {
						$items_removed = true;
					} else {
						$items_retained = true;
						$messages[]     = __( 'Security event identifiers could not be erased. Run the erasure request again.', 'webart-login-shield-recaptcha' );
					}
				}

				if ( function_exists( 'lgre_get_pending_event_log_rows' ) ) {
					foreach ( lgre_get_pending_event_log_rows( 500 ) as $row ) {
						$event = isset( $row['option_value'] ) ? maybe_unserialize( $row['option_value'] ) : array();
						if ( ! lgre_privacy_event_belongs_to_user( $event, $user_id ) ) {
							continue;
						}

						if ( delete_option( (string) $row['option_name'] ) ) {
							$items_removed = true;
						} else {
							$items_retained = true;
							$messages[]     = __( 'A pending security event could not be erased. Run the erasure request again.', 'webart-login-shield-recaptcha' );
						}
					}
				}
			} finally {
				lgre_release_option_lock( $event_lock_option, $event_lock );
			}
		}

		return array(
			'items_removed'  => $items_removed,
			'items_retained' => $items_retained,
			'messages'       => $messages,
			'done'           => true,
		);
	}
}

if ( ! function_exists( 'lgre_add_privacy_policy_content' ) ) {
	/**
	 * Adds the plugin's security data disclosures to the WordPress privacy policy guide.
	 */
	function lgre_add_privacy_policy_content() {
		if ( ! is_admin() || ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}

		static $done = false;
		if ( $done ) {
			return;
		}
		$done = true;

		$privacy_url = esc_url( 'https://policies.google.com/privacy', array( 'https' ) );
		$terms_url   = esc_url( 'https://policies.google.com/terms', array( 'https' ) );

		$allowed_html = array(
			'a' => array(
				'href'   => array(),
				'target' => array(),
				'rel'    => array(),
			),
		);

		/* translators: 1: link to Google Privacy Policy, 2: link to Google Terms of Service. */
		$template = __(
			'This plugin can protect native WordPress login, registration and password reset request forms; Elementor Login widgets, classic Elementor Pro Forms and Elementor Atomic Forms; WooCommerce customer login, classic registration, password reset requests and supported product review submissions (including the optional Review your order form); and native WordPress comments using Google reCAPTCHA. When reCAPTCHA is enabled for a supported form, the Google reCAPTCHA script may load in the browser. For server-side verification, the plugin sends the reCAPTCHA response token and configured Secret Key to Google, along with the IP address of the visitor (remoteip), when available. The plugin verifies the hostname returned by Google against trusted WordPress site and network hostnames. Google may collect information about users (such as IP address) to provide and improve the service, fight abuse, and maintain security. The plugin stores security-related data locally, including IP addresses, failed-attempt and lockout timestamps, a username or email associated with an IP lockout (cleared after expiry during the next cleanup), and recent event log entries that may contain an IP address, username or email, source, event type, and timestamp. Inactive Login Protect entries become eligible for deletion after seven days and are removed during the next cleanup triggered by WordPress traffic or a Login Protect operation. Active lockouts remain until they expire. The security event log is limited to 30 entries and 30 days. WordPress privacy export and erasure tools include successful sign-in records linked to the authenticated account. Unverified records, including older entries without a verified account link, remain subject to automatic retention and administrator cleanup. If enabled in the plugin settings, local plugin data can also be removed when the plugin is uninstalled. For more information, please see the <a href="%1$s" target="_blank" rel="noreferrer noopener">Google Privacy Policy</a> and <a href="%2$s" target="_blank" rel="noreferrer noopener">Terms of Service</a>.',
			'webart-login-shield-recaptcha'
		);

		$content = sprintf( $template, $privacy_url, $terms_url );
		$content = wp_kses( $content, $allowed_html );

		wp_add_privacy_policy_content(
			esc_html__( 'Web-Art Login Shield with reCAPTCHA', 'webart-login-shield-recaptcha' ),
			wpautop( $content )
		);
	}
}

add_action( 'admin_init', 'lgre_add_privacy_policy_content' );
