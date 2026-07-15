<?php
/**
 * Privacy policy integration for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_get_privacy_identifiers' ) ) {
	/**
	 * Get login identifiers associated with an email address.
	 *
	 * @param string $email_address Email address.
	 * @return string[]
	 */
	function lgre_get_privacy_identifiers( $email_address ) {
		$email_address = sanitize_email( (string) $email_address );
		$identifiers   = array();

		if ( '' !== $email_address ) {
			$identifiers[] = strtolower( $email_address );
		}

		$user = '' !== $email_address ? get_user_by( 'email', $email_address ) : false;
		if ( $user instanceof WP_User ) {
			$identifiers[] = strtolower( (string) $user->user_login );
			$identifiers[] = strtolower( (string) $user->user_email );
		}

		return array_values( array_unique( array_filter( $identifiers ) ) );
	}
}

if ( ! function_exists( 'lgre_privacy_identifier_matches' ) ) {
	/**
	 * Check whether a stored username or email matches a privacy identifier.
	 *
	 * @param string   $value       Stored value.
	 * @param string[] $identifiers Identifiers.
	 * @return bool
	 */
	function lgre_privacy_identifier_matches( $value, array $identifiers ) {
		$value = strtolower( trim( (string) $value ) );

		return '' !== $value && in_array( $value, $identifiers, true );
	}
}

if ( ! function_exists( 'lgre_privacy_format_timestamp' ) ) {
	/**
	 * Format a Unix timestamp in the site timezone.
	 *
	 * @param int $timestamp Unix timestamp.
	 * @return string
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
	 * Build a privacy export item for a security event.
	 *
	 * @param array  $event    Event data.
	 * @param string $item_key Stable item key.
	 * @return array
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
	 * Register the personal data exporter.
	 *
	 * @param array $exporters Exporters.
	 * @return array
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
	 * Export security records that can be matched to a login or email address.
	 *
	 * @param string $email_address Email address.
	 * @param int    $page          Page number.
	 * @return array
	 */
	function lgre_export_personal_data( $email_address, $page = 1 ) {
		$page        = max( 1, (int) $page );
		$per_page    = 50;
		$identifiers = lgre_get_privacy_identifiers( $email_address );
		$items       = array();

		if ( empty( $identifiers ) ) {
			return array(
				'data' => array(),
				'done' => true,
			);
		}

		$state = function_exists( 'lgre_get_login_protect_state' ) ? lgre_get_login_protect_state() : array();
		$state = is_array( $state ) ? $state : array();

		foreach ( $state as $ip => $entry ) {
			if ( ! is_array( $entry ) || ! lgre_privacy_identifier_matches( isset( $entry['last_username'] ) ? $entry['last_username'] : '', $identifiers ) ) {
				continue;
			}

			$data = array(
				array(
					'name'  => __( 'IP address', 'webart-login-shield-recaptcha' ),
					'value' => (string) $ip,
				),
				array(
					'name'  => __( 'Last username', 'webart-login-shield-recaptcha' ),
					'value' => (string) $entry['last_username'],
				),
				array(
					'name'  => __( 'Failed attempts', 'webart-login-shield-recaptcha' ),
					'value' => isset( $entry['attempts'] ) ? (string) max( 0, (int) $entry['attempts'] ) : '0',
				),
			);

			$last_attempt = lgre_privacy_format_timestamp( isset( $entry['last_attempt'] ) ? $entry['last_attempt'] : 0 );
			if ( '' !== $last_attempt ) {
				$data[] = array(
					'name'  => __( 'Last failed attempt', 'webart-login-shield-recaptcha' ),
					'value' => $last_attempt,
				);
			}

			$lockout_until = lgre_privacy_format_timestamp( isset( $entry['lockout_until'] ) ? $entry['lockout_until'] : 0 );
			if ( '' !== $lockout_until ) {
				$data[] = array(
					'name'  => __( 'Lockout end', 'webart-login-shield-recaptcha' ),
					'value' => $lockout_until,
				);
			}

			$items[] = array(
				'group_id'    => 'webart-login-shield-security',
				'group_label' => __( 'Web-Art Login Shield security data', 'webart-login-shield-recaptcha' ),
				'item_id'     => 'login-protect-' . hash( 'sha256', (string) $ip . '|' . (string) $entry['last_username'] ),
				'data'        => $data,
			);
		}

		$event_log = get_option( LGRE_OPTION_EVENT_LOG, array() );
		$event_log = is_array( $event_log ) ? $event_log : array();

		foreach ( $event_log as $index => $event ) {
			if ( ! is_array( $event ) || ! lgre_privacy_identifier_matches( isset( $event['username'] ) ? $event['username'] : '', $identifiers ) ) {
				continue;
			}

			$items[] = lgre_build_privacy_event_export_item( $event, 'stored-' . (string) $index );
		}

		if ( function_exists( 'lgre_get_pending_event_log_rows' ) ) {
			foreach ( lgre_get_pending_event_log_rows( 500 ) as $row ) {
				$event = isset( $row['option_value'] ) ? maybe_unserialize( $row['option_value'] ) : array();
				if ( ! is_array( $event ) || ! lgre_privacy_identifier_matches( isset( $event['username'] ) ? $event['username'] : '', $identifiers ) ) {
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
	 * Register the personal data eraser.
	 *
	 * @param array $erasers Erasers.
	 * @return array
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
	 * Erase login identifiers linked to an email address without disabling active protection.
	 *
	 * @param string $email_address Email address.
	 * @param int    $page          Page number.
	 * @return array
	 */
	function lgre_erase_personal_data( $email_address, $page = 1 ) {
		$page        = max( 1, (int) $page );
		$identifiers = lgre_get_privacy_identifiers( $email_address );

		if ( $page > 1 || empty( $identifiers ) ) {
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

		$state_lock_option = lgre_get_login_protect_lock_option();
		$state_lock        = lgre_acquire_option_lock( $state_lock_option, 2.0, 30 );

		if ( false === $state_lock ) {
			$items_retained = true;
			$messages[]     = __( 'Login Protect data could not be updated because the security state was busy. Run the erasure request again.', 'webart-login-shield-recaptcha' );
		} else {
			try {
				$state   = lgre_get_login_protect_state();
				$changed = false;

				foreach ( $state as $ip => $entry ) {
					if ( ! is_array( $entry ) || ! lgre_privacy_identifier_matches( isset( $entry['last_username'] ) ? $entry['last_username'] : '', $identifiers ) ) {
						continue;
					}

					$entry['last_username'] = '';
					$state[ $ip ]            = $entry;
					$changed                 = true;
				}

				if ( $changed ) {
					if ( lgre_update_option_noautoload( LGRE_OPTION_LOGIN_PROTECT_STATE, $state ) ) {
						$items_removed = true;
					} else {
						$items_retained = true;
						$messages[]     = __( 'Login Protect identifiers could not be erased. Run the erasure request again.', 'webart-login-shield-recaptcha' );
					}
				}
			} finally {
				lgre_release_option_lock( $state_lock_option, $state_lock );
			}
		}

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
					if ( is_array( $event ) && lgre_privacy_identifier_matches( isset( $event['username'] ) ? $event['username'] : '', $identifiers ) ) {
						$changed = true;
						continue;
					}

					$filtered[] = $event;
				}

				if ( $changed ) {
					if ( lgre_update_option_noautoload( LGRE_OPTION_EVENT_LOG, lgre_prune_event_log( $filtered ) ) ) {
						$items_removed = true;
					} else {
						$items_retained = true;
						$messages[]     = __( 'Security event identifiers could not be erased. Run the erasure request again.', 'webart-login-shield-recaptcha' );
					}
				}

				if ( function_exists( 'lgre_get_pending_event_log_rows' ) ) {
					foreach ( lgre_get_pending_event_log_rows( 500 ) as $row ) {
						$event = isset( $row['option_value'] ) ? maybe_unserialize( $row['option_value'] ) : array();
						if ( ! is_array( $event ) || ! lgre_privacy_identifier_matches( isset( $event['username'] ) ? $event['username'] : '', $identifiers ) ) {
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
	 * Add privacy policy content to the site privacy policy guide.
	 *
	 * @return void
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
			'This plugin can protect login forms using Google reCAPTCHA. When reCAPTCHA is active, a challenge response token (g-recaptcha-response) is sent to Google for validation together with your Secret Key, and your server also sends the visitor IP address (remoteip) when available. The plugin verifies the hostname returned by Google against trusted WordPress site and network hostnames. Google may collect information about users (such as IP address) to provide and improve the service, fight abuse, and maintain security. The plugin stores security-related data locally, including IP addresses, failed-attempt and lockout timestamps, a username or email associated with an IP lockout (cleared after expiry during the next cleanup), and recent event log entries that may contain an IP address, username or email, source, event type, and timestamp. Inactive Login Protect entries become eligible for deletion after seven days and are removed during the next cleanup triggered by WordPress traffic or a Login Protect operation. Active lockouts remain until they expire. The security event log is limited to 30 entries and 30 days. WordPress privacy export and erasure tools include records that can be matched to the requested email address or account login. IP-only records that cannot be reliably linked to that identifier remain subject to automatic retention and administrator cleanup. If enabled in the plugin settings, local plugin data can also be removed when the plugin is uninstalled. For more information, please see the <a href="%1$s" target="_blank" rel="noreferrer noopener">Google Privacy Policy</a> and <a href="%2$s" target="_blank" rel="noreferrer noopener">Terms of Service</a>.',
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
