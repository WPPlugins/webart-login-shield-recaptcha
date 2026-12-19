<?php
/**
 * Registers WordPress settings and validates stored configuration.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'LGRE_OPTION_PROTECT_REST' ) ) {
	define( 'LGRE_OPTION_PROTECT_REST', 'lgre_protect_rest' );
}

if ( ! defined( 'LGRE_OPTION_PROTECT_XMLRPC' ) ) {
	define( 'LGRE_OPTION_PROTECT_XMLRPC', 'lgre_protect_xmlrpc' );
}

if ( ! defined( 'LGRE_OPTION_IP_BLOCKLIST_ENABLED' ) ) {
	define( 'LGRE_OPTION_IP_BLOCKLIST_ENABLED', 'lgre_ip_blocklist_enabled' );
}

if ( ! defined( 'LGRE_OPTION_IP_BLOCKLIST' ) ) {
	define( 'LGRE_OPTION_IP_BLOCKLIST', 'lgre_ip_blocklist' );
}

if ( ! function_exists( 'lgre_form_integration_is_available' ) ) {
	/**
	 * Checks whether the WordPress or WooCommerce feature needed by a form is available.
	 *
	 * @param string $option_name Option identifying the form integration.
	 * @return bool Whether the integration can be configured.
	 */
	function lgre_form_integration_is_available( $option_name ) {
		if ( 'lgre_wp_registration_recaptcha_enabled' === $option_name ) {
			return ! is_multisite() && (bool) get_option( 'users_can_register' );
		}

		if ( 'lgre_wc_reviews_recaptcha_enabled' === $option_name ) {
			return function_exists( 'wc_reviews_enabled' )
				&& wc_reviews_enabled()
				&& post_type_supports( 'product', 'comments' );
		}

		if ( 'lgre_wp_comments_recaptcha_enabled' === $option_name ) {
			$commentable_post_types = array();
			foreach ( get_post_types( array( 'public' => true ), 'names' ) as $post_type ) {
				if ( 'product' !== $post_type && post_type_supports( $post_type, 'comments' ) ) {
					$commentable_post_types[] = $post_type;
				}
			}

			if ( empty( $commentable_post_types ) ) {
				return false;
			}

			foreach ( $commentable_post_types as $post_type ) {
				if ( 'open' === get_default_comment_status( $post_type ) ) {
					return true;
				}
			}

			// Existing posts can accept comments even when new posts default to closed.
			$open_posts = get_posts(
				array(
					'post_type'              => $commentable_post_types,
					'post_status'            => array( 'publish', 'private' ),
					'comment_status'         => 'open',
					'posts_per_page'         => 1,
					'fields'                 => 'ids',
					'orderby'                => 'none',
					'no_found_rows'          => true,
					'ignore_sticky_posts'    => true,
					'update_post_meta_cache' => false,
					'update_post_term_cache' => false,
				)
			);

			return ! empty( $open_posts );
		}

		if ( in_array( $option_name, array( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED ), true ) ) {
			return function_exists( 'is_plugin_active' )
				&& is_plugin_active( 'elementor/elementor.php' )
				&& is_plugin_active( 'elementor-pro/elementor-pro.php' );
		}

		if ( in_array( $option_name, array( 'lgre_wc_registration_recaptcha_enabled', 'lgre_wc_login_recaptcha_enabled', 'lgre_wc_password_reset_recaptcha_enabled' ), true ) ) {
			return function_exists( 'is_plugin_active' ) && is_plugin_active( 'woocommerce/woocommerce.php' );
		}

		return true;
	}
}

/**
 * Registers plugin settings and sanitizers with the WordPress Settings API.
 */
function lgre_register_settings() {

	$normalize_checkbox = static function ( $value ) {
		$v = is_string( $value ) ? strtolower( trim( $value ) ) : (string) $value;
		return in_array( $v, array( '1', 'on', 'true', 'yes' ), true ) ? '1' : '0';
	};

	$get_existing_10 = static function ( $option, $fallback = '0' ) {
		$existing = lgre_get_recaptcha_option( $option, $fallback );
		return ( '1' === (string) $existing ) ? '1' : '0';
	};

	$get_existing_string = static function ( $option, $fallback = '' ) {
		$existing = lgre_get_recaptcha_option( $option, $fallback );
		return is_string( $existing ) ? $existing : (string) $fallback;
	};

	// Bound stored keys and multiline whitelists to limit option payload size.
	$max_key_len       = 200;
	$max_whitelist_len = 65535;

	$limit_string = static function ( $value, $max_len ) {
		$value   = is_string( $value ) ? $value : '';
		$max_len = (int) $max_len;

		if ( $max_len < 1 ) {
			return '';
		}

		if ( strlen( $value ) > $max_len ) {
			return substr( $value, 0, $max_len );
		}

		return $value;
	};

	$normalize_textarea_eol = static function ( $value ) {
		$value = is_string( $value ) ? $value : '';

		$value = str_replace( array( "\r\n", "\r" ), "\n", $value );
		return $value;
	};

	// Read settings POST data only after verifying the settings-group nonce.
	$posted   = array();
	$nonce_ok = false;
	$opt_page = '';

	if ( isset( $_POST['option_page'] ) && is_string( $_POST['option_page'] ) ) {
		$opt_page = sanitize_key( wp_unslash( $_POST['option_page'] ) );
	}

	if ( 'lgre_recaptcha_group' === $opt_page ) {
		$nonce = isset( $_POST['_wpnonce'] ) && is_string( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
		if ( '' !== $nonce && wp_verify_nonce( $nonce, 'lgre_recaptcha_group-options' ) ) {
			$nonce_ok = true;

			$posted = wp_unslash( $_POST );
		}
	}

	$has_posted = static function ( $key ) use ( $nonce_ok, $posted ) {
		if ( ! $nonce_ok ) {
			return false;
		}
		return array_key_exists( (string) $key, $posted );
	};

	$get_posted_string = static function ( $key ) use ( $has_posted, $posted ) {
		if ( ! $has_posted( $key ) ) {
			return '';
		}

		$raw = isset( $posted[ (string) $key ] ) ? $posted[ (string) $key ] : '';
		$raw = is_string( $raw ) ? $raw : '';
		return sanitize_text_field( $raw );
	};

	$get_posted_checkbox_10 = static function ( $key ) use ( $normalize_checkbox, $has_posted, $posted ) {
		if ( ! $has_posted( $key ) ) {
			return '0';
		}

		$raw = isset( $posted[ (string) $key ] ) ? $posted[ (string) $key ] : '';
		$raw = is_string( $raw ) ? $raw : '';
		return $normalize_checkbox( $raw );
	};

	$compute_fp = static function ( $site_key, $secret_key ) {
		if ( function_exists( 'lgre_recaptcha_compute_fingerprint' ) ) {
			return lgre_recaptcha_compute_fingerprint( $site_key, $secret_key );
		}

		$site_key   = is_string( $site_key ) ? trim( $site_key ) : '';
		$secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';
		return hash( 'sha256', $site_key . '|' . $secret_key );
	};

	$normalize_recaptcha_type = static function ( $value ) {
		if ( function_exists( 'lgre_normalize_recaptcha_type' ) ) {
			return lgre_normalize_recaptcha_type( $value );
		}

		$value = is_string( $value ) ? sanitize_key( $value ) : '';
		return ( defined( 'LGRE_RECAPTCHA_TYPE_V3' ) && LGRE_RECAPTCHA_TYPE_V3 === $value ) ? LGRE_RECAPTCHA_TYPE_V3 : 'v2_checkbox';
	};

	$normalize_v3_score_threshold = static function ( $value ) {
		if ( function_exists( 'lgre_normalize_recaptcha_v3_score_threshold' ) ) {
			return lgre_normalize_recaptcha_v3_score_threshold( $value );
		}

		if ( is_string( $value ) ) {
			$value = str_replace( ',', '.', trim( $value ) );
		}

		if ( ! is_numeric( $value ) ) {
			$value = defined( 'LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD' ) ? LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD : '0.5';
		}

		$value = (float) $value;

		if ( $value < 0 ) {
			$value = 0;
		} elseif ( $value > 1 ) {
			$value = 1;
		}

		return rtrim( rtrim( number_format( $value, 2, '.', '' ), '0' ), '.' );
	};

	$is_recaptcha_v2_enable_allowed = static function () use ( $get_posted_string, $compute_fp, $has_posted ) {

		$verified = ( '1' === (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' ) );
		if ( ! $verified ) {
			return false;
		}

		if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ) {
			return true;
		}

		$stored_fp = (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, '' );
		if ( '' === $stored_fp ) {
			return false;
		}

		$has_post_site   = $has_posted( LGRE_OPTION_SITE_KEY );
		$has_post_secret = $has_posted( LGRE_OPTION_SECRET_KEY );

		if ( $has_post_site && $has_post_secret ) {
			$posted_site   = $get_posted_string( LGRE_OPTION_SITE_KEY );
			$posted_secret = $get_posted_string( LGRE_OPTION_SECRET_KEY );

			$current_fp = $compute_fp( $posted_site, $posted_secret );
			return hash_equals( $stored_fp, $current_fp );
		}

		$site_key   = (string) lgre_get_recaptcha_option( LGRE_OPTION_SITE_KEY, '' );
		$secret_key = (string) lgre_get_recaptcha_option( LGRE_OPTION_SECRET_KEY, '' );

		$current_fp = $compute_fp( $site_key, $secret_key );
		return hash_equals( $stored_fp, $current_fp );
	};

	$preserve_active_v3_keys = false;
	if (
		( $has_posted( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY ) || $has_posted( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY ) )
		&& '1' === $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED )
		&& LGRE_RECAPTCHA_TYPE_V3 === lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_TYPE )
		&& '1' === $get_existing_10( LGRE_OPTION_RECAPTCHA_V3_VERIFIED )
	) {
		$active_site_key    = $get_existing_string( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY );
		$active_secret_key  = $get_existing_string( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY );
		$active_fingerprint = $get_existing_string( LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT );

		$preserve_active_v3_keys = '' !== $active_site_key && '' !== $active_secret_key
			&& hash_equals( $active_fingerprint, $compute_fp( $active_site_key, $active_secret_key ) )
			&& (
				( $has_posted( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY ) && $active_site_key !== $get_posted_string( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY ) )
				|| ( $has_posted( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY ) && $active_secret_key !== $get_posted_string( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY ) )
			);
	}

	if ( $preserve_active_v3_keys ) {
		add_settings_error(
			'lgre_recaptcha_v3_rotation',
			'lgre_recaptcha_v3_rotation_requires_verification',
			__( 'The current reCAPTCHA v3 keys remain active. Enter the new keys and click Verify reCAPTCHA v3 to replace them.', 'webart-login-shield-recaptcha' ),
			'warning'
		);
	}

	$is_recaptcha_v3_enable_allowed = static function () use ( $get_posted_string, $compute_fp, $has_posted, $preserve_active_v3_keys ) {

		if ( ! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) || ! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT' ) ) {
			return false;
		}

		$verified = ( '1' === (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, '0' ) );
		if ( ! $verified ) {
			return false;
		}

		$stored_fp = (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT, '' );
		if ( '' === $stored_fp ) {
			return false;
		}

		$has_post_site   = defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) && $has_posted( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY );
		$has_post_secret = defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) && $has_posted( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY );

		if ( $has_post_site && $has_post_secret && ! $preserve_active_v3_keys ) {
			$posted_site   = $get_posted_string( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY );
			$posted_secret = $get_posted_string( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY );

			$current_fp = $compute_fp( $posted_site, $posted_secret );
			return hash_equals( $stored_fp, $current_fp );
		}

		$site_key   = defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) ? (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY, '' ) : '';
		$secret_key = defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) ? (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY, '' ) : '';

		$current_fp = $compute_fp( $site_key, $secret_key );
		return hash_equals( $stored_fp, $current_fp );
	};

	$get_effective_recaptcha_type = static function () use ( $get_posted_string, $has_posted, $is_recaptcha_v2_enable_allowed, $is_recaptcha_v3_enable_allowed, $normalize_recaptcha_type ) {
		$existing  = function_exists( 'lgre_get_recaptcha_type' ) ? lgre_get_recaptcha_type() : ( defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox' );
		$requested = $existing;

		if ( defined( 'LGRE_OPTION_RECAPTCHA_TYPE' ) && $has_posted( LGRE_OPTION_RECAPTCHA_TYPE ) ) {
			$requested = $normalize_recaptcha_type( $get_posted_string( LGRE_OPTION_RECAPTCHA_TYPE ) );
		} elseif ( defined( 'LGRE_OPTION_RECAPTCHA_CONFIG_TYPE' ) && $has_posted( LGRE_OPTION_RECAPTCHA_CONFIG_TYPE ) ) {
			$requested = $normalize_recaptcha_type( $get_posted_string( LGRE_OPTION_RECAPTCHA_CONFIG_TYPE ) );
		}

		if ( defined( 'LGRE_RECAPTCHA_TYPE_V3' ) && LGRE_RECAPTCHA_TYPE_V3 === $requested && ! $is_recaptcha_v3_enable_allowed() ) {
			return $existing;
		}

		if ( defined( 'LGRE_RECAPTCHA_TYPE_V2' ) && LGRE_RECAPTCHA_TYPE_V2 === $requested && ! $is_recaptcha_v2_enable_allowed() ) {
			return $existing;
		}

		return $requested;
	};

	$is_recaptcha_enable_allowed = static function () use ( $get_effective_recaptcha_type, $is_recaptcha_v2_enable_allowed, $is_recaptcha_v3_enable_allowed ) {
		$type = $get_effective_recaptcha_type();

		if ( defined( 'LGRE_RECAPTCHA_TYPE_V3' ) && LGRE_RECAPTCHA_TYPE_V3 === $type ) {
			return $is_recaptcha_v3_enable_allowed();
		}

		return $is_recaptcha_v2_enable_allowed();
	};

	$should_preserve_recaptcha_enabled_on_pending_type_switch = static function () use ( $get_posted_string, $get_existing_10, $has_posted, $is_recaptcha_v2_enable_allowed, $is_recaptcha_v3_enable_allowed, $normalize_recaptcha_type ) {
		if ( ! defined( 'LGRE_OPTION_RECAPTCHA_CONFIG_TYPE' ) || ! $has_posted( LGRE_OPTION_RECAPTCHA_CONFIG_TYPE ) ) {
			return false;
		}

		if ( '1' !== $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' ) ) {
			return false;
		}

		$existing  = function_exists( 'lgre_get_recaptcha_type' ) ? lgre_get_recaptcha_type() : ( defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox' );
		$requested = $normalize_recaptcha_type( $get_posted_string( LGRE_OPTION_RECAPTCHA_CONFIG_TYPE ) );

		if ( $requested === $existing ) {
			return false;
		}

		$requested_allowed = ( defined( 'LGRE_RECAPTCHA_TYPE_V3' ) && LGRE_RECAPTCHA_TYPE_V3 === $requested )
			? $is_recaptcha_v3_enable_allowed()
			: $is_recaptcha_v2_enable_allowed();

		if ( $requested_allowed ) {
			return false;
		}

		return ( defined( 'LGRE_RECAPTCHA_TYPE_V3' ) && LGRE_RECAPTCHA_TYPE_V3 === $existing )
			? $is_recaptcha_v3_enable_allowed()
			: $is_recaptcha_v2_enable_allowed();
	};

	$preserve_area_while_verification_pending = static function ( $value ) use ( $get_posted_checkbox_10, $is_recaptcha_enable_allowed ) {
		return is_scalar( $value ) && '1' === (string) $value
			&& '1' === $get_posted_checkbox_10( LGRE_OPTION_RECAPTCHA_ENABLED )
			&& ! $is_recaptcha_enable_allowed();
	};

	$is_recaptcha_being_disabled = static function () use ( $has_posted, $get_posted_checkbox_10 ) {
		return $has_posted( LGRE_OPTION_RECAPTCHA_ENABLED ) && '0' === $get_posted_checkbox_10( LGRE_OPTION_RECAPTCHA_ENABLED );
	};

	$is_recaptcha_being_enabled = static function () use ( $get_posted_checkbox_10, $is_recaptcha_enable_allowed ) {
		return '1' === $get_posted_checkbox_10( LGRE_OPTION_RECAPTCHA_ENABLED ) && $is_recaptcha_enable_allowed();
	};

	$sanitize_ip_list_with_notes = static function ( $value ) use ( $normalize_textarea_eol, $limit_string, $max_whitelist_len ) {
		$value = is_string( $value ) ? wp_unslash( $value ) : '';
		$value = sanitize_textarea_field( $value );
		$value = $normalize_textarea_eol( $value );

		$value = $limit_string( $value, $max_whitelist_len );

		$lines       = explode( "\n", $value );
		$max_lines   = 500;
		$max_linelen = 200;

		$out  = array();
		$seen = array();

		foreach ( $lines as $line ) {
			$line = trim( $line );
			if ( '' === $line ) {
				continue;
			}

			if ( strlen( $line ) > $max_linelen ) {
				$line = substr( $line, 0, $max_linelen );
				$line = rtrim( $line );
			}

			$ip_part     = $line;
			$reason_part = '';

			if ( false !== strpos( $line, '|' ) ) {
				$parts       = explode( '|', $line, 2 );
				$ip_part     = isset( $parts[0] ) ? trim( (string) $parts[0] ) : '';
				$reason_part = isset( $parts[1] ) ? trim( (string) $parts[1] ) : '';
			}

			$ip_part = sanitize_text_field( $ip_part );
			$ip_part = trim( (string) $ip_part );
			if ( '' === $ip_part || strlen( $ip_part ) > 45 || false === filter_var( $ip_part, FILTER_VALIDATE_IP ) ) {
				continue;
			}

			if ( isset( $seen[ $ip_part ] ) ) {
				continue;
			}
			$seen[ $ip_part ] = true;

			if ( '' !== $reason_part ) {

				$reason_part = sanitize_text_field( $reason_part );
				$reason_part = trim( $reason_part );

				if ( '' !== $reason_part ) {
					$line = $ip_part . ' | ' . $reason_part;
				} else {
					$line = $ip_part;
				}
			} else {
				$line = $ip_part;
			}

			if ( strlen( $line ) > $max_linelen ) {
				$line = substr( $line, 0, $max_linelen );
				$line = rtrim( $line );
			}

			$out[] = $line;

			if ( count( $out ) >= $max_lines ) {
				break;
			}
		}

		$value = implode( "\n", $out );
		$value = trim( $value );

		return $value;
	};

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_RECAPTCHA_SETTINGS,
		array(
			'type'              => 'array',
			'sanitize_callback' => static function ( $value ) use ( $nonce_ok, $has_posted, $get_posted_string, $get_posted_checkbox_10, $limit_string, $max_key_len, $normalize_recaptcha_type, $normalize_v3_score_threshold, $get_effective_recaptcha_type, $preserve_active_v3_keys, $is_recaptcha_enable_allowed, $should_preserve_recaptcha_enabled_on_pending_type_switch ) {
				if ( wp_doing_ajax() || ! $nonce_ok || ! current_user_can( 'manage_options' ) ) {
					return is_array( $value ) ? $value : lgre_get_recaptcha_settings();
				}

				$settings = lgre_get_recaptcha_settings();
				$settings[ LGRE_OPTION_RECAPTCHA_TYPE ] = $get_effective_recaptcha_type();
				if ( $has_posted( LGRE_OPTION_RECAPTCHA_CONFIG_TYPE ) ) {
					$settings[ LGRE_OPTION_RECAPTCHA_CONFIG_TYPE ] = $normalize_recaptcha_type( $get_posted_string( LGRE_OPTION_RECAPTCHA_CONFIG_TYPE ) );
				}
				if ( $has_posted( LGRE_OPTION_RECAPTCHA_ENABLED ) ) {
					$enable = '1' === $get_posted_checkbox_10( LGRE_OPTION_RECAPTCHA_ENABLED )
						? $is_recaptcha_enable_allowed()
						: $should_preserve_recaptcha_enabled_on_pending_type_switch();
					$settings[ LGRE_OPTION_RECAPTCHA_ENABLED ] = $enable ? '1' : '0';
				}

				$editable_keys = array( LGRE_OPTION_SITE_KEY, LGRE_OPTION_SECRET_KEY );
				if ( ! $preserve_active_v3_keys ) {
					$editable_keys[] = LGRE_OPTION_RECAPTCHA_V3_SITE_KEY;
					$editable_keys[] = LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY;
				}
				foreach ( $editable_keys as $key ) {
					if ( $has_posted( $key ) ) {
						$settings[ $key ] = $limit_string( $get_posted_string( $key ), $max_key_len );
					}
				}
				if ( $has_posted( LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD ) ) {
					$score = $get_posted_string( LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD );
					$settings[ LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD ] = $normalize_v3_score_threshold( $score );
				}

				return $settings;
			},
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox, $get_existing_10, $has_posted, $preserve_area_while_verification_pending, $is_recaptcha_being_disabled, $is_recaptcha_being_enabled ) {

				if ( ! lgre_form_integration_is_available( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED ) ) {
					return $get_existing_10( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' );
				}

				if ( $is_recaptcha_being_disabled() ) {
					return $get_existing_10( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' );
				}

				$recaptcha_enabled = $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
				if ( '1' !== $recaptcha_enabled && ! $is_recaptcha_being_enabled() ) {
					return $has_posted( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED ) && $preserve_area_while_verification_pending( $value )
						? $get_existing_10( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' )
						: '0';
				}

				if ( ! $has_posted( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED ) ) {
					return $get_existing_10( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' );
				}

				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox, $get_existing_10, $has_posted, $preserve_area_while_verification_pending, $is_recaptcha_being_disabled, $is_recaptcha_being_enabled ) {

				if ( ! lgre_form_integration_is_available( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED ) ) {
					return $get_existing_10( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' );
				}

				if ( $is_recaptcha_being_disabled() ) {
					return $get_existing_10( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' );
				}

				$recaptcha_enabled = $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
				if ( '1' !== $recaptcha_enabled && ! $is_recaptcha_being_enabled() ) {
					return $has_posted( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED ) && $preserve_area_while_verification_pending( $value )
						? $get_existing_10( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' )
						: '0';
				}

				if ( ! $has_posted( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED ) ) {
					return $get_existing_10( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' );
				}

				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGOUT_REDIRECT,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGOUT_REDIRECT ) ) {
					$existing = get_option( LGRE_OPTION_LOGOUT_REDIRECT, '' );
					return is_string( $existing ) ? $existing : '';
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				return esc_url_raw( $value );
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		'lgre_elementor_login_align',
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) {
				$allowed = array( 'left', 'center', 'right' );
				$value   = is_string( $value ) ? sanitize_key( $value ) : 'left';
				return in_array( $value, $allowed, true ) ? $value : 'left';
			},
			'default'           => 'left',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		'lgre_elementor_forms_align',
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) {
				$allowed = array( 'left', 'center', 'right' );
				$value   = is_string( $value ) ? sanitize_key( $value ) : 'left';
				return in_array( $value, $allowed, true ) ? $value : 'left';
			},
			'default'           => 'left',
		)
	);

	$can_enable_new_form_recaptcha = static function () use ( $has_posted, $get_posted_checkbox_10, $get_existing_10, $is_recaptcha_enable_allowed, $should_preserve_recaptcha_enabled_on_pending_type_switch ) {
		if ( ! $has_posted( LGRE_OPTION_RECAPTCHA_ENABLED ) ) {
			return '1' === $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
		}

		if ( '1' === $get_posted_checkbox_10( LGRE_OPTION_RECAPTCHA_ENABLED ) ) {
			return $is_recaptcha_enable_allowed();
		}

		return $should_preserve_recaptcha_enabled_on_pending_type_switch();
	};

	$new_recaptcha_checkbox_options = array(
		'lgre_wp_registration_recaptcha_enabled',
		'lgre_wp_comments_recaptcha_enabled',
		'lgre_wc_reviews_recaptcha_enabled',
		'lgre_wc_registration_recaptcha_enabled',
		'lgre_wc_login_recaptcha_enabled',
		'lgre_wc_password_reset_recaptcha_enabled',
	);

	foreach ( $new_recaptcha_checkbox_options as $option_name ) {
		register_setting(
			'lgre_recaptcha_group',
			$option_name,
			array(
				'type'              => 'string',
				'sanitize_callback' => static function ( $value ) use ( $option_name, $get_existing_10, $has_posted, $normalize_checkbox, $can_enable_new_form_recaptcha, $preserve_area_while_verification_pending, $is_recaptcha_being_disabled ) {
					if ( ! lgre_form_integration_is_available( $option_name ) ) {
						return $get_existing_10( $option_name, '0' );
					}

					if ( ! $has_posted( $option_name ) || $is_recaptcha_being_disabled() ) {
						return $get_existing_10( $option_name, '0' );
					}

					if ( ! $can_enable_new_form_recaptcha() ) {
						return $preserve_area_while_verification_pending( $value ) ? $get_existing_10( $option_name, '0' ) : '0';
					}

					return is_scalar( $value ) ? $normalize_checkbox( $value ) : '0';
				},
				'default'           => '0',
			)
		);
	}

	$new_recaptcha_alignment_options = array(
		'lgre_wp_registration_align',
		'lgre_wp_comments_align',
		'lgre_wc_reviews_align',
		'lgre_wc_registration_align',
		'lgre_wc_login_align',
		'lgre_wc_password_reset_align',
	);

	foreach ( $new_recaptcha_alignment_options as $option_name ) {
		register_setting(
			'lgre_recaptcha_group',
			$option_name,
			array(
				'type'              => 'string',
				'sanitize_callback' => static function ( $value ) use ( $option_name, $has_posted ) {
					if ( ! $has_posted( $option_name ) ) {
						$value = get_option( $option_name, 'left' );
					} else {
						$value = is_string( $value ) ? wp_unslash( $value ) : '';
					}

					$value = is_string( $value ) ? sanitize_key( $value ) : '';
					return in_array( $value, array( 'left', 'center', 'right' ), true ) ? $value : 'left';
				},
				'default'           => 'left',
			)
		);
	}

	register_setting(
		'lgre_recaptcha_group',
		'lgre_wc_logout_redirect_url',
		array(
			'type'              => 'string',
			'sanitize_callback' => static function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( 'lgre_wc_logout_redirect_url' ) ) {
					$stored = get_option( 'lgre_wc_logout_redirect_url', '' );
					return is_string( $stored ) ? $stored : '';
				}

				// WordPress already removed the slashes in options.php.
				$value = is_string( $value ) ? trim( $value ) : '';
				if ( '' === $value ) {
					return '';
				}

				$value = esc_url_raw( $value, array( 'http', 'https' ) );
				if ( '' === $value || 0 === strpos( $value, '//' ) ) {
					return '';
				}

				$parts = wp_parse_url( $value );
				if ( false === $parts || ! is_array( $parts ) ) {
					return '';
				}

				$home_host = wp_parse_url( home_url(), PHP_URL_HOST );
				if ( isset( $parts['host'] ) ) {
					if ( ! is_string( $home_host ) || '' === $home_host || strtolower( $parts['host'] ) !== strtolower( $home_host ) ) {
						return '';
					}
				} elseif ( '/' !== substr( $value, 0, 1 ) ) {
					return '';
				}

				return wp_validate_redirect( $value, '' );
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_DELETE_DATA,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox ) {
				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_ENABLED,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox ) {
				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS,
		array(
			'type'              => 'integer',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS ) ) {
					return lgre_get_login_protect_max_attempts();
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : $value;
				$value = absint( $value );

				if ( $value > 99 ) {
					$value = 99;
				}

				return $value;
			},
			'default'           => 5,
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW,
		array(
			'type'              => 'integer',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW ) ) {
					return lgre_get_login_protect_time_window();
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : $value;
				$value = absint( $value );

				if ( $value > 60 ) {
					$value = 60;
				}

				return $value;
			},
			'default'           => 15,
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME,
		array(
			'type'              => 'integer',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME ) ) {
					return lgre_get_login_protect_lockout_time();
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : $value;
				$value = absint( $value );

				if ( $value > 60 ) {
					$value = 60;
				}

				return $value;
			},
			'default'           => 30,
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_MESSAGE,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_MESSAGE ) ) {
					$existing = get_option(
						LGRE_OPTION_LOGIN_PROTECT_MESSAGE,
						__( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' )
					);
					return is_string( $existing ) ? $existing : '';
				}

				// WordPress already removed the slashes in options.php.
				$value     = is_string( $value ) ? $value : '';
				$sanitized = wp_kses_post( $value );

				if ( '' === trim( $sanitized ) ) {
					return __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
				}

				return $sanitized;
			},
			'default'           => __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' ),
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_LOGIN_PROTECT_WHITELIST,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted, $sanitize_ip_list_with_notes ) {
				if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_WHITELIST ) ) {
					$existing = get_option( LGRE_OPTION_LOGIN_PROTECT_WHITELIST, '' );
					return is_string( $existing ) ? $existing : '';
				}

				return $sanitize_ip_list_with_notes( $value );
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_RECAPTCHA_WHITELIST,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $get_existing_10, $get_existing_string, $has_posted, $sanitize_ip_list_with_notes ) {

				$recaptcha_enabled = $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
				if ( '1' !== $recaptcha_enabled ) {
					return $get_existing_string( LGRE_OPTION_RECAPTCHA_WHITELIST, '' );
				}

				if ( ! $has_posted( LGRE_OPTION_RECAPTCHA_WHITELIST ) ) {
					return $get_existing_string( LGRE_OPTION_RECAPTCHA_WHITELIST, '' );
				}

				return $sanitize_ip_list_with_notes( $value );
			},
			'default'           => '',
		)
	);

	$sanitize_boolean = function ( $value ) {

		if ( is_string( $value ) ) {
			$value = strtolower( trim( $value ) );
			return in_array( $value, array( '1', 'true', 'yes', 'on' ), true );
		}
		return (bool) $value;
	};

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_PROTECT_REST,
		array(
			'type'              => 'boolean',
			'sanitize_callback' => $sanitize_boolean,
			'default'           => false,
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_PROTECT_XMLRPC,
		array(
			'type'              => 'boolean',
			'sanitize_callback' => $sanitize_boolean,
			'default'           => false,
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_ADVANCED_SECTION_ENABLED,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox ) {
				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	$advanced_required_error = static function ( $code ) {
		add_settings_error(
			'lgre_recaptcha_group',
			(string) $code,
			__( 'Both fields are required when Advanced is enabled.', 'webart-login-shield-recaptcha' ),
			'error'
		);
	};

	$advanced_disallowed_error = static function ( $code ) {
		add_settings_error(
			'lgre_recaptcha_group',
			(string) $code,
			__( 'The selected Advanced Login slug is reserved by WordPress. Enter a different value.', 'webart-login-shield-recaptcha' ),
			'error'
		);
	};

	$advanced_login_slug_length_error = static function ( $max_length ) {
		add_settings_error(
			'lgre_recaptcha_group',
			'lgre_adv_login_slug_too_long',
			sprintf(
				/* translators: %d: maximum number of characters in the custom login slug. */
				__(
					'The login slug is too long. Enter a value no longer than %d characters.',
					'webart-login-shield-recaptcha'
				),
				(int) $max_length
			),
			'error'
		);
	};

	$advanced_collision_error_added = false;
	$advanced_collision_error       = static function () use ( &$advanced_collision_error_added ) {
		if ( $advanced_collision_error_added ) {
			return;
		}

		add_settings_error(
			'lgre_recaptcha_group',
			'lgre_adv_slugs_must_differ',
			__( 'The login slug and protection slug must be different.', 'webart-login-shield-recaptcha' ),
			'error'
		);

		$advanced_collision_error_added = true;
	};

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_ADV_LOGIN_URL_SLUG,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use (
				$has_posted,
				$get_posted_string,
				$get_posted_checkbox_10,
				$advanced_required_error,
				$advanced_disallowed_error,
				$advanced_login_slug_length_error,
				$advanced_collision_error
			) {

				if ( ! $has_posted( LGRE_OPTION_ADV_LOGIN_URL_SLUG ) ) {
					$existing = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				$adv_enabled = $get_posted_checkbox_10( LGRE_OPTION_ADVANCED_SECTION_ENABLED );

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				$slug  = sanitize_title( $value );

				$max_length = function_exists( 'lgre_get_advanced_login_slug_max_length' )
					? lgre_get_advanced_login_slug_max_length()
					: 100;

				if ( strlen( $slug ) > $max_length ) {
					$advanced_login_slug_length_error( $max_length );

					$existing = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				if ( '1' === (string) $adv_enabled && '' === $slug ) {
					$advanced_required_error( 'lgre_adv_login_slug_required' );

					$existing = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				if ( function_exists( 'lgre_is_disallowed_advanced_slug' ) && lgre_is_disallowed_advanced_slug( $slug ) ) {
					$advanced_disallowed_error( 'lgre_adv_login_slug_disallowed' );

					$existing = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				$protect_slug = $has_posted( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG )
					? sanitize_title( $get_posted_string( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG ) )
					: sanitize_title( (string) get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' ) );

				if ( '1' === (string) $adv_enabled && '' !== $slug && $slug === $protect_slug ) {
					$advanced_collision_error();

					$existing = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				return $slug;
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $has_posted, $get_posted_string, $get_posted_checkbox_10, $advanced_required_error, $advanced_disallowed_error, $advanced_collision_error ) {

				if ( ! $has_posted( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG ) ) {
					$existing = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				$adv_enabled = $get_posted_checkbox_10( LGRE_OPTION_ADVANCED_SECTION_ENABLED );

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				$slug  = sanitize_title( $value );

				if ( '1' === (string) $adv_enabled && '' === $slug ) {
					$advanced_required_error( 'lgre_adv_protect_slug_required' );

					$existing = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				if ( function_exists( 'lgre_is_disallowed_advanced_slug' ) && lgre_is_disallowed_advanced_slug( $slug ) ) {
					$advanced_disallowed_error( 'lgre_adv_protect_slug_disallowed' );

					$existing = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				$login_slug = $has_posted( LGRE_OPTION_ADV_LOGIN_URL_SLUG )
					? sanitize_title( $get_posted_string( LGRE_OPTION_ADV_LOGIN_URL_SLUG ) )
					: sanitize_title( (string) get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' ) );

				if ( '1' === (string) $adv_enabled && '' !== $slug && $slug === $login_slug ) {
					$advanced_collision_error();

					$existing = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
					$existing = is_string( $existing ) ? $existing : '';
					return sanitize_title( $existing );
				}

				return $slug;
			},
			'default'           => '',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_IP_BLOCKLIST_ENABLED,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $normalize_checkbox, $get_existing_10, $has_posted ) {
				if ( ! $has_posted( LGRE_OPTION_IP_BLOCKLIST_ENABLED ) ) {
					return $get_existing_10( LGRE_OPTION_IP_BLOCKLIST_ENABLED, '0' );
				}
				return $normalize_checkbox( $value );
			},
			'default'           => '0',
		)
	);

	register_setting(
		'lgre_recaptcha_group',
		LGRE_OPTION_IP_BLOCKLIST,
		array(
			'type'              => 'string',
			'sanitize_callback' => function ( $value ) use ( $get_existing_string, $has_posted, $normalize_textarea_eol, $limit_string, $max_whitelist_len ) {

				if ( ! $has_posted( LGRE_OPTION_IP_BLOCKLIST ) ) {
					return $get_existing_string( LGRE_OPTION_IP_BLOCKLIST, '' );
				}

				$value = is_string( $value ) ? wp_unslash( $value ) : '';
				$value = sanitize_textarea_field( $value );
				$value = $normalize_textarea_eol( $value );

				$value = $limit_string( $value, $max_whitelist_len );

				$lines       = explode( "\n", $value );
				$max_lines   = 500;
				$max_linelen = 200;

				$out  = array();
				$seen = array();

				foreach ( $lines as $line ) {
					$line = trim( $line );
					if ( '' === $line ) {
						continue;
					}

					if ( strlen( $line ) > $max_linelen ) {
						$line = substr( $line, 0, $max_linelen );
						$line = rtrim( $line );
					}

					$ip_part     = $line;
					$reason_part = '';

					if ( false !== strpos( $line, '|' ) ) {
						$parts       = explode( '|', $line, 2 );
						$ip_part     = isset( $parts[0] ) ? trim( (string) $parts[0] ) : '';
						$reason_part = isset( $parts[1] ) ? trim( (string) $parts[1] ) : '';
					}

					$ip_part = substr( $ip_part, 0, 45 );

					if ( '' === $ip_part || false === filter_var( $ip_part, FILTER_VALIDATE_IP ) ) {
						continue;
					}

					if ( isset( $seen[ $ip_part ] ) ) {
						continue;
					}
					$seen[ $ip_part ] = true;

					if ( '' !== $reason_part ) {

						$reason_part = sanitize_text_field( $reason_part );
						$reason_part = trim( $reason_part );

						if ( '' !== $reason_part ) {
							$line = $ip_part . ' | ' . $reason_part;
						} else {
							$line = $ip_part;
						}
					} else {
						$line = $ip_part;
					}

					if ( strlen( $line ) > $max_linelen ) {
						$line = substr( $line, 0, $max_linelen );
						$line = rtrim( $line );
					}

					$out[] = $line;

					if ( count( $out ) >= $max_lines ) {
						break;
					}
				}

				$value = implode( "\n", $out );
				$value = trim( $value );

				return $value;
			},
			'default'           => '',
		)
	);
}

add_action( 'admin_init', 'lgre_register_settings' );
