<?php
/**
 * Plugin Name:  Web-Art Login Shield with reCAPTCHA
 * Description:  Protect WordPress, Elementor and WooCommerce forms and comments with reCAPTCHA v2/v3; add Login Protect, IP blocking and URL masking.
 * Version:      1.3.0
 * Requires at least: 5.8
 * Requires PHP: 7.4
 * Author:       Web-Art Creative Design
 * Author URI:   https://www.web-art.net.pl/
 * License:      GPLv2 or later
 * License URI:  https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:  webart-login-shield-recaptcha
 * Domain Path:  /languages
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'LGRE_PLUGIN_FILE' ) ) {
	define( 'LGRE_PLUGIN_FILE', __FILE__ );
}
if ( ! defined( 'LGRE_PLUGIN_DIR' ) ) {
	define( 'LGRE_PLUGIN_DIR', plugin_dir_path( LGRE_PLUGIN_FILE ) );
}
if ( ! defined( 'LGRE_PLUGIN_URL' ) ) {
	define( 'LGRE_PLUGIN_URL', plugin_dir_url( LGRE_PLUGIN_FILE ) );
}
if ( ! defined( 'LGRE_PLUGIN_BASENAME' ) ) {
	define( 'LGRE_PLUGIN_BASENAME', plugin_basename( LGRE_PLUGIN_FILE ) );
}

if ( ! defined( 'LGRE_VERSION' ) ) {
	define( 'LGRE_VERSION', '1.3.0' );
}

if ( ! defined( 'LGRE_TEXT_DOMAIN' ) ) {
	define( 'LGRE_TEXT_DOMAIN', 'webart-login-shield-recaptcha' );
}

if ( ! defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ) {
	define( 'LGRE_SETTINGS_PAGE_SLUG', 'webart-login-shield-recaptcha' );
}

if ( ! function_exists( 'lgre_load_plugin_textdomain' ) ) {
	/**
	 * Loads translations from the plugin's bundled languages directory.
	 */
	function lgre_load_plugin_textdomain() {
		// phpcs:ignore PluginCheck.CodeAnalysis.DiscouragedFunctions.load_plugin_textdomainFound -- Bundled fallback translations are shipped with the plugin.
		load_plugin_textdomain(
			'webart-login-shield-recaptcha',
			false,
			dirname( LGRE_PLUGIN_BASENAME ) . '/languages'
		);
	}
}
add_action( 'init', 'lgre_load_plugin_textdomain', 0 );


if ( ! function_exists( 'lgre_is_config_flag_enabled' ) ) {
	/**
	 * Checks whether an emergency configuration constant is enabled.
	 *
	 * @param string $constant_name WordPress configuration constant to check.
	 * @return bool Whether the named constant is defined and truthy.
	 */
	function lgre_is_config_flag_enabled( $constant_name ) {
		$constant_name = is_string( $constant_name ) ? trim( $constant_name ) : '';
		if ( '' === $constant_name ) {
			return false;
		}

		if ( ! defined( $constant_name ) ) {
			return false;
		}

		return (bool) constant( $constant_name );
	}
}

if ( ! function_exists( 'lgre_admin_notice_emergency_overrides' ) ) {
	/**
	 * Reports active emergency configuration overrides in the administration area.
	 */
	function lgre_admin_notice_emergency_overrides() {
		if ( ! is_admin() ) {
			return;
		}

		$cap = ( is_multisite() && is_network_admin() ) ? 'manage_network_options' : 'manage_options';
		if ( ! current_user_can( $cap ) ) {
			return;
		}

		$items = array();

		if ( lgre_is_config_flag_enabled( 'LGRE_DISABLE_IP_BLOCKING' ) ) {
			$items[] = sprintf(
				/* translators: %s: wp-config.php constant name */
				__( 'IP Blocking is disabled via wp-config.php (%s).', 'webart-login-shield-recaptcha' ),
				'LGRE_DISABLE_IP_BLOCKING'
			);
		}

		if ( lgre_is_config_flag_enabled( 'LGRE_DISABLE_ADVANCED_LOGIN' ) ) {
			$items[] = sprintf(
				/* translators: %s: wp-config.php constant name */
				__( 'Advanced Login URL protection is disabled via wp-config.php (%s).', 'webart-login-shield-recaptcha' ),
				'LGRE_DISABLE_ADVANCED_LOGIN'
			);
		}

		if ( empty( $items ) ) {
			return;
		}

		?>
		<div class="notice notice-error">
			<p><strong><?php echo esc_html__( 'Web-Art Login Shield: emergency override active.', 'webart-login-shield-recaptcha' ); ?></strong></p>
			<ul style="margin: 0 0 0 18px; list-style: disc;">
				<?php foreach ( $items as $item ) : ?>
					<li><?php echo esc_html( $item ); ?></li>
				<?php endforeach; ?>
			</ul>
			<p><?php echo esc_html__( 'Remove the corresponding wp-config.php constant(s) to restore protection.', 'webart-login-shield-recaptcha' ); ?></p>
		</div>
		<?php
	}
}
add_action( 'admin_notices', 'lgre_admin_notice_emergency_overrides' );
add_action( 'network_admin_notices', 'lgre_admin_notice_emergency_overrides' );

if ( ! function_exists( 'lgre_require_module' ) ) {
	/**
	 * Loads a PHP module after verifying that its real path is inside the plugin directory.
	 *
	 * @param string $relative_path Module path relative to the plugin directory.
	 * @return bool Whether the module could be loaded.
	 */
	function lgre_require_module( $relative_path ) {
		$relative_path = (string) $relative_path;
		$relative_path = ltrim( $relative_path, '/\\' );

		if ( '' === $relative_path ) {
			return false;
		}

		$base = realpath( LGRE_PLUGIN_DIR );
		if ( false === $base ) {
			return false;
		}
		$base = rtrim( $base, '/\\' ) . DIRECTORY_SEPARATOR;

		$path_candidate = LGRE_PLUGIN_DIR . str_replace( array( '\\', '/' ), DIRECTORY_SEPARATOR, $relative_path );
		$real           = realpath( $path_candidate );

		if ( false === $real ) {
			return false;
		}

		$real = rtrim( $real, '/\\' );

		if ( 0 !== strpos( $real . DIRECTORY_SEPARATOR, $base ) ) {
			return false;
		}

		if ( is_readable( $real ) ) {
			require_once $real;
			return true;
		}

		return false;
	}
}

if ( ! defined( 'LGRE_OPTION_SITE_KEY' ) ) {
	define( 'LGRE_OPTION_SITE_KEY', 'lgre_recaptcha_site_key' );
}
if ( ! defined( 'LGRE_OPTION_SECRET_KEY' ) ) {
	define( 'LGRE_OPTION_SECRET_KEY', 'lgre_recaptcha_secret_key' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_ENABLED' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_ENABLED', 'lgre_recaptcha_enabled' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_SETTINGS' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_SETTINGS', 'lgre_recaptcha_settings' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_TYPE' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_TYPE', 'lgre_recaptcha_type' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_CONFIG_TYPE' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_CONFIG_TYPE', 'lgre_recaptcha_config_type' );
}
if ( ! defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ) {
	define( 'LGRE_RECAPTCHA_TYPE_V2', 'v2_checkbox' );
}
if ( ! defined( 'LGRE_RECAPTCHA_TYPE_V3' ) ) {
	define( 'LGRE_RECAPTCHA_TYPE_V3', 'v3_score' );
}

if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_VERIFIED', 'lgre_recaptcha_verified' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT', 'lgre_recaptcha_verified_fingerprint' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_V3_SITE_KEY', 'lgre_recaptcha_v3_site_key' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY', 'lgre_recaptcha_v3_secret_key' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED', 'lgre_recaptcha_v3_verified' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT', 'lgre_recaptcha_v3_verified_fingerprint' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD', 'lgre_recaptcha_v3_score_threshold' );
}
if ( ! defined( 'LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD' ) ) {
	define( 'LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD', '0.5' );
}

if ( ! defined( 'LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED' ) ) {
	define( 'LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED', 'lgre_elementor_login_recaptcha_enabled' );
}
if ( ! defined( 'LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED' ) ) {
	define( 'LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED', 'lgre_elementor_forms_recaptcha_enabled' );
}

if ( ! defined( 'LGRE_OPTION_LOGOUT_REDIRECT' ) ) {
	define( 'LGRE_OPTION_LOGOUT_REDIRECT', 'lgre_logout_redirect_url' );
}

if ( ! defined( 'LGRE_OPTION_DELETE_DATA' ) ) {
	define( 'LGRE_OPTION_DELETE_DATA', 'lgre_delete_data_on_uninstall' );
}

if ( ! defined( 'LGRE_OPTION_LOGIN_PROTECT_ENABLED' ) ) {
	define( 'LGRE_OPTION_LOGIN_PROTECT_ENABLED', 'lgre_login_protect_enabled' );
}
if ( ! defined( 'LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS' ) ) {
	define( 'LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS', 'lgre_login_protect_max_attempts' );
}
if ( ! defined( 'LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW' ) ) {
	define( 'LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW', 'lgre_login_protect_time_window' );
}
if ( ! defined( 'LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME' ) ) {
	define( 'LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME', 'lgre_login_protect_lockout_time' );
}
if ( ! defined( 'LGRE_OPTION_LOGIN_PROTECT_MESSAGE' ) ) {
	define( 'LGRE_OPTION_LOGIN_PROTECT_MESSAGE', 'lgre_login_protect_message' );
}
if ( ! defined( 'LGRE_OPTION_LOGIN_PROTECT_WHITELIST' ) ) {
	define( 'LGRE_OPTION_LOGIN_PROTECT_WHITELIST', 'lgre_login_protect_whitelist' );
}
if ( ! defined( 'LGRE_OPTION_LOGIN_PROTECT_STATE' ) ) {
	define( 'LGRE_OPTION_LOGIN_PROTECT_STATE', 'lgre_login_protect_state' );
}

if ( ! defined( 'LGRE_OPTION_RECAPTCHA_WHITELIST' ) ) {
	define( 'LGRE_OPTION_RECAPTCHA_WHITELIST', 'lgre_recaptcha_whitelist' );
}

if ( ! defined( 'LGRE_OPTION_PROTECT_REST' ) ) {
	define( 'LGRE_OPTION_PROTECT_REST', 'lgre_protect_rest' );
}

if ( ! defined( 'LGRE_OPTION_PROTECT_XMLRPC' ) ) {
	define( 'LGRE_OPTION_PROTECT_XMLRPC', 'lgre_protect_xmlrpc' );
}

if ( ! defined( 'LGRE_OPTION_ADVANCED_SECTION_ENABLED' ) ) {
	define( 'LGRE_OPTION_ADVANCED_SECTION_ENABLED', 'lgre_advanced_section_enabled' );
}
if ( ! defined( 'LGRE_OPTION_ADV_LOGIN_URL_ENABLED' ) ) {
	define( 'LGRE_OPTION_ADV_LOGIN_URL_ENABLED', 'lgre_adv_login_url_enabled' );
}
if ( ! defined( 'LGRE_OPTION_ADV_LOGIN_URL_SLUG' ) ) {
	define( 'LGRE_OPTION_ADV_LOGIN_URL_SLUG', 'lgre_adv_login_url_slug' );
}
if ( ! defined( 'LGRE_OPTION_ADV_PROTECT_DEFAULT_ENABLED' ) ) {
	define( 'LGRE_OPTION_ADV_PROTECT_DEFAULT_ENABLED', 'lgre_adv_protect_default_enabled' );
}
if ( ! defined( 'LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG' ) ) {
	define( 'LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG', 'lgre_adv_protect_default_slug' );
}

if ( ! defined( 'LGRE_OPTION_EVENT_LOG' ) ) {
	define( 'LGRE_OPTION_EVENT_LOG', 'lgre_event_log' );
}
if ( ! defined( 'LGRE_OPTION_LAST_RECAPTCHA_ISSUE' ) ) {
	define( 'LGRE_OPTION_LAST_RECAPTCHA_ISSUE', 'lgre_last_recaptcha_issue' );
}

if ( ! defined( 'LGRE_OPTION_LOGIN_PROTECT_LOCK' ) ) {
	define( 'LGRE_OPTION_LOGIN_PROTECT_LOCK', 'lgre_login_protect_state_lock' );
}
if ( ! defined( 'LGRE_OPTION_EVENT_LOG_LOCK' ) ) {
	define( 'LGRE_OPTION_EVENT_LOG_LOCK', 'lgre_event_log_lock' );
}
if ( ! defined( 'LGRE_CRON_CLEANUP_HOOK' ) ) {
	define( 'LGRE_CRON_CLEANUP_HOOK', 'lgre_cleanup_security_state' );
}
if ( ! defined( 'LGRE_OPTION_UTC_TIMESTAMPS_MIGRATED' ) ) {
	define( 'LGRE_OPTION_UTC_TIMESTAMPS_MIGRATED', 'lgre_utc_timestamps_migrated' );
}

if ( ! defined( 'LGRE_OPTION_IP_BLOCKLIST_ENABLED' ) ) {
	define( 'LGRE_OPTION_IP_BLOCKLIST_ENABLED', 'lgre_ip_blocklist_enabled' );
}
if ( ! defined( 'LGRE_OPTION_IP_BLOCKLIST' ) ) {
	define( 'LGRE_OPTION_IP_BLOCKLIST', 'lgre_ip_blocklist' );
}


if ( ! function_exists( 'lgre_is_trusted_proxy_ip' ) ) {
	/**
	 * Compares a proxy address to the configured addresses using their packed IP representations.
	 *
	 * @param string $ip              Connecting proxy address.
	 * @param array  $trusted_proxies Configured trusted proxy IP addresses.
	 * @return bool Whether the proxy is on the trusted list.
	 */
	function lgre_is_trusted_proxy_ip( $ip, $trusted_proxies ) {
		if ( ! is_string( $ip ) || false === filter_var( $ip, FILTER_VALIDATE_IP ) || ! is_array( $trusted_proxies ) ) {
			return false;
		}

		$packed = inet_pton( $ip );
		foreach ( array_slice( $trusted_proxies, 0, 64 ) as $trusted_ip ) {
			if ( ! is_string( $trusted_ip ) ) {
				continue;
			}

			$trusted_ip = trim( $trusted_ip );
			if ( false !== filter_var( $trusted_ip, FILTER_VALIDATE_IP ) && inet_pton( $trusted_ip ) === $packed ) {
				return true;
			}
		}

		return false;
	}
}

if ( ! function_exists( 'lgre_get_forwarded_client_ip' ) ) {
	/**
	 * Resolves the client IP from the forwarding chain, skipping known proxies.
	 *
	 * @param string $header          Forwarded IP header supplied by a trusted proxy.
	 * @param array  $trusted_proxies Configured trusted proxy IP addresses.
	 * @return string Resolved address or an empty string.
	 */
	function lgre_get_forwarded_client_ip( $header, $trusted_proxies ) {
		if ( ! is_string( $header ) || '' === $header ) {
			return '';
		}

		// Keep only the rightmost hops; the untrusted prefix must not affect IP-based lockouts.
		$chain = explode( ',', substr( $header, -2048 ) );
		$chain = array_slice( $chain, -32 );

		for ( $i = count( $chain ) - 1; $i >= 0; $i-- ) {
			$address = trim( $chain[ $i ] );
			if ( '' === $address || strlen( $address ) > 45 || false === filter_var( $address, FILTER_VALIDATE_IP ) ) {
				return '';
			}

			if ( ! lgre_is_trusted_proxy_ip( $address, $trusted_proxies ) ) {
				return $address;
			}
		}

		return '';
	}
}

if ( ! function_exists( 'lgre_get_request_ip' ) ) {
	/**
	 * Resolves the request IP with the configured proxy trust policy.
	 *
	 * @return string Validated client address or an empty string.
	 */
	function lgre_get_request_ip() {
		$remote_addr        = '';
		$server_remote_addr = isset( $_SERVER['REMOTE_ADDR'] )
			? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) )
			: '';
		$candidates         = array(
			filter_input( INPUT_SERVER, 'REMOTE_ADDR', FILTER_UNSAFE_RAW ),
			$server_remote_addr,
			getenv( 'REMOTE_ADDR' ),
		);

		foreach ( $candidates as $candidate ) {
			if ( ! is_string( $candidate ) ) {
				continue;
			}

			$candidate = sanitize_text_field( wp_unslash( $candidate ) );
			$candidate = substr( trim( $candidate ), 0, 45 );

			if ( '' !== $candidate && false !== filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
				$remote_addr = $candidate;
				break;
			}
		}

		$ip = $remote_addr;

		/**
		 * Filter whether trusted proxy headers may be used for client IP detection.
		 *
		 * @param bool   $trust_proxy Whether proxy headers are trusted.
		 * @param string $remote_addr Validated direct peer address.
		 */
		$trust_proxy = (bool) apply_filters( 'lgre_trust_proxy_headers', false, $remote_addr );

		if ( $trust_proxy && '' !== $remote_addr ) {
			/**
			 * Exact IP addresses of reverse proxies controlled by the site operator.
			 * An empty list keeps REMOTE_ADDR authoritative, even when proxy support is enabled.
			 *
			 * @param array  $trusted_proxies Trusted proxy addresses (IPv4/IPv6).
			 * @param string $remote_addr     Validated direct peer address.
			 */
			$trusted_proxies = apply_filters( 'lgre_trusted_proxy_ips', array(), $remote_addr );

			if ( lgre_is_trusted_proxy_ip( $remote_addr, $trusted_proxies ) ) {
				$forwarded_for = isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) && is_string( $_SERVER['HTTP_X_FORWARDED_FOR'] )
					? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) )
					: '';

				$proxy_ip = lgre_get_forwarded_client_ip( $forwarded_for, $trusted_proxies );
				if ( '' !== $proxy_ip ) {
					$ip = $proxy_ip;
				}
			}
		}

		/**
		 * Filter the resolved request IP address.
		 *
		 * @param string $ip          Resolved request IP.
		 * @param string $remote_addr Validated direct peer address.
		 */
		$ip = apply_filters( 'lgre_request_ip', $ip, $remote_addr );
		$ip = is_string( $ip ) ? substr( trim( $ip ), 0, 45 ) : '';

		if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			$ip = '';
		}

		/**
		 * Filter the canonical client IP address.
		 *
		 * @param string $ip          Resolved request IP.
		 * @param string $remote_addr Validated direct peer address.
		 */
		$ip = apply_filters( 'lgre_get_client_ip', $ip, $remote_addr );
		$ip = is_string( $ip ) ? substr( trim( $ip ), 0, 45 ) : '';

		if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}

		return $ip;
	}
}

if ( ! function_exists( 'lgre_parse_ip_blocklist' ) ) {
	/**
	 * Parses the stored IP blocklist into its usable entries.
	 *
	 * @param mixed $raw Raw saved blocklist value.
	 * @return array Parsed blocklist data.
	 */
	function lgre_parse_ip_blocklist( $raw ) {
		$raw = is_string( $raw ) ? $raw : '';
		$raw = str_replace( array( "\r\n", "\r" ), "\n", $raw );

		if ( strlen( $raw ) > 65535 ) {
			$raw = substr( $raw, 0, 65535 );
		}

		$lines = explode( "\n", $raw );
		$ips   = array();

		foreach ( $lines as $line ) {
			$line = trim( (string) $line );
			if ( '' === $line ) {
				continue;
			}

			if ( 0 === strpos( $line, '#' ) ) {
				continue;
			}

			if ( false !== strpos( $line, '|' ) ) {
				$parts = explode( '|', $line, 2 );
				$line  = trim( (string) $parts[0] );
			}

			$line = substr( $line, 0, 45 );

			if ( '' === $line || false === filter_var( $line, FILTER_VALIDATE_IP ) ) {
				continue;
			}

			$ips[ $line ] = true;
		}

		return array_keys( $ips );
	}
}

if ( ! function_exists( 'lgre_maybe_block_by_ip_blocklist' ) ) {
	/**
	 * Stops the request if its address matches the configured IP blocklist.
	 */
	function lgre_maybe_block_by_ip_blocklist() {

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return;
		}

		if ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) {
			return;
		}

		if ( lgre_is_config_flag_enabled( 'LGRE_DISABLE_IP_BLOCKING' ) ) {
			return;
		}

		$enabled = ( '1' === (string) get_option( LGRE_OPTION_IP_BLOCKLIST_ENABLED, '0' ) );
		if ( ! $enabled ) {
			return;
		}

		$ip = lgre_get_request_ip();
		if ( '' === $ip ) {
			return;
		}

		$raw = get_option( LGRE_OPTION_IP_BLOCKLIST, '' );
		$raw = is_string( $raw ) ? $raw : '';

		$list = lgre_parse_ip_blocklist( $raw );

		if ( empty( $list ) ) {
			return;
		}

		// Compare binary addresses so equivalent IPv6 spellings match.
		$packed_ip  = inet_pton( $ip );
		$is_blocked = false;
		foreach ( $list as $blocked_ip ) {
			if ( inet_pton( $blocked_ip ) === $packed_ip ) {
				$is_blocked = true;
				break;
			}
		}

		if ( $is_blocked ) {

			if ( ! headers_sent() ) {
				status_header( 403 );
				nocache_headers();
			}

			if ( function_exists( 'wp_die' ) ) {
				// Before init, avoid translations that would load the text domain too early.
				wp_die(
					esc_html( 'Access denied.' ),
					esc_html( 'Access denied' ),
					array(
						'response' => 403,
					)
				);
			}

			exit;
		}
	}
}
add_action( 'plugins_loaded', 'lgre_maybe_block_by_ip_blocklist', -1 );

if ( ! function_exists( 'lgre_bootstrap_modules' ) ) {
	/**
	 * Loads the core modules and the enabled integrations for the current site.
	 */
	function lgre_bootstrap_modules() {

		$required = array(
			'includes/helpers.php',
			'includes/auth.php',
		);

		foreach ( $required as $file ) {
			if ( ! lgre_require_module( $file ) ) {
				add_action(
					'admin_notices',
					static function () use ( $file ) {
						if ( ! current_user_can( 'manage_options' ) ) {
							return;
						}
						?>
						<div class="notice notice-error">
							<p>
								<?php
								echo esc_html(
									sprintf(
										/* translators: %s: missing file path relative to plugin root. */
										__( 'Web-Art Login Shield with reCAPTCHA: missing required file: %s. Plugin initialization has been stopped.', 'webart-login-shield-recaptcha' ),
										$file
									)
								);
								?>
							</p>
						</div>
						<?php
					}
				);
				return;
			}
		}

		lgre_require_module( 'includes/privacy.php' );
		lgre_require_module( 'includes/xmlrpc-hardening.php' );
		lgre_require_module( 'includes/advanced-login.php' );

		// Preserve existing product-review protection when upgrading from the shared comments setting.
		if ( null === get_option( 'lgre_wc_reviews_recaptcha_enabled', null ) ) {
			add_option(
				'lgre_wc_reviews_recaptcha_enabled',
				'1' === (string) get_option( 'lgre_wp_comments_recaptcha_enabled', '0' ) ? '1' : '0',
				'',
				true
			);
		}

		if ( ! is_admin() || wp_doing_ajax() ) {
			lgre_require_module( 'includes/frontend.php' );
			lgre_require_module( 'includes/password-reset.php' );

			if ( '1' === (string) get_option( 'lgre_wp_registration_recaptcha_enabled', '0' )
				&& lgre_require_module( 'includes/form-recaptcha.php' ) ) {
				lgre_require_module( 'includes/wp-registration.php' );
			}

			if ( '1' === (string) get_option( 'lgre_wc_login_recaptcha_enabled', '0' )
				&& lgre_require_module( 'includes/form-recaptcha.php' ) ) {
				lgre_require_module( 'includes/woocommerce-login.php' );
			}

			if ( '1' === (string) get_option( 'lgre_wc_registration_recaptcha_enabled', '0' )
				&& lgre_require_module( 'includes/form-recaptcha.php' ) ) {
				lgre_require_module( 'includes/woocommerce-registration.php' );
			}

			if ( '1' === (string) get_option( 'lgre_wc_password_reset_recaptcha_enabled', '0' )
				&& lgre_require_module( 'includes/form-recaptcha.php' ) ) {
				lgre_require_module( 'includes/woocommerce-password-reset.php' );
			}

			if ( ( '1' === (string) get_option( 'lgre_wp_comments_recaptcha_enabled', '0' )
				|| '1' === (string) get_option( 'lgre_wc_reviews_recaptcha_enabled', '0' ) )
				&& lgre_require_module( 'includes/form-recaptcha.php' ) ) {
				lgre_require_module( 'includes/wp-comments.php' );
			}

			$wc_logout_redirect = get_option( 'lgre_wc_logout_redirect_url', '' );
			if ( is_string( $wc_logout_redirect ) && '' !== trim( $wc_logout_redirect ) ) {
				lgre_require_module( 'includes/woocommerce-logout.php' );
			}
		}

		if ( is_admin() ) {
			lgre_require_module( 'includes/admin-bootstrap.php' );
		}
	}
}
add_action( 'plugins_loaded', 'lgre_bootstrap_modules', 0 );

if ( ! function_exists( 'lgre_activate_current_site' ) ) {
	/**
	 * Initializes missing options and schedules maintenance for the current site.
	 */
	function lgre_activate_current_site() {
		$missing = '__lgre_missing__';

		if ( get_option( LGRE_OPTION_LOGIN_PROTECT_STATE, $missing ) === $missing ) {
			add_option( LGRE_OPTION_LOGIN_PROTECT_STATE, array(), '', false );
		}
		if ( get_option( LGRE_OPTION_EVENT_LOG, $missing ) === $missing ) {
			add_option( LGRE_OPTION_EVENT_LOG, array(), '', false );
		}
		if ( get_option( LGRE_OPTION_RECAPTCHA_VERIFIED, $missing ) === $missing ) {
			add_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0', '', false );
		}
		if ( get_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, $missing ) === $missing ) {
			add_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, '', '', false );
		}
		if ( get_option( LGRE_OPTION_RECAPTCHA_TYPE, $missing ) === $missing ) {
			add_option( LGRE_OPTION_RECAPTCHA_TYPE, LGRE_RECAPTCHA_TYPE_V2, '', false );
		}
		if ( get_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, $missing ) === $missing ) {
			add_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, '0', '', false );
		}
		if ( get_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT, $missing ) === $missing ) {
			add_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT, '', '', false );
		}
		if ( get_option( LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD, $missing ) === $missing ) {
			add_option( LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD, LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD, '', false );
		}

		if ( get_option( LGRE_OPTION_IP_BLOCKLIST_ENABLED, $missing ) === $missing ) {
			add_option( LGRE_OPTION_IP_BLOCKLIST_ENABLED, '0', '', false );
		}
		if ( get_option( LGRE_OPTION_IP_BLOCKLIST, $missing ) === $missing ) {
			add_option( LGRE_OPTION_IP_BLOCKLIST, '', '', false );
		}

		$state_value = get_option( LGRE_OPTION_LOGIN_PROTECT_STATE, array() );
		if ( ! is_array( $state_value ) ) {
			$state_value = array();
		}
		update_option( LGRE_OPTION_LOGIN_PROTECT_STATE, $state_value, false );

		$log_value = get_option( LGRE_OPTION_EVENT_LOG, array() );
		if ( ! is_array( $log_value ) ) {
			$log_value = array();
		}
		update_option( LGRE_OPTION_EVENT_LOG, $log_value, false );

		$verified_value = (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' );
		$verified_value = ( '1' === $verified_value ) ? '1' : '0';
		update_option( LGRE_OPTION_RECAPTCHA_VERIFIED, $verified_value, false );

		$fingerprint_value = (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, '' );
		update_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, $fingerprint_value, false );

		$recaptcha_type_value = (string) get_option( LGRE_OPTION_RECAPTCHA_TYPE, LGRE_RECAPTCHA_TYPE_V2 );
		if ( ! in_array( $recaptcha_type_value, array( LGRE_RECAPTCHA_TYPE_V2, LGRE_RECAPTCHA_TYPE_V3 ), true ) ) {
			$recaptcha_type_value = LGRE_RECAPTCHA_TYPE_V2;
		}
		update_option( LGRE_OPTION_RECAPTCHA_TYPE, $recaptcha_type_value, false );

		$recaptcha_config_type_value = (string) get_option( LGRE_OPTION_RECAPTCHA_CONFIG_TYPE, $recaptcha_type_value );
		if ( ! in_array( $recaptcha_config_type_value, array( LGRE_RECAPTCHA_TYPE_V2, LGRE_RECAPTCHA_TYPE_V3 ), true ) ) {
			$recaptcha_config_type_value = $recaptcha_type_value;
		}
		update_option( LGRE_OPTION_RECAPTCHA_CONFIG_TYPE, $recaptcha_config_type_value, false );

		$v3_verified_value = (string) get_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, '0' );
		$v3_verified_value = ( '1' === $v3_verified_value ) ? '1' : '0';
		update_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, $v3_verified_value, false );

		$v3_fingerprint_value = (string) get_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT, '' );
		update_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT, $v3_fingerprint_value, false );

		$v3_score_value = get_option( LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD, LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD );
		$v3_score_value = is_numeric( $v3_score_value ) ? (float) $v3_score_value : (float) LGRE_RECAPTCHA_V3_DEFAULT_SCORE_THRESHOLD;
		if ( $v3_score_value < 0 ) {
			$v3_score_value = 0;
		} elseif ( $v3_score_value > 1 ) {
			$v3_score_value = 1;
		}
		update_option( LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD, (string) $v3_score_value, false );

		$ip_blocklist_enabled_value = (string) get_option( LGRE_OPTION_IP_BLOCKLIST_ENABLED, '0' );
		$ip_blocklist_enabled_value = ( '1' === $ip_blocklist_enabled_value ) ? '1' : '0';
		update_option( LGRE_OPTION_IP_BLOCKLIST_ENABLED, $ip_blocklist_enabled_value, false );

		$ip_blocklist_value = (string) get_option( LGRE_OPTION_IP_BLOCKLIST, '' );
		update_option( LGRE_OPTION_IP_BLOCKLIST, $ip_blocklist_value, false );

		if ( ! wp_next_scheduled( LGRE_CRON_CLEANUP_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', LGRE_CRON_CLEANUP_HOOK );
		}
	}
}

if ( ! function_exists( 'lgre_activate' ) ) {
	/**
	 * Initializes plugin state on the activated site or throughout the network.
	 *
	 * @param bool $network_wide Whether this is a multisite network activation.
	 */
	function lgre_activate( $network_wide = false ) {
		if ( $network_wide && is_multisite() && function_exists( 'get_sites' ) && function_exists( 'switch_to_blog' ) ) {
			$number = 200;
			$offset = 0;

			while ( true ) {
				$site_ids = get_sites(
					array(
						'network_id' => get_current_network_id(),
						'fields'     => 'ids',
						'number'     => $number,
						'offset'     => $offset,
					)
				);

				if ( empty( $site_ids ) || ! is_array( $site_ids ) ) {
					break;
				}

				foreach ( $site_ids as $site_id ) {
					switch_to_blog( (int) $site_id );
					lgre_activate_current_site();
					restore_current_blog();
				}

				if ( count( $site_ids ) < $number ) {
					break;
				}

				$offset += $number;
			}

			return;
		}

		lgre_activate_current_site();
	}
}
register_activation_hook( LGRE_PLUGIN_FILE, 'lgre_activate' );

if ( ! function_exists( 'lgre_initialize_new_multisite_site' ) ) {
	/**
	 * Initializes Login Shield on a newly provisioned network site.
	 *
	 * @param WP_Site $new_site Site being initialized.
	 * @param array   $args     Initialization arguments supplied by WordPress.
	 */
	function lgre_initialize_new_multisite_site( $new_site, $args ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed, VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable -- WordPress action signature.
		if ( ! is_multisite() || ! $new_site instanceof WP_Site ) {
			return;
		}

		$network_plugins = get_network_option( (int) $new_site->network_id, 'active_sitewide_plugins', array() );
		if ( ! is_array( $network_plugins ) || ! isset( $network_plugins[ LGRE_PLUGIN_BASENAME ] ) ) {
			return;
		}

		switch_to_blog( (int) $new_site->blog_id );
		lgre_activate_current_site();
		restore_current_blog();
	}
}
add_action( 'wp_initialize_site', 'lgre_initialize_new_multisite_site', 100, 2 );

if ( ! function_exists( 'lgre_clear_runtime_state_for_current_site' ) ) {
	/**
	 * Clears scheduled cleanup and temporary runtime state for the current site.
	 */
	function lgre_clear_runtime_state_for_current_site() {
		delete_transient( 'lgre_recaptcha_enable_blocked_notice' );
		wp_clear_scheduled_hook( LGRE_CRON_CLEANUP_HOOK );
		delete_option( LGRE_OPTION_LOGIN_PROTECT_LOCK );
		delete_option( LGRE_OPTION_EVENT_LOG_LOCK );
	}
}

if ( ! function_exists( 'lgre_deactivate' ) ) {
	/**
	 * Clears runtime state during site or network deactivation.
	 *
	 * @param bool $network_wide Whether this is a multisite network deactivation.
	 */
	function lgre_deactivate( $network_wide = false ) {

		if ( $network_wide && is_multisite() && function_exists( 'get_sites' ) && function_exists( 'switch_to_blog' ) ) {
			$number = 200;
			$offset = 0;

			while ( true ) {
				$site_ids = get_sites(
					array(
						'network_id' => get_current_network_id(),
						'fields'     => 'ids',
						'number'     => $number,
						'offset'     => $offset,
					)
				);

				if ( empty( $site_ids ) || ! is_array( $site_ids ) ) {
					break;
				}

				foreach ( $site_ids as $site_id ) {
					switch_to_blog( (int) $site_id );
					lgre_clear_runtime_state_for_current_site();
					restore_current_blog();
				}

				if ( count( $site_ids ) < $number ) {
					break;
				}

				$offset += $number;
			}

			delete_site_transient( 'lgre_recaptcha_enable_blocked_notice' );
			return;
		}

		lgre_clear_runtime_state_for_current_site();

		if ( is_multisite() ) {
			delete_site_transient( 'lgre_recaptcha_enable_blocked_notice' );
		}
	}
}
register_deactivation_hook( LGRE_PLUGIN_FILE, 'lgre_deactivate' );
