<?php
/**
 * Plugin Name:  Web-Art Login Shield with reCAPTCHA
 * Description:  Lightweight security plugin that protects WordPress and Elementor login forms with Google reCAPTCHA v2 and optional IP-based Login Protect.
 * Version:      1.1.1
 * Requires at least: 5.8
 * Tested up to: 7.0
 * Requires PHP: 7.4
 * Author:       Web-Art Creative Design
 * Author URI:   https://www.web-art.net.pl/
 * License:      GPLv2 or later
 * License URI:  https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:  webart-login-shield-recaptcha
 * Domain Path:  /languages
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
    define( 'LGRE_VERSION', '1.1.1' );
}

if ( ! defined( 'LGRE_TEXT_DOMAIN' ) ) {
    define( 'LGRE_TEXT_DOMAIN', 'webart-login-shield-recaptcha' );
}

if ( ! defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ) {
    define( 'LGRE_SETTINGS_PAGE_SLUG', 'webart-login-shield-recaptcha' );
}

if ( ! function_exists( 'lgre_is_config_flag_enabled' ) ) {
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

/**
 * Safe module loader.
 *
 * Prevents path traversal and ensures resolved path stays inside plugin dir.
 *
 * @param string $relative_path Path relative to plugin root, e.g. 'includes/helpers.php'.
 * @return bool True when loaded, false otherwise.
 */
if ( ! function_exists( 'lgre_require_module' ) ) {
    function lgre_require_module( $relative_path ) {
        $relative_path = (string) $relative_path;
        $relative_path = ltrim( $relative_path, "/\\" );

        if ( '' === $relative_path ) {
            return false;
        }

        $base = realpath( LGRE_PLUGIN_DIR );
        if ( false === $base ) {
            return false;
        }
        $base = rtrim( $base, "/\\" ) . DIRECTORY_SEPARATOR;

        $path_candidate = LGRE_PLUGIN_DIR . str_replace( array( '\\', '/' ), DIRECTORY_SEPARATOR, $relative_path );
        $real           = realpath( $path_candidate );

        if ( false === $real ) {
            return false;
        }

        $real = rtrim( $real, "/\\" );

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

if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) ) {
    define( 'LGRE_OPTION_RECAPTCHA_VERIFIED', 'lgre_recaptcha_verified' );
}
if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ) {
    define( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT', 'lgre_recaptcha_verified_fingerprint' );
}

if ( ! defined( 'LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED' ) ) {
    define( 'LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED', 'lgre_elementor_login_recaptcha_enabled' );
}
if ( ! defined( 'LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED' ) ) {
    define( 'LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED', 'lgre_elementor_forms_recaptcha_enabled' );
}

if ( ! defined( 'LGRE_OPTION_LOGIN_URL' ) ) {
    define( 'LGRE_OPTION_LOGIN_URL', 'lgre_login_page_url' );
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

if ( ! defined( 'LGRE_OPTION_IP_BLOCKLIST_ENABLED' ) ) {
    define( 'LGRE_OPTION_IP_BLOCKLIST_ENABLED', 'lgre_ip_blocklist_enabled' );
}
if ( ! defined( 'LGRE_OPTION_IP_BLOCKLIST' ) ) {
    define( 'LGRE_OPTION_IP_BLOCKLIST', 'lgre_ip_blocklist' );
}

/**
 * Get request IP address safely.
 *
 * IMPORTANT: Uses REMOTE_ADDR only by default (does not trust X-Forwarded-For).
 *
 * @return string Validated IP or empty string.
 */
if ( ! function_exists( 'lgre_get_request_ip' ) ) {
    function lgre_get_request_ip() {
        $ip = '';

        $raw = filter_input( INPUT_SERVER, 'REMOTE_ADDR', FILTER_UNSAFE_RAW );

        if ( ! is_string( $raw ) || '' === $raw ) {
            $env = getenv( 'REMOTE_ADDR' );
            if ( is_string( $env ) ) {
                $raw = $env;
            }
        }

        if ( is_string( $raw ) ) {
            $raw = wp_unslash( $raw );
            $raw = sanitize_text_field( $raw );
            $raw = substr( $raw, 0, 45 );
            $ip  = $raw;
        }

        /**
         * Allow integrators to override IP detection in trusted proxy environments.
         *
         * @param string $ip Current IP (REMOTE_ADDR by default).
         */
        $ip = apply_filters( 'lgre_request_ip', $ip );

        $ip = is_string( $ip ) ? substr( trim( $ip ), 0, 45 ) : '';

        if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return '';
        }

        return $ip;
    }
}

/**
 * Parse blocklist textarea to a normalized list of IPs.
 *
 * Supports:
 * - One IP per line
 * - Optional note format: IP | reason
 *
 * @param string $raw Raw option value.
 * @return string[] List of validated IPs.
 */
if ( ! function_exists( 'lgre_parse_ip_blocklist' ) ) {
    function lgre_parse_ip_blocklist( $raw ) {
        $raw = is_string( $raw ) ? $raw : '';
        $raw = str_replace( array( "\r\n", "\r" ), "\n", $raw );

        // HARDENING: Protect against oversized option payloads.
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

            // Allow comments.
            if ( 0 === strpos( $line, '#' ) ) {
                continue;
            }

            // Support optional note: IP | reason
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

/**
 * Enforce site-wide IP blocklist early.
 *
 * @return void
 */
if ( ! function_exists( 'lgre_maybe_block_by_ip_blocklist' ) ) {
    function lgre_maybe_block_by_ip_blocklist() {

        // Do not interfere with WP-CLI.
        if ( defined( 'WP_CLI' ) && WP_CLI ) {
            return;
        }

        // Do not break cron/background tasks unexpectedly.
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

        if ( in_array( $ip, $list, true ) ) {

            if ( ! headers_sent() ) {
                status_header( 403 );
                nocache_headers();
            }

            if ( function_exists( 'wp_die' ) ) {
                wp_die(
                    esc_html__( 'Access denied.', 'webart-login-shield-recaptcha' ),
                    esc_html__( 'Access denied', 'webart-login-shield-recaptcha' ),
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

/**
 * Bootstrap modules.
 *
 * @return void
 */
if ( ! function_exists( 'lgre_bootstrap_modules' ) ) {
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

        if ( ! is_admin() || wp_doing_ajax() ) {
            lgre_require_module( 'includes/frontend.php' );
        }

        if ( is_admin() ) {
            lgre_require_module( 'includes/admin-bootstrap.php' );
        }
    }
}
add_action( 'plugins_loaded', 'lgre_bootstrap_modules', 0 );

/**
 * Plugin activation.
 */
if ( ! function_exists( 'lgre_activate' ) ) {
    function lgre_activate() {

        // HARDENING: Verify permissions
        if ( ! current_user_can( 'activate_plugins' ) ) {
            return;
        }

        $missing = '__lgre_missing__';

        if ( $missing === get_option( LGRE_OPTION_LOGIN_PROTECT_STATE, $missing ) ) {
            add_option( LGRE_OPTION_LOGIN_PROTECT_STATE, array(), '', 'no' );
        }
        if ( $missing === get_option( LGRE_OPTION_EVENT_LOG, $missing ) ) {
            add_option( LGRE_OPTION_EVENT_LOG, array(), '', 'no' );
        }
        if ( $missing === get_option( LGRE_OPTION_RECAPTCHA_VERIFIED, $missing ) ) {
            add_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0', '', 'no' );
        }
        if ( $missing === get_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, $missing ) ) {
            add_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, '', '', 'no' );
        }

        if ( $missing === get_option( LGRE_OPTION_IP_BLOCKLIST_ENABLED, $missing ) ) {
            add_option( LGRE_OPTION_IP_BLOCKLIST_ENABLED, '0', '', 'no' );
        }
        if ( $missing === get_option( LGRE_OPTION_IP_BLOCKLIST, $missing ) ) {
            add_option( LGRE_OPTION_IP_BLOCKLIST, '', '', 'no' );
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

        $ip_blocklist_enabled_value = (string) get_option( LGRE_OPTION_IP_BLOCKLIST_ENABLED, '0' );
        $ip_blocklist_enabled_value = ( '1' === $ip_blocklist_enabled_value ) ? '1' : '0';
        update_option( LGRE_OPTION_IP_BLOCKLIST_ENABLED, $ip_blocklist_enabled_value, false );

        $ip_blocklist_value = (string) get_option( LGRE_OPTION_IP_BLOCKLIST, '' );
        update_option( LGRE_OPTION_IP_BLOCKLIST, $ip_blocklist_value, false );
    }
}
register_activation_hook( LGRE_PLUGIN_FILE, 'lgre_activate' );

/**
 * Plugin deactivation.
 *
 * @return void
 */
if ( ! function_exists( 'lgre_deactivate' ) ) {
    function lgre_deactivate() {
        
        // HARDENING: Verify permissions
        if ( ! current_user_can( 'activate_plugins' ) ) {
            return;
        }

        delete_transient( 'lgre_recaptcha_enable_blocked_notice' );

        if ( is_multisite() ) {
            delete_site_transient( 'lgre_recaptcha_enable_blocked_notice' );
        }
    }
}
register_deactivation_hook( LGRE_PLUGIN_FILE, 'lgre_deactivate' );
