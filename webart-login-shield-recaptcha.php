<?php
/**
 * Plugin Name:  Web-Art Login Shield with reCAPTCHA
 * Description:  Lightweight security plugin that protects WordPress and Elementor login forms with Google reCAPTCHA v2 and optional IP-based Login Protect.
 * Version:      1.0.1
 * Requires at least: 5.8
 * Tested up to: 6.9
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
    define( 'LGRE_VERSION', '1.0.1' );
}

if ( ! defined( 'LGRE_TEXT_DOMAIN' ) ) {
    define( 'LGRE_TEXT_DOMAIN', 'webart-login-shield-recaptcha' );
}

if ( ! defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ) {
    define( 'LGRE_SETTINGS_PAGE_SLUG', 'webart-login-shield-recaptcha' );
}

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