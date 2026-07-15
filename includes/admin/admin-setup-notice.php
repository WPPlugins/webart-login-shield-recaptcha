<?php
/**
 * Admin setup/onboarding notice for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

if ( ! defined( 'LGRE_TEXT_DOMAIN' ) ) {
    define( 'LGRE_TEXT_DOMAIN', 'webart-login-shield-recaptcha' );
}

if ( ! defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ) {
    define( 'LGRE_SETTINGS_PAGE_SLUG', 'webart-login-shield-recaptcha' );
}

if ( ! class_exists( 'LGRE_Admin_Setup_Notice' ) ) {

    class LGRE_Admin_Setup_Notice {

        const META_DISMISSED = 'lgre_admin_setup_notice_dismissed';

        public function __construct() {
            add_action( 'admin_init', array( $this, 'handle_dismiss' ) );
            add_action( 'admin_notices', array( $this, 'render_notice' ) );
        }

        protected function get_required_capability() {
            return 'manage_options';
        }

        protected function get_settings_page_url() {
            return admin_url( 'admin.php?page=' . rawurlencode( LGRE_SETTINGS_PAGE_SLUG ) );
        }

        protected function is_plugin_settings_screen() {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $page = ( isset( $_GET['page'] ) && is_string( $_GET['page'] ) ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
            $page = substr( $page, 0, 100 );

            if ( LGRE_SETTINGS_PAGE_SLUG === $page ) {
                return true;
            }

            if ( function_exists( 'get_current_screen' ) ) {
                $screen = get_current_screen();
                if ( $screen && ! empty( $screen->id ) ) {
                    $screen_id = (string) $screen->id;
                    if ( false !== strpos( $screen_id, 'toplevel_page_' . LGRE_SETTINGS_PAGE_SLUG ) ) {
                        return true;
                    }
                }
            }

            return false;
        }

        public function handle_dismiss() {
            if ( ! is_admin() || is_network_admin() ) {
                return;
            }

            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $dismiss = ( isset( $_GET['lgre_setup_notice_dismiss'] ) && is_string( $_GET['lgre_setup_notice_dismiss'] ) ) ? sanitize_key( wp_unslash( $_GET['lgre_setup_notice_dismiss'] ) ) : '';
            $dismiss = substr( $dismiss, 0, 5 );

            if ( '1' !== $dismiss ) {
                return;
            }

            if ( ! current_user_can( $this->get_required_capability() ) ) {
                return;
            }

            check_admin_referer( 'lgre_dismiss_setup_notice' );

            update_user_meta( get_current_user_id(), self::META_DISMISSED, '1' );

            $redirect_url = wp_get_referer();
            if ( ! $redirect_url ) {
                $redirect_url = admin_url();
            }

            $redirect_url = remove_query_arg(
                array( 'lgre_setup_notice_dismiss', '_wpnonce' ),
                $redirect_url
            );

            wp_safe_redirect( $redirect_url );
            exit;
        }

        protected function is_dismissed() {
            $value = get_user_meta( get_current_user_id(), self::META_DISMISSED, true );
            return ( '1' === (string) $value );
        }

        protected function should_show_notice() {
            if ( is_network_admin() ) {
                return false;
            }

            if ( ! current_user_can( $this->get_required_capability() ) ) {
                return false;
            }

            if ( $this->is_dismissed() ) {
                return false;
            }

            if ( $this->is_plugin_settings_screen() ) {
                return false;
            }

            $recaptcha_v2_verified = ( defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED' ) )
                ? ( '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' ) )
                : false;

            $recaptcha_v3_verified = ( defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) )
                ? ( '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, '0' ) )
                : false;

            $recaptcha_verified = ( $recaptcha_v2_verified || $recaptcha_v3_verified );

            $login_protect_enabled = ( defined( 'LGRE_OPTION_LOGIN_PROTECT_ENABLED' ) )
                ? ( '1' === (string) get_option( LGRE_OPTION_LOGIN_PROTECT_ENABLED, '0' ) )
                : false;

            $advanced_section_enabled = ( defined( 'LGRE_OPTION_ADVANCED_SECTION_ENABLED' ) )
                ? ( '1' === (string) get_option( LGRE_OPTION_ADVANCED_SECTION_ENABLED, '0' ) )
                : false;

            return ! ( $recaptcha_verified || $login_protect_enabled || $advanced_section_enabled );
        }

        public function render_notice() {
            if ( ! $this->should_show_notice() ) {
                return;
            }

            $settings_url = $this->get_settings_page_url();

            $dismiss_url = wp_nonce_url(
                add_query_arg( 'lgre_setup_notice_dismiss', '1' ),
                'lgre_dismiss_setup_notice'
            );
            ?>
            <div class="notice notice-info is-dismissible lgre-setup-notice">
                <p>
                    <strong><?php esc_html_e( 'Web-Art Login Shield with reCAPTCHA is installed, but not configured yet.', 'webart-login-shield-recaptcha' ); ?></strong><br />
                    <?php esc_html_e( 'Open the plugin settings to enable reCAPTCHA and/or Login Protect. All protections are opt-in and disabled by default.', 'webart-login-shield-recaptcha' ); ?>
                </p>
                <p>
                    <a href="<?php echo esc_url( $settings_url ); ?>" class="button-primary">
                        <?php esc_html_e( 'Open plugin settings', 'webart-login-shield-recaptcha' ); ?>
                    </a>
                    <a href="<?php echo esc_url( $dismiss_url ); ?>" class="button-secondary">
                        <?php esc_html_e( 'Dismiss this notice', 'webart-login-shield-recaptcha' ); ?>
                    </a>
                </p>
            </div>
            <?php
        }
    }

    new LGRE_Admin_Setup_Notice();
}
