<?php
/**
 * Frontend & login assets for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}


if ( ! function_exists( 'lgre_is_elementor_login_frontend_ajax_enabled' ) ) {
    /**
     * Check whether the frontend Elementor Login AJAX flow is allowed to run.
     *
     * @return bool
     */
    function lgre_is_elementor_login_frontend_ajax_enabled() {
        if ( is_user_logged_in() ) {
            return false;
        }

        $recaptcha_enabled = '1' === (string) get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' )
            && lgre_is_recaptcha_enabled()
            && '' !== lgre_get_active_recaptcha_site_key();
        $login_protect_enabled = function_exists( 'lgre_login_protect_is_effectively_enabled' )
            && lgre_login_protect_is_effectively_enabled();

        return $recaptcha_enabled || $login_protect_enabled;
    }
}

/**
 * Enqueue scripts and styles for the Elementor Login widget (frontend).
 *
 * @return void
 */
function lgre_enqueue_elementor_login_assets() {
    $logout_redirect = lgre_get_logout_redirect_url();
    $logout_enabled  = is_user_logged_in()
        && '1' === (string) get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' )
        && '' !== $logout_redirect;

    if ( $logout_enabled ) {
        wp_enqueue_script(
            'lgre-frontend-logout',
            LGRE_PLUGIN_URL . 'assets/js/frontend-logout.js',
            array(),
            LGRE_VERSION,
            true
        );

        wp_localize_script(
            'lgre-frontend-logout',
            'LGRElementorLogoutRedirect',
            array(
                'logoutRedirect' => esc_url_raw( $logout_redirect ),
            )
        );

        return;
    }

    if ( ! lgre_is_elementor_login_frontend_ajax_enabled() ) {
        return;
    }

    $ip                                = lgre_get_client_ip();
    $elementor_recaptcha_enabled       = '1' === (string) get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' )
        && lgre_is_recaptcha_enabled()
        && '' !== lgre_get_active_recaptcha_site_key();
    $is_recaptcha_ip_whitelisted       = $elementor_recaptcha_enabled && lgre_is_recaptcha_ip_whitelisted( $ip );
    $initial_lockout                   = function_exists( 'lgre_get_login_protect_lockout_data_for_ip' ) ? lgre_get_login_protect_lockout_data_for_ip( $ip ) : array();
    $initial_lockout_message           = '';

    if ( ! empty( $initial_lockout ) ) {
        $initial_lockout_message = lgre_get_login_protect_message();
        if ( '' === trim( (string) $initial_lockout_message ) ) {
            $initial_lockout_message = __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
        }
    }

    $auth_config = array(
        'ajaxUrl'             => admin_url( 'admin-ajax.php' ),
        'ajaxAction'          => 'lgre_elementor_login',
        'lockoutStatusAction' => 'lgre_elementor_login_lockout_status',
        'nonce'               => wp_create_nonce( 'lgre_elementor_login' ),
        'loginErrorMessage'   => __( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
        'networkErrorMessage' => __( 'Could not contact the login server. Please try again.', 'webart-login-shield-recaptcha' ),
        'lockoutLabel'        => __( 'Try again in:', 'webart-login-shield-recaptcha' ),
        'lockoutMessage'      => __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' ),
        'initialLockout'      => ! empty( $initial_lockout ) ? array(
            'lockoutUntil'     => (int) $initial_lockout['lockout_until'],
            'serverNow'        => (int) $initial_lockout['server_now'],
            'remainingSeconds' => isset( $initial_lockout['remaining_seconds'] ) ? (int) $initial_lockout['remaining_seconds'] : max( 0, (int) $initial_lockout['lockout_until'] - (int) $initial_lockout['server_now'] ),
        ) : array(),
        'initialLockoutHtml'  => '' !== $initial_lockout_message ? '<div>' . esc_html( $initial_lockout_message ) . '</div>' : '',
    );

    if ( $elementor_recaptcha_enabled && lgre_is_recaptcha_v3() ) {
        $site_key = lgre_get_recaptcha_v3_site_key();

        wp_enqueue_script(
            'lgre-frontend-login-v3',
            LGRE_PLUGIN_URL . 'assets/js/frontend-login-v3.js',
            array(),
            LGRE_VERSION,
            true
        );

        wp_localize_script(
            'lgre-frontend-login-v3',
            'LGRElementorRecaptchaV3',
            array(
                'siteKey'        => sanitize_text_field( $site_key ),
                'action'         => 'wp_login',
                'logoutRedirect' => esc_url_raw( lgre_get_logout_redirect_url() ),
                'isWhitelisted'  => $is_recaptcha_ip_whitelisted ? '1' : '0',
                'errorMessage'   => __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
            ) + $auth_config
        );

        wp_enqueue_style(
            'lgre-frontend-login',
            LGRE_PLUGIN_URL . 'assets/css/frontend-login.css',
            array(),
            LGRE_VERSION
        );

        return;
    }

    $site_key = $elementor_recaptcha_enabled ? lgre_get_site_key() : '';

    wp_enqueue_script(
        'lgre-frontend-login',
        LGRE_PLUGIN_URL . 'assets/js/frontend-login.js',
        array(),
        LGRE_VERSION,
        true
    );

    $alignment = sanitize_key( (string) get_option( 'lgre_elementor_login_align', 'left' ) );
    if ( ! in_array( $alignment, array( 'left', 'center', 'right' ), true ) ) {
        $alignment = 'left';
    }

    wp_localize_script(
        'lgre-frontend-login',
        'LGRElementorRecaptcha',
        array(
            'siteKey'        => sanitize_text_field( $site_key ),
            'logoutRedirect' => esc_url_raw( lgre_get_logout_redirect_url() ),
            'alignment'      => $alignment,
            'isWhitelisted'  => $is_recaptcha_ip_whitelisted ? '1' : '0',
            'missingMessage' => __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' ),
        ) + $auth_config
    );

    wp_enqueue_style(
        'lgre-frontend-login',
        LGRE_PLUGIN_URL . 'assets/css/frontend-login.css',
        array(),
        LGRE_VERSION
    );
}
add_action( 'wp_enqueue_scripts', 'lgre_enqueue_elementor_login_assets', 20 ); // Priority 20 to let Elementor go first.

/**
 * Enqueue scripts and styles for Elementor Forms reCAPTCHA (frontend).
 *
 * @return void
 */
function lgre_enqueue_elementor_forms_assets() {

    if ( '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' ) ) {
        return;
    }

    if ( ! lgre_is_recaptcha_enabled() ) {
        return;
    }

    $ip = lgre_get_client_ip();
    if ( lgre_is_recaptcha_ip_whitelisted( $ip ) ) {
        return;
    }

    $deps = array();

    if ( lgre_is_recaptcha_v3() ) {
        $site_key = lgre_get_recaptcha_v3_site_key();
        if ( '' === $site_key ) {
            return;
        }

        wp_enqueue_script(
            'lgre-frontend-forms-v3',
            LGRE_PLUGIN_URL . 'assets/js/frontend-forms-v3.js',
            $deps,
            LGRE_VERSION,
            true
        );

        wp_localize_script(
            'lgre-frontend-forms-v3',
            'LGRElementorFormsRecaptchaV3',
            array(
                'siteKey' => sanitize_text_field( $site_key ),
                'action'  => 'elementor_form',
            )
        );

        return;
    }

    $site_key = lgre_get_site_key();
    if ( '' === $site_key ) {
        return;
    }

    $forms_script_path    = LGRE_PLUGIN_DIR . 'assets/js/frontend-forms.js';
    $forms_script_version = is_file( $forms_script_path ) ? LGRE_VERSION . '.' . (string) filemtime( $forms_script_path ) : LGRE_VERSION;

    wp_enqueue_script(
        'lgre-frontend-forms',
        LGRE_PLUGIN_URL . 'assets/js/frontend-forms.js',
        $deps,
        $forms_script_version,
        true
    );

    $alignment = sanitize_key( (string) get_option( 'lgre_elementor_forms_align', 'left' ) );
    if ( ! in_array( $alignment, array( 'left', 'center', 'right' ), true ) ) {
        $alignment = 'left';
    }

    wp_localize_script(
        'lgre-frontend-forms',
        'LGRElementorFormsRecaptcha',
        array(
            'siteKey'   => sanitize_text_field( $site_key ),
            'alignment' => $alignment,
        )
    );

    $forms_style_path    = LGRE_PLUGIN_DIR . 'assets/css/frontend-forms.css';
    $forms_style_version = is_file( $forms_style_path ) ? LGRE_VERSION . '.' . (string) filemtime( $forms_style_path ) : LGRE_VERSION;

    wp_enqueue_style(
        'lgre-frontend-forms',
        LGRE_PLUGIN_URL . 'assets/css/frontend-forms.css',
        array(),
        $forms_style_version
    );
}
add_action( 'wp_enqueue_scripts', 'lgre_enqueue_elementor_forms_assets', 20 );


/**
 * Enqueue scripts and styles for the default wp-login.php screen.
 *
 * @return void
 */
function lgre_enqueue_wp_login_assets() {

    if ( ! lgre_is_recaptcha_enabled() ) {
        return;
    }

    $site_key = lgre_get_active_recaptcha_site_key();
    if ( '' === $site_key ) {
        return;
    }

    $ip = lgre_get_client_ip();
    if ( lgre_is_recaptcha_ip_whitelisted( $ip ) ) {
        return;
    }

    if ( lgre_is_recaptcha_v3() ) {
        wp_enqueue_script(
            'lgre-google-recaptcha-login-v3',
            esc_url_raw( add_query_arg( 'render', rawurlencode( $site_key ), 'https://www.google.com/recaptcha/api.js' ) ),
            array(),
            LGRE_VERSION,
            true
        );

        wp_enqueue_script(
            'lgre-wp-login-v3',
            LGRE_PLUGIN_URL . 'assets/js/wp-login-v3.js',
            array( 'lgre-google-recaptcha-login-v3' ),
            LGRE_VERSION,
            true
        );

        wp_localize_script(
            'lgre-wp-login-v3',
            'LGREWpLoginRecaptchaV3',
            array(
                'siteKey' => sanitize_text_field( $site_key ),
                'action'  => 'wp_login',
            )
        );
    } else {
        wp_enqueue_script(
            'lgre-google-recaptcha-login',
            'https://www.google.com/recaptcha/api.js?render=explicit',
            array(),
            LGRE_VERSION,
            true
        );

        wp_enqueue_script(
            'lgre-wp-login',
            LGRE_PLUGIN_URL . 'assets/js/wp-login.js',
            array( 'lgre-google-recaptcha-login' ),
            LGRE_VERSION,
            true
        );

        wp_localize_script(
            'lgre-wp-login',
            'LGREWpLoginRecaptcha',
            array(
                'siteKey' => sanitize_text_field( $site_key ),
            )
        );
    }

    wp_enqueue_style(
        'lgre-wp-login',
        LGRE_PLUGIN_URL . 'assets/css/wp-login.css',
        array(),
        LGRE_VERSION
    );
}
add_action( 'login_enqueue_scripts', 'lgre_enqueue_wp_login_assets' );

if ( ! function_exists( 'lgre_get_login_protect_lockout_data_for_ip' ) ) {
    /**
     * Get Login Protect lockout data for a specific IP.
     *
     * @param string $ip IP address.
     * @return array{lockout_until:int,server_now:int,remaining_seconds:int}
     */
    function lgre_get_login_protect_lockout_data_for_ip( $ip ) {
        if ( ! function_exists( 'lgre_login_protect_is_effectively_enabled' ) || ! lgre_login_protect_is_effectively_enabled() ) {
            return array();
        }

        $ip = is_string( $ip ) ? trim( $ip ) : '';
        if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return array();
        }

        if ( function_exists( 'lgre_is_ip_whitelisted_for_login_protect' ) && lgre_is_ip_whitelisted_for_login_protect( $ip ) ) {
            return array();
        }

        if ( ! function_exists( 'lgre_get_raw_login_protect_state' ) || ! function_exists( 'lgre_is_ip_currently_locked' ) ) {
            return array();
        }

        $state = lgre_get_raw_login_protect_state();
        if ( ! is_array( $state ) ) {
            return array();
        }

        if ( ! lgre_is_ip_currently_locked( $ip, $state ) ) {
            return array();
        }

        $lockout_until = ( isset( $state[ $ip ] ) && is_array( $state[ $ip ] ) && isset( $state[ $ip ]['lockout_until'] ) ) ? (int) $state[ $ip ]['lockout_until'] : 0;
        $server_now    = (int) time();

        if ( $lockout_until <= $server_now ) {
            return array();
        }

        $remaining_seconds = max( 0, (int) ( $lockout_until - $server_now ) );

        return array(
            'lockout_until'     => $lockout_until,
            'server_now'        => $server_now,
            'remaining_seconds' => (int) $remaining_seconds,
        );
    }
}

if ( ! function_exists( 'lgre_get_login_protect_lockout_data_for_current_ip' ) ) {
    /**
     * Get Login Protect lockout data for the current IP (login screen only).
     *
     * @return array{lockout_until:int,server_now:int,remaining_seconds:int}
     */
    function lgre_get_login_protect_lockout_data_for_current_ip() {
        // Do not show lockout UI on non-login wp-login actions (lostpassword/resetpass/register, etc.).
        $action = '';
        // phpcs:disable WordPress.Security.NonceVerification.Recommended
        // Reading wp-login.php routing parameter only to decide whether to display lockout UI; no state change occurs here.
        if ( isset( $_GET['action'] ) ) {
            $action = sanitize_key( wp_unslash( $_GET['action'] ) );
            if ( strlen( $action ) > 40 ) {
                $action = substr( $action, 0, 40 );
            }
        }
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        if ( '' !== $action && in_array( $action, array( 'lostpassword', 'retrievepassword', 'resetpass', 'rp', 'register' ), true ) ) {
            return array();
        }

        if ( ! function_exists( 'lgre_get_client_ip' ) ) {
            return array();
        }

        return lgre_get_login_protect_lockout_data_for_ip( lgre_get_client_ip() );
    }
}

/**
 * Enqueue Login Protect lockout UI assets on wp-login (independent of reCAPTCHA).
 *
 * @return void
 */
function lgre_enqueue_login_protect_lockout_assets() {
    $lockout = lgre_get_login_protect_lockout_data_for_current_ip();
    if ( empty( $lockout ) ) {
        return;
    }

    if ( ! wp_script_is( 'lgre-wp-login', 'enqueued' ) ) {
        wp_enqueue_script(
            'lgre-wp-login',
            LGRE_PLUGIN_URL . 'assets/js/wp-login.js',
            array(),
            LGRE_VERSION,
            true
        );
    }

    wp_localize_script(
        'lgre-wp-login',
        'LGRELoginProtectLockout',
        array(
            'lockoutUntil' => (int) $lockout['lockout_until'],
            'serverNow'    => (int) $lockout['server_now'],
            'label'        => __( 'Try again in:', 'webart-login-shield-recaptcha' ),
        )
    );

    if ( ! wp_style_is( 'lgre-wp-login', 'enqueued' ) ) {
        wp_enqueue_style(
            'lgre-wp-login',
            LGRE_PLUGIN_URL . 'assets/css/wp-login.css',
            array(),
            LGRE_VERSION
        );
    }
}
add_action( 'login_enqueue_scripts', 'lgre_enqueue_login_protect_lockout_assets', 11 );

/**
 * Add Login Protect lockout countdown notice on the login screen.
 *
 * @param string $message Existing login message HTML.
 * @return string
 */
function lgre_login_protect_lockout_login_message( $message ) {
    $lockout = lgre_get_login_protect_lockout_data_for_current_ip();
    if ( empty( $lockout ) ) {
        return $message;
    }

    $remaining = isset( $lockout['remaining_seconds'] ) ? absint( $lockout['remaining_seconds'] ) : 0;
    $minutes   = (int) floor( $remaining / 60 );
    $seconds   = (int) ( $remaining % 60 );
    $mmss      = sprintf( '%02d:%02d', $minutes, $seconds );

    $label = __( 'Try again in:', 'webart-login-shield-recaptcha' );

    $message .= '<div class="message lgre-login-protect-lockout-message"><p>' . esc_html( $label ) . ' <strong><span id="lgre-login-protect-countdown" data-lockout-until="' . esc_attr( (string) (int) $lockout['lockout_until'] ) . '" data-server-now="' . esc_attr( (string) (int) $lockout['server_now'] ) . '" data-remaining-seconds="' . esc_attr( (string) $remaining ) . '">' . esc_html( $mmss ) . '</span></strong></p></div>';

    return $message;
}
add_filter( 'login_message', 'lgre_login_protect_lockout_login_message', 20, 1 );

if ( ! function_exists( 'lgre_elementor_login_error_html' ) ) {
    /**
     * Build safe login error HTML for frontend Elementor Login responses.
     *
     * @param WP_Error $error Error object returned by WordPress authentication.
     * @return string
     */
    function lgre_elementor_login_error_html( WP_Error $error ) {
        $messages = $error->get_error_messages();

        if ( empty( $messages ) ) {
            $messages = array( __( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ) );
        }

        $allowed_html = array(
            'a'      => array(
                'href'  => true,
                'title' => true,
                'rel'   => true,
            ),
            'br'     => array(),
            'em'     => array(),
            'strong' => array(),
        );

        $html = '';

        foreach ( $messages as $message ) {
            $message = is_string( $message ) ? $message : '';
            if ( '' === trim( wp_strip_all_tags( $message ) ) ) {
                continue;
            }

            $html .= '<div>' . wp_kses( $message, $allowed_html ) . '</div>';
        }

        if ( '' === $html ) {
            $html = '<div>' . esc_html__( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ) . '</div>';
        }

        return $html;
    }
}

if ( ! function_exists( 'lgre_get_elementor_login_redirect_url' ) ) {
    /**
     * Resolve a safe post-login redirect URL for Elementor Login AJAX.
     *
     * @param WP_User $user Authenticated user.
     * @return string
     */
    function lgre_get_elementor_login_redirect_url( WP_User $user ) {
        /*
         * The AJAX handler verifies the request nonce before calling this helper.
         * Reject malformed array input before unslashing and sanitizing the URL.
         */
        // phpcs:disable WordPress.Security.NonceVerification.Missing,WordPress.Security.NonceVerification.Recommended
        $requested_redirect_to = ( isset( $_POST['redirect_to'] ) && is_string( $_POST['redirect_to'] ) )
            ? esc_url_raw( wp_unslash( $_POST['redirect_to'] ) )
            : '';
        // phpcs:enable WordPress.Security.NonceVerification.Missing,WordPress.Security.NonceVerification.Recommended
        $redirect_to = '' !== $requested_redirect_to ? $requested_redirect_to : admin_url();

        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- This intentionally mirrors the WordPress core login_redirect filter.
        $redirect_to = apply_filters( 'login_redirect', $redirect_to, $requested_redirect_to, $user );
        $redirect_to = wp_validate_redirect( $redirect_to, admin_url() );

        return $redirect_to;
    }
}

if ( ! function_exists( 'lgre_ajax_elementor_login' ) ) {
    /**
     * Handle Elementor Login submissions on the frontend without redirecting to wp-login.php.
     *
     * @return void
     */
    function lgre_ajax_elementor_login() {
        if ( ! wp_doing_ajax() ) {
            wp_send_json_error(
                array(
                    'html'    => '<div>' . esc_html__( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ) . '</div>',
                    'message' => __( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
                ),
                400
            );
        }

        if ( ! check_ajax_referer( 'lgre_elementor_login', 'nonce', false ) ) {
            wp_send_json_error(
                array(
                    'html'    => '<div>' . esc_html__( 'Session expired. Please reload the page and try again.', 'webart-login-shield-recaptcha' ) . '</div>',
                    'message' => __( 'Session expired. Please reload the page and try again.', 'webart-login-shield-recaptcha' ),
                ),
                403
            );
        }

        $method = '';
        if ( isset( $_SERVER['REQUEST_METHOD'] ) ) {
            $method = strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
        }

        if ( 'POST' !== $method ) {
            wp_send_json_error(
                array(
                    'html'    => '<div>' . esc_html__( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ) . '</div>',
                    'message' => __( 'Login request could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
                ),
                405
            );
        }

        if ( ! lgre_is_elementor_login_frontend_ajax_enabled() ) {
            wp_send_json_error(
                array(
                    'html'    => '<div>' . esc_html__( 'Access denied', 'webart-login-shield-recaptcha' ) . '</div>',
                    'message' => __( 'Access denied', 'webart-login-shield-recaptcha' ),
                ),
                403
            );
        }

        if ( ! defined( 'LGRE_ELEMENTOR_LOGIN_AJAX' ) ) {
            define( 'LGRE_ELEMENTOR_LOGIN_AJAX', true );
        }
        if ( ! defined( 'LGRE_SERVING_LOGIN_PROXY' ) ) {
            define( 'LGRE_SERVING_LOGIN_PROXY', true );
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The AJAX login handler verifies the request nonce before reading credentials.
        $username = isset( $_POST['log'] ) ? sanitize_text_field( wp_unslash( $_POST['log'] ) ) : '';

        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Password credentials must be passed verbatim to wp_signon(); length is bounded below.
        $password = isset( $_POST['pwd'] ) ? wp_unslash( $_POST['pwd'] ) : '';

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The AJAX login handler verifies the request nonce before reading this flag.
        $remember_raw = isset( $_POST['rememberme'] ) ? sanitize_text_field( wp_unslash( $_POST['rememberme'] ) ) : '';

        $password = is_string( $password ) ? $password : '';
        $remember = '' !== $remember_raw && '0' !== $remember_raw && 'false' !== strtolower( $remember_raw );

        $username = substr( $username, 0, 100 );
        $password = substr( $password, 0, 4096 );

        $_POST['log'] = $username;
        $_POST['pwd'] = $password;

        $user = wp_signon(
            array(
                'user_login'    => $username,
                'user_password' => $password,
                'remember'      => (bool) $remember,
            ),
            is_ssl()
        );

        $ip      = function_exists( 'lgre_get_client_ip' ) ? lgre_get_client_ip() : '';
        $lockout = function_exists( 'lgre_get_login_protect_lockout_data_for_ip' ) ? lgre_get_login_protect_lockout_data_for_ip( $ip ) : array();

        if ( is_wp_error( $user ) ) {
            $html     = lgre_elementor_login_error_html( $user );
            $response = array(
                'html'    => $html,
                'message' => wp_strip_all_tags( $html ),
                'locked'  => ! empty( $lockout ),
            );

            if ( ! empty( $lockout ) ) {
                $remaining_seconds = isset( $lockout['remaining_seconds'] ) ? absint( $lockout['remaining_seconds'] ) : max( 0, (int) $lockout['lockout_until'] - (int) $lockout['server_now'] );
                $minutes           = (int) floor( $remaining_seconds / 60 );
                $seconds           = (int) ( $remaining_seconds % 60 );
                $mmss              = sprintf( '%02d:%02d', $minutes, $seconds );
                $lockout_label     = __( 'Try again in:', 'webart-login-shield-recaptcha' );

                $html .= '<div class="lgre-login-lockout-line">' . esc_html( $lockout_label ) . ' <strong><span class="lgre-login-lockout-countdown" data-lockout-until="' . esc_attr( (string) (int) $lockout['lockout_until'] ) . '" data-server-now="' . esc_attr( (string) (int) $lockout['server_now'] ) . '" data-remaining-seconds="' . esc_attr( (string) $remaining_seconds ) . '">' . esc_html( $mmss ) . '</span></strong></div>';

                $response['html'] = $html;
                $response['lockout'] = array(
                    'lockoutUntil'     => (int) $lockout['lockout_until'],
                    'serverNow'        => (int) $lockout['server_now'],
                    'remainingSeconds' => (int) $remaining_seconds,
                );
                $response['lockoutLabel'] = $lockout_label;
            }

            wp_send_json_error( $response, ! empty( $lockout ) ? 429 : 200 );
        }

        wp_send_json_success(
            array(
                'redirect' => esc_url_raw( lgre_get_elementor_login_redirect_url( $user ) ),
            )
        );
    }
}
add_action( 'wp_ajax_nopriv_lgre_elementor_login', 'lgre_ajax_elementor_login' );
add_action( 'wp_ajax_lgre_elementor_login', 'lgre_ajax_elementor_login' );


if ( ! function_exists( 'lgre_ajax_elementor_login_lockout_status' ) ) {
    /**
     * Return the current Login Protect lockout status for the visitor IP.
     *
     * @return void
     */
    function lgre_ajax_elementor_login_lockout_status() {
        if ( ! check_ajax_referer( 'lgre_elementor_login', 'nonce', false ) ) {
            wp_send_json_error(
                array(
                    'locked' => false,
                ),
                403
            );
        }

        $method = '';
        if ( isset( $_SERVER['REQUEST_METHOD'] ) ) {
            $method = strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
        }

        if ( 'POST' !== $method ) {
            wp_send_json_error(
                array(
                    'locked' => false,
                ),
                405
            );
        }

        if ( ! lgre_is_elementor_login_frontend_ajax_enabled() ) {
            wp_send_json_error(
                array(
                    'locked' => false,
                ),
                403
            );
        }

        if ( ! headers_sent() ) {
            nocache_headers();
        }

        $ip      = function_exists( 'lgre_get_client_ip' ) ? lgre_get_client_ip() : '';
        $lockout = function_exists( 'lgre_get_login_protect_lockout_data_for_ip' ) ? lgre_get_login_protect_lockout_data_for_ip( $ip ) : array();

        if ( empty( $lockout ) ) {
            wp_send_json_success(
                array(
                    'locked' => false,
                )
            );
        }

        $remaining_seconds = isset( $lockout['remaining_seconds'] ) ? absint( $lockout['remaining_seconds'] ) : max( 0, (int) $lockout['lockout_until'] - (int) $lockout['server_now'] );

        wp_send_json_success(
            array(
                'locked'  => true,
                'lockout' => array(
                    'lockoutUntil'     => (int) $lockout['lockout_until'],
                    'serverNow'        => (int) $lockout['server_now'],
                    'remainingSeconds' => (int) $remaining_seconds,
                ),
            )
        );
    }
}
add_action( 'wp_ajax_nopriv_lgre_elementor_login_lockout_status', 'lgre_ajax_elementor_login_lockout_status' );
add_action( 'wp_ajax_lgre_elementor_login_lockout_status', 'lgre_ajax_elementor_login_lockout_status' );

/**
 * Server-side reCAPTCHA validation for Elementor Forms.
 *
 * IMPORTANT:
 * This MUST run during the validation phase to stop submission.
 * Hooking into "new_record" is too late (emails/webhooks may already fire).
 *
 * @param mixed $record  Form record object (Elementor Pro).
 * @param mixed $handler Ajax handler object (Elementor Pro).
 * @return void
 */
function lgre_elementor_forms_validate_recaptcha( $record, $handler ) {

    if ( '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' ) ) {
        return;
    }

    
    $method = '';
    if ( isset( $_SERVER['REQUEST_METHOD'] ) ) {
        
        $method = strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
    }
    if ( 'POST' !== $method ) {
        return;
    }

    
    // If Elementor form already has a native Recaptcha field (V2 or V3), do not interfere.
    if ( is_object( $record ) && method_exists( $record, 'get' ) ) {
        $raw_fields = $record->get( 'fields' );
        if ( is_array( $raw_fields ) ) {
            foreach ( $raw_fields as $field ) {
                if ( isset( $field['type'] ) && in_array( $field['type'], array( 'recaptcha', 'recaptcha_v3' ), true ) ) {
                    return;
                }
            }
        }
    }

    if ( ! lgre_is_recaptcha_enabled() ) {
        return;
    }

    $ip = lgre_get_client_ip();

    if ( lgre_is_recaptcha_ip_whitelisted( $ip ) ) {
        lgre_log_event(
            'captcha_skipped_whitelist',
            array(
                'ip'       => $ip,
                'username' => '',
                'source'   => 'elementor-form',
            )
        );
        return;
    }

    /**
     * Elementor Forms validation does not expose a stable plugin-specific nonce for this custom token.
     * We only READ POST values (no state changes) to validate reCAPTCHA with Google.
     */
    // phpcs:disable WordPress.Security.NonceVerification.Missing
    $status        = isset( $_POST['lgre_recaptcha_status'] ) ? sanitize_text_field( wp_unslash( $_POST['lgre_recaptcha_status'] ) ) : '';
    $token_present = isset( $_POST['g-recaptcha-response'] );
    $token         = $token_present ? sanitize_text_field( wp_unslash( $_POST['g-recaptcha-response'] ) ) : '';
    // phpcs:enable WordPress.Security.NonceVerification.Missing

    if ( strlen( $status ) > 50 ) {
        $status = substr( $status, 0, 50 );
    }
    
    if ( strlen( $token ) > 8192 ) {
        $token = substr( $token, 0, 8192 );
    }

    if ( lgre_is_recaptcha_v3() ) {
        $generic_user_message = __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' );

        if ( 'widget_error' === $status ) {
            if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
                $handler->add_error( 'lgre_recaptcha', $generic_user_message );
            }
            if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
                $handler->add_error_message( $generic_user_message );
            }

            lgre_log_event(
                'captcha_failed',
                array(
                    'ip'       => $ip,
                    'username' => '',
                    'source'   => 'elementor-form',
                )
            );

            return;
        }

        if ( ! $token_present || '' === $token ) {
            $message = __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' );

            if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
                $handler->add_error( 'lgre_recaptcha', $message );
            }
            if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
                $handler->add_error_message( $message );
            }

            lgre_log_event(
                'captcha_missing',
                array(
                    'ip'       => $ip,
                    'username' => '',
                    'source'   => 'elementor-form',
                )
            );

            return;
        }

        $site_key    = lgre_get_recaptcha_v3_site_key();
        $secret_key  = lgre_get_recaptcha_v3_secret_key();
        $v3_verified = ( defined( 'LGRE_OPTION_RECAPTCHA_V3_VERIFIED' ) && '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, '0' ) );

        if ( '' === $site_key || '' === $secret_key || ! $v3_verified ) {
            $issue_message = __( 'reCAPTCHA configuration error. Please check your keys and allowed domains.', 'webart-login-shield-recaptcha' );

            lgre_maybe_set_last_recaptcha_issue( 'config_error', $issue_message );

            if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
                $handler->add_error( 'lgre_recaptcha', $generic_user_message );
            }
            if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
                $handler->add_error_message( $generic_user_message );
            }

            lgre_log_event(
                'captcha_failed',
                array(
                    'ip'       => $ip,
                    'username' => '',
                    'source'   => 'elementor-form',
                )
            );

            return;
        }

        $verify_result = lgre_verify_recaptcha_v3_response(
            $token,
            $secret_key,
            'elementor_form',
            lgre_get_recaptcha_v3_score_threshold(),
            $ip
        );

        if ( ! empty( $verify_result['success'] ) ) {
            return;
        }

        $error_codes = array();
        if ( isset( $verify_result['error_codes'] ) && is_array( $verify_result['error_codes'] ) ) {
            $error_codes = array_map( 'sanitize_key', $verify_result['error_codes'] );
        }

        if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
            $handler->add_error( 'lgre_recaptcha', $generic_user_message );
        }
        if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
            $handler->add_error_message( $generic_user_message );
        }

        if ( in_array( 'missing-input', $error_codes, true ) || in_array( 'missing-input-response', $error_codes, true ) ) {
            lgre_log_event(
                'captcha_missing',
                array(
                    'ip'       => $ip,
                    'username' => '',
                    'source'   => 'elementor-form',
                )
            );
            return;
        }

        lgre_log_event(
            'captcha_failed',
            array(
                'ip'       => $ip,
                'username' => '',
                'source'   => 'elementor-form',
            )
        );

        return;
    }

    $site_key = lgre_get_site_key();
    if ( '' === $site_key ) {
        $message = __( 'reCAPTCHA configuration error. Site key is missing.', 'webart-login-shield-recaptcha' );

        lgre_maybe_set_last_recaptcha_issue( 'config_error', $message );

        if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
            $handler->add_error( 'lgre_recaptcha', $message );
        }
        if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
            $handler->add_error_message( $message );
        }

        lgre_log_event(
            'captcha_failed',
            array(
                'ip'       => $ip,
                'username' => '',
                'source'   => 'elementor-form',
            )
        );

        return;
    }

    $secret_key = lgre_get_secret_key();
    if ( '' === $secret_key ) {
        $message = __( 'reCAPTCHA configuration error. Secret key is missing.', 'webart-login-shield-recaptcha' );

        lgre_maybe_set_last_recaptcha_issue( 'config_error', $message );

        if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
            $handler->add_error( 'lgre_recaptcha', $message );
        }
        if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
            $handler->add_error_message( $message );
        }

        lgre_log_event(
            'captcha_failed',
            array(
                'ip'       => $ip,
                'username' => '',
                'source'   => 'elementor-form',
            )
        );

        return;
    }

    if ( 'widget_error' === $status ) {
        $message = __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' );

        if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
            $handler->add_error( 'lgre_recaptcha', $message );
        }
        if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
            $handler->add_error_message( $message );
        }

        lgre_log_event(
            'captcha_failed',
            array(
                'ip'       => $ip,
                'username' => '',
                'source'   => 'elementor-form',
            )
        );

        return;
    }

    $verify_result = lgre_verify_recaptcha_response( $token, $ip, $token_present );

    if ( ! is_wp_error( $verify_result ) ) {
        return;
    }

    $error_code = $verify_result->get_error_code();
    $message    = $verify_result->get_error_message();

    if ( is_object( $handler ) && method_exists( $handler, 'add_error' ) ) {
        $handler->add_error( 'lgre_recaptcha', $message );
    }
    if ( is_object( $handler ) && method_exists( $handler, 'add_error_message' ) ) {
        $handler->add_error_message( $message );
    }

    if ( 'lgre_recaptcha_missing' === $error_code ) {
        lgre_log_event(
            'captcha_missing',
            array(
                'ip'       => $ip,
                'username' => '',
                'source'   => 'elementor-form',
            )
        );
        return;
    }

    lgre_log_event(
        'captcha_failed',
        array(
            'ip'       => $ip,
            'username' => '',
            'source'   => 'elementor-form',
        )
    );
}

/**
 * Attach Elementor Forms reCAPTCHA validation only when Elementor Pro is loaded.
 *
 * @return void
 */
function lgre_maybe_hook_elementor_forms_recaptcha() {
    if ( ! did_action( 'elementor_pro/init' ) ) {
        return;
    }

    if ( false === has_action( 'elementor_pro/forms/validation', 'lgre_elementor_forms_validate_recaptcha' ) ) {
        add_action( 'elementor_pro/forms/validation', 'lgre_elementor_forms_validate_recaptcha', 10, 2 );
    }
}
add_action( 'elementor_pro/init', 'lgre_maybe_hook_elementor_forms_recaptcha', 20 );
add_action( 'init', 'lgre_maybe_hook_elementor_forms_recaptcha', 20 );
