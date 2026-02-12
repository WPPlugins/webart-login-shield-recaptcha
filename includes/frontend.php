<?php
/**
 * Frontend & login assets for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Helper: Check if reCAPTCHA script is already enqueued by Elementor or others.
 *
 * @return bool
 */
function lgre_is_recaptcha_script_enqueued() {
    return wp_script_is( 'elementor-recaptcha', 'enqueued' )
        || wp_script_is( 'elementor-pro-recaptcha', 'enqueued' )
        || wp_script_is( 'google-recaptcha', 'enqueued' )
        || wp_script_is( 'recaptcha', 'enqueued' );
}

/**
 * Enqueue scripts and styles for the Elementor Login widget (frontend).
 *
 * @return void
 */
function lgre_enqueue_elementor_login_assets() {

    if ( ! lgre_is_recaptcha_enabled() ) {
        return;
    }

    $site_key = lgre_get_site_key();
    if ( '' === $site_key ) {
        return;
    }

    $elementor_login_enabled = get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' );
    if ( '1' !== (string) $elementor_login_enabled ) {
        return;
    }

    $ip                          = lgre_get_client_ip();
    $is_recaptcha_ip_whitelisted = lgre_is_recaptcha_ip_whitelisted( $ip );
    $deps                        = array();

    // Conflict Check: Only load Google API if not already present.
    if ( ! $is_recaptcha_ip_whitelisted && ! lgre_is_recaptcha_script_enqueued() ) {
        wp_enqueue_script(
            'lgre-google-recaptcha',
            'https://www.google.com/recaptcha/api.js?onload=lgreRecaptchaOnLoadFrontend&render=explicit',
            array(),
            LGRE_VERSION,
            true
        );
        $deps[] = 'lgre-google-recaptcha';
    }

    // Always load our glue-script, but depend on Google API (ours or theirs).
    wp_enqueue_script(
        'lgre-frontend-login',
        LGRE_PLUGIN_URL . 'assets/js/frontend-login.js',
        $deps,
        LGRE_VERSION,
        true
    );

    // Retrieve alignment setting (defaults to 'left') - harden against stored invalid values.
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
        )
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

    $site_key = lgre_get_site_key();
    if ( '' === $site_key ) {
        return;
    }

    $ip = lgre_get_client_ip();
    if ( lgre_is_recaptcha_ip_whitelisted( $ip ) ) {
        return;
    }

    $deps = array();

    // Conflict Check: Only load Google API if not already present.
    if ( ! lgre_is_recaptcha_script_enqueued() ) {
        wp_enqueue_script(
            'lgre-google-recaptcha-forms',
            'https://www.google.com/recaptcha/api.js?render=explicit',
            array(),
            LGRE_VERSION,
            true
        );
        $deps[] = 'lgre-google-recaptcha-forms';
    }

    wp_enqueue_script(
        'lgre-frontend-forms',
        LGRE_PLUGIN_URL . 'assets/js/frontend-forms.js',
        $deps,
        LGRE_VERSION,
        true
    );

    // Retrieve alignment setting (defaults to 'left') - harden against stored invalid values.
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

    wp_enqueue_style(
        'lgre-frontend-forms',
        LGRE_PLUGIN_URL . 'assets/css/frontend-forms.css',
        array(),
        LGRE_VERSION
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

    $site_key = lgre_get_site_key();
    if ( '' === $site_key ) {
        return;
    }

    $ip = lgre_get_client_ip();
    if ( lgre_is_recaptcha_ip_whitelisted( $ip ) ) {
        return;
    }

    wp_enqueue_script(
        'lgre-google-recaptcha-login',
        'https://www.google.com/recaptcha/api.js?onload=lgreRecaptchaOnLoadLogin&render=explicit',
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

    wp_enqueue_style(
        'lgre-wp-login',
        LGRE_PLUGIN_URL . 'assets/css/wp-login.css',
        array(),
        LGRE_VERSION
    );
}
add_action( 'login_enqueue_scripts', 'lgre_enqueue_wp_login_assets' );

if ( ! function_exists( 'lgre_get_login_protect_lockout_data_for_current_ip' ) ) {
    /**
     * Get Login Protect lockout data for the current IP (login screen only).
     *
     * @return array{lockout_until:int,server_now:int,remaining_seconds:int}
     */
    function lgre_get_login_protect_lockout_data_for_current_ip() {
        if ( ! function_exists( 'lgre_login_protect_enabled' ) || ! lgre_login_protect_enabled() ) {
            return array();
        }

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

        $ip = lgre_get_client_ip();
        if ( '' === (string) $ip ) {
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
        $server_now    = (int) current_time( 'timestamp' );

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

    $message .= '<div class="message lgre-login-protect-lockout-message"><p>' . esc_html( $label ) . ' <strong><span id="lgre-login-protect-countdown" data-lockout-until="' . esc_attr( (string) (int) $lockout['lockout_until'] ) . '" data-server-now="' . esc_attr( (string) (int) $lockout['server_now'] ) . '">' . esc_html( $mmss ) . '</span></strong></p></div>';

    return $message;
}
add_filter( 'login_message', 'lgre_login_protect_lockout_login_message', 20, 1 );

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

    // HARDENING: only handle POST submissions (avoid touching globals on GET).
    $method = '';
    if ( isset( $_SERVER['REQUEST_METHOD'] ) ) {
        // Small improvement: sanitize as token (REQUEST_METHOD is not free-form text).
        $method = strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
    }
    if ( 'POST' !== $method ) {
        return;
    }

    // CONFLICT CHECK:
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

    $site_key = lgre_get_site_key();
    if ( '' === $site_key ) {
        $message = __( 'reCAPTCHA configuration error. Site key is missing.', 'webart-login-shield-recaptcha' );

        lgre_maybe_set_last_recaptcha_issue( 'config_error', $message );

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

    /**
     * Elementor Forms validation does not expose a stable plugin-specific nonce for this custom token.
     * We only READ POST values (no state changes) to validate reCAPTCHA with Google.
     */
    // phpcs:disable WordPress.Security.NonceVerification.Missing
    $token_present = isset( $_POST['g-recaptcha-response'] );
    $token         = $token_present ? sanitize_text_field( wp_unslash( $_POST['g-recaptcha-response'] ) ) : '';
    // phpcs:enable WordPress.Security.NonceVerification.Missing

    // HARDENING: bound token length (defense-in-depth).
    if ( strlen( $token ) > 8192 ) {
        $token = substr( $token, 0, 8192 );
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

    add_action( 'elementor_pro/forms/validation', 'lgre_elementor_forms_validate_recaptcha', 10, 2 );
}
add_action( 'init', 'lgre_maybe_hook_elementor_forms_recaptcha' );
