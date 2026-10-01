<?php
// Atomic 4.3 serializes only fields with data-interaction-id into form_fields[].
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

function lgre_enqueue_atomic_forms_recaptcha() {
    if ( '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' )
        || ! lgre_is_recaptcha_enabled()
        || lgre_is_recaptcha_ip_whitelisted( lgre_get_client_ip() ) ) {
        return;
    }

    $v3       = lgre_is_recaptcha_v3();
    $site_key = $v3 ? lgre_get_recaptcha_v3_site_key() : lgre_get_site_key();
    if ( '' === $site_key ) {
        return;
    }

    $path = LGRE_PLUGIN_DIR . 'assets/js/atomic-forms.js';
    wp_enqueue_script( 'lgre-atomic-forms', LGRE_PLUGIN_URL . 'assets/js/atomic-forms.js', array(), LGRE_VERSION . '.' . (string) filemtime( $path ), true );
    wp_localize_script(
        'lgre-atomic-forms',
        'LGREAtomicForms',
        array(
            'siteKey' => $site_key,
            'type'    => $v3 ? 'v3' : 'v2',
            'action'  => 'elementor_form',
            'align'   => get_option( 'lgre_elementor_forms_align', 'left' ),
            'missingMessage' => __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' ),
            'errorMessage'   => __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
        )
    );
}
add_action( 'wp_enqueue_scripts', 'lgre_enqueue_atomic_forms_recaptcha', 21 );

// Validate before Elementor actions, using the server endpoint rather than a client flag.
function lgre_validate_atomic_forms_recaptcha() {
    if ( '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' ) || ! lgre_is_recaptcha_enabled() ) {
        return;
    }
    if ( ! check_ajax_referer( 'elementor_pro_atomic_forms_send_form', '_nonce', false ) ) {
        wp_send_json_error( array( 'message' => __( 'Session expired. Please reload the page and try again.', 'webart-login-shield-recaptcha' ) ), 403 );
        return;
    }
    $request_method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
    if ( 'POST' !== $request_method ) {
        wp_send_json_error( array( 'message' => __( 'Invalid request.', 'webart-login-shield-recaptcha' ) ), 405 );
        return;
    }

    $input = array();
    $reserved = array(
        '__lgre_atomic_token'  => 'g-recaptcha-response',
        '__lgre_atomic_status' => 'lgre_recaptcha_status',
    );
    if ( isset( $_POST['form_fields'] ) && is_array( $_POST['form_fields'] ) ) {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Preserve Elementor's slashed field payload; CAPTCHA strings are unslashed and sanitized by lgre_elementor_forms_validate_recaptcha().
        foreach ( $_POST['form_fields'] as $index => $field ) {
            if ( ! is_array( $field ) || ! isset( $field['name'] ) || ! is_string( $field['name'] ) || ! isset( $reserved[ $field['name'] ] ) ) {
                continue;
            }
            $key = $reserved[ $field['name'] ];
            if ( array_key_exists( $key, $input ) || ! isset( $field['value'] ) || ! is_string( $field['value'] ) ) {
                wp_send_json_error( array( 'message' => __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' ) ), 403 );
                return;
            }
            $input[ $key ] = $field['value'];
            unset( $_POST['form_fields'][ $index ] );
        }
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Only reindex the remaining payload; Elementor owns validation and unslashing of its fields.
        $_POST['form_fields'] = array_values( $_POST['form_fields'] );
    }

    $handler = new class {
        public $message = '';
        public function add_error( $field, $message ) {
            $this->message = $message;
        }
        public function add_error_message( $message ) {
            $this->message = $message;
        }
    };
    // No client-supplied record: a forged native CAPTCHA field cannot skip checks.
    lgre_elementor_forms_validate_recaptcha( null, $handler, $input );
    if ( '' !== $handler->message ) {
        wp_send_json_error( array( 'message' => $handler->message ), 403 );
    }
}
add_action( 'wp_ajax_elementor_pro_atomic_forms_send_form', 'lgre_validate_atomic_forms_recaptcha', -100 );
add_action( 'wp_ajax_nopriv_elementor_pro_atomic_forms_send_form', 'lgre_validate_atomic_forms_recaptcha', -100 );
