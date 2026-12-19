<?php
/**
 * Integrates Login Shield with Elementor Atomic Forms.
 *
 * Atomic Forms serialize fields carrying data-interaction-id into form_fields[].
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Enqueues the Login Shield integration on pages that can use Atomic Forms.
 */
function lgre_enqueue_atomic_forms_recaptcha() {
	if ( ! did_action( 'elementor_pro/init' ) ) {
		return;
	}
	if ( '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' )
		|| ! lgre_is_recaptcha_enabled() ) {
		return;
	}

	$v3       = lgre_is_recaptcha_v3();
	$site_key = $v3 ? lgre_get_recaptcha_v3_site_key() : lgre_get_site_key();
	if ( '' === $site_key ) {
		return;
	}

	lgre_enqueue_recaptcha_ip_policy();
	$path    = LGRE_PLUGIN_DIR . 'assets/js/atomic-forms.js';
	$version = is_file( $path ) ? LGRE_VERSION . '.' . (string) filemtime( $path ) : LGRE_VERSION;
	wp_enqueue_script( 'lgre-atomic-forms', LGRE_PLUGIN_URL . 'assets/js/atomic-forms.js', array( 'lgre-recaptcha-ip-policy' ), $version, true );

	$alignment = sanitize_key( (string) get_option( 'lgre_elementor_forms_align', 'left' ) );
	if ( ! in_array( $alignment, array( 'left', 'center', 'right' ), true ) ) {
		$alignment = 'left';
	}
	wp_localize_script(
		'lgre-atomic-forms',
		'LGREAtomicForms',
		array(
			'siteKey'        => $site_key,
			'type'           => $v3 ? 'v3' : 'v2',
			'action'         => 'elementor_form',
			'align'          => $alignment,
			'missingMessage' => __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' ),
			'errorMessage'   => __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
		)
	);
}
add_action( 'wp_enqueue_scripts', 'lgre_enqueue_atomic_forms_recaptcha', 21 );

/**
 * Finds the native score widget in Elementor's saved form structure.
 *
 * @return bool Whether the submitted form is configured for native reCAPTCHA Score.
 */
function lgre_atomic_form_uses_native_recaptcha() {
	// The native Elementor widget submits this top-level field; skip document lookups for other forms.
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- The AJAX nonce is checked before this function is called.
	if ( ! isset( $_POST['recaptcha_score_token'] ) || ! is_string( $_POST['recaptcha_score_token'] ) ) {
		return false;
	}

	if ( ! class_exists( '\ElementorPro\Plugin' )
		|| ! class_exists( '\Elementor\Utils' )
		|| ! class_exists( '\ElementorPro\Modules\AtomicForm\Recaptcha_Score\Recaptcha_Score' )
		|| ! class_exists( '\ElementorPro\Modules\AtomicForm\Classes\Form_Elements_Finder' ) ) {
		return false;
	}

	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- The AJAX nonce is checked by the caller.
	$post_id = isset( $_POST['post_id'] ) && is_scalar( $_POST['post_id'] ) ? absint( wp_unslash( $_POST['post_id'] ) ) : 0;
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- The AJAX nonce is checked by the caller.
	$form_id = isset( $_POST['form_id'] ) && is_string( $_POST['form_id'] ) ? sanitize_text_field( wp_unslash( $_POST['form_id'] ) ) : '';
	if ( ! $post_id || '' === $form_id ) {
		return false;
	}

	try {
		$elementor = \ElementorPro\Plugin::elementor();
		if ( ! is_object( $elementor ) || ! isset( $elementor->documents ) || ! method_exists( $elementor->documents, 'get' ) ) { // @phpstan-ignore isset.property (Allow older Elementor versions and incomplete initialization.)
			return false;
		}

		$document = $elementor->documents->get( $post_id );
		if ( ! is_object( $document ) || ! method_exists( $document, 'get_elements_data' ) ) {
			return false;
		}

		$elements = $document->get_elements_data();
		if ( ! is_array( $elements ) ) {
			return false;
		}

		$form = \Elementor\Utils::find_element_recursive( $elements, $form_id );
		// Atomic containers store their type in elType. Older records can use widgetType.
		if ( ! is_array( $form ) || ( 'e-form' !== ( $form['elType'] ?? '' ) && 'e-form' !== ( $form['widgetType'] ?? '' ) ) ) {
			return false;
		}

		$widget_type = \ElementorPro\Modules\AtomicForm\Recaptcha_Score\Recaptcha_Score::get_element_type();
		return ! empty( \ElementorPro\Modules\AtomicForm\Classes\Form_Elements_Finder::find_by_type( $form['elements'] ?? array(), $widget_type ) );
	} catch ( \Throwable $exception ) {
		// Unknown Elementor internals must not disable Web-Art's server-side protection.
		return false;
	}
}

/**
 * Validates protected Atomic form submissions before Elementor runs their actions.
 */
function lgre_validate_atomic_forms_recaptcha() {
	if ( '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' ) || ! lgre_is_recaptcha_enabled() ) {
		return;
	}
	if ( ! check_ajax_referer( 'elementor_pro_atomic_forms_send_form', '_nonce', false ) ) {
		wp_send_json_error( array( 'message' => __( 'Session expired. Please reload the page and try again.', 'webart-login-shield-recaptcha' ) ), 403 );
		return; // @phpstan-ignore deadCode.unreachable (A custom wp_die handler can return without terminating the request.)
	}
	$request_method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
	if ( 'POST' !== $request_method ) {
		wp_send_json_error( array( 'message' => __( 'Invalid request.', 'webart-login-shield-recaptcha' ) ), 405 );
		return; // @phpstan-ignore deadCode.unreachable (A custom wp_die handler can return without terminating the request.)
	}

	$input    = array();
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
				return; // @phpstan-ignore deadCode.unreachable (A custom wp_die handler can return without terminating the request.)
			}
			$input[ $key ] = $field['value'];
			unset( $_POST['form_fields'][ $index ] );
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Only reindex the remaining payload; Elementor owns validation and unslashing of its fields.
		$_POST['form_fields'] = array_values( $_POST['form_fields'] );
	}

	// Elementor Pro 4.4+ validates its own score-based widget before form actions.
	// Bypass our duplicate check only for a native widget found in saved server-side form data.
	if ( lgre_atomic_form_uses_native_recaptcha() ) {
		return;
	}

	$handler = new class() {
		/**
		 * Validation message returned to Elementor when the submission is refused.
		 *
		 * @var string
		 */
		public $message = '';

		/**
		 * Captures a field error for the Atomic form response.
		 *
		 * @param string $field   Field ID provided by the shared validator.
		 * @param string $message Validation message.
		 */
		public function add_error( $field, $message ) {
			$this->message = $message;
		}

		/**
		 * Captures an error that applies to the whole form.
		 *
		 * @param string $message Validation message.
		 */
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
