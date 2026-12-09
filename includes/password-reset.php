<?php
/**
 * Adds reCAPTCHA validation to the WordPress lost password form.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Maintains the current request's WordPress password recovery context.
 *
 * @param bool|null $set New context value, or null to leave it unchanged.
 * @return bool Whether the request is in the recovery flow.
 */
function lgre_password_reset_context( $set = null ) {
	static $active = false;

	if ( null !== $set ) {
		$active = (bool) $set;
	}

	return $active;
}

/**
 * Checks whether the WordPress lost password form needs reCAPTCHA.
 *
 * @return bool Whether this recovery request requires validation.
 */
function lgre_password_reset_should_protect() {
	if ( ! function_exists( 'lgre_is_recaptcha_enabled' ) || ! lgre_is_recaptcha_enabled() ) {
		return false;
	}

	$ip = function_exists( 'lgre_get_client_ip' ) ? lgre_get_client_ip() : '';

	if ( function_exists( 'lgre_is_recaptcha_ip_whitelisted' ) && lgre_is_recaptcha_ip_whitelisted( $ip ) ) {
		return false;
	}

	return true;
}

/**
 * Marks the current request as part of the core lost password flow.
 */
function lgre_password_reset_mark_context() {
	lgre_password_reset_context( true );

	if ( ! lgre_password_reset_should_protect() ) {
		return;
	}

	$request_method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] )
		? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) )
		: '';

	if ( 'POST' === $request_method ) {
		add_filter( 'lostpassword_errors', 'lgre_validate_password_reset_recaptcha', PHP_INT_MAX, 2 );
	}
}
add_action( 'login_form_lostpassword', 'lgre_password_reset_mark_context', PHP_INT_MAX );
add_action( 'login_form_retrievepassword', 'lgre_password_reset_mark_context', PHP_INT_MAX );

/**
 * Loads the reCAPTCHA scripts required by the WordPress lost password form.
 */
function lgre_enqueue_password_reset_recaptcha_assets() {
	if ( ! lgre_password_reset_context() || ! lgre_password_reset_should_protect() ) {
		return;
	}

	$site_key = function_exists( 'lgre_get_active_recaptcha_site_key' ) ? lgre_get_active_recaptcha_site_key() : '';
	if ( '' === $site_key ) {
		return;
	}

	if ( function_exists( 'lgre_is_recaptcha_v3' ) && lgre_is_recaptcha_v3() ) {
		$path    = LGRE_PLUGIN_DIR . 'assets/js/wp-password-reset-v3.js';
		$version = is_file( $path ) ? LGRE_VERSION . '.' . (string) filemtime( $path ) : LGRE_VERSION;

		wp_enqueue_script(
			'lgre-wp-password-reset-v3',
			LGRE_PLUGIN_URL . 'assets/js/wp-password-reset-v3.js',
			array( 'lgre-google-recaptcha-login-v3' ),
			$version,
			true
		);

		wp_localize_script(
			'lgre-wp-password-reset-v3',
			'LGREWpPasswordResetRecaptchaV3',
			array(
				'siteKey' => sanitize_text_field( $site_key ),
				'action'  => 'wp_password_reset',
			)
		);

		return;
	}

	$path    = LGRE_PLUGIN_DIR . 'assets/js/wp-password-reset.js';
	$version = is_file( $path ) ? LGRE_VERSION . '.' . (string) filemtime( $path ) : LGRE_VERSION;

	wp_enqueue_script(
		'lgre-wp-password-reset',
		LGRE_PLUGIN_URL . 'assets/js/wp-password-reset.js',
		array( 'lgre-google-recaptcha-login' ),
		$version,
		true
	);

	wp_localize_script(
		'lgre-wp-password-reset',
		'LGREWpPasswordResetRecaptcha',
		array(
			'siteKey' => sanitize_text_field( $site_key ),
		)
	);
}
add_action( 'login_enqueue_scripts', 'lgre_enqueue_password_reset_recaptcha_assets', 11 );

/**
 * Renders the CAPTCHA control on the WordPress lost password form.
 */
function lgre_render_password_reset_recaptcha() {
	if ( ! lgre_password_reset_context() || ! lgre_password_reset_should_protect() ) {
		return;
	}

	?>
	<input type="hidden" name="lgre_password_reset_recaptcha_token" value="" />
	<input type="hidden" name="lgre_password_reset_recaptcha_status" value="" />
	<?php if ( ! function_exists( 'lgre_is_recaptcha_v3' ) || ! lgre_is_recaptcha_v3() ) : ?>
		<div class="lgre-wp-login-recaptcha-wrapper">
			<div id="lgre-password-reset-recaptcha"></div>
		</div>
	<?php endif; ?>
	<?php
}
add_action( 'lostpassword_form', 'lgre_render_password_reset_recaptcha', PHP_INT_MAX );

/**
 * Records a password reset reCAPTCHA failure and provides a public error message.
 *
 * @param string $ip Client IP address to include in the security event.
 * @return WP_Error Recovery validation failure.
 */
function lgre_password_reset_recaptcha_error( $ip ) {
	if ( function_exists( 'lgre_log_event' ) ) {
		lgre_log_event(
			'captcha_failed',
			array(
				'ip'     => $ip,
				'source' => 'password-reset',
			)
		);
	}

	return new WP_Error(
		'lgre_password_reset_recaptcha_failed',
		__( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' )
	);
}

/**
 * Validates reCAPTCHA before WordPress sends a password recovery message.
 *
 * @param WP_Error      $errors    Errors already gathered by WordPress.
 * @param WP_User|false $user_data Account lookup result supplied by WordPress.
 * @return WP_Error Existing errors or the CAPTCHA refusal.
 */
function lgre_validate_password_reset_recaptcha( $errors, $user_data ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed, VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable -- WordPress filter signature.
	remove_filter( 'lostpassword_errors', 'lgre_validate_password_reset_recaptcha', PHP_INT_MAX );

	if ( ! $errors instanceof WP_Error ) {
		$errors = new WP_Error();
	}

	if ( ! lgre_password_reset_should_protect() ) {
		return $errors;
	}

	$ip = function_exists( 'lgre_get_client_ip' ) ? lgre_get_client_ip() : '';

	// The public lost-password form has no core nonce; CAPTCHA status only selects an error message.
	// phpcs:disable WordPress.Security.NonceVerification.Missing
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- The shared validator checks type, unslashes, and validates the token before use.
	$token  = lgre_validate_recaptcha_token( $_POST['lgre_password_reset_recaptcha_token'] ?? null, true );
	$status = isset( $_POST['lgre_password_reset_recaptcha_status'] ) && is_string( $_POST['lgre_password_reset_recaptcha_status'] )
		? sanitize_text_field( wp_unslash( $_POST['lgre_password_reset_recaptcha_status'] ) )
		: '';
	// phpcs:enable WordPress.Security.NonceVerification.Missing

	if ( is_wp_error( $token ) ) {
		if ( 'lgre_recaptcha_missing' !== $token->get_error_code() ) {
			return new WP_Error( 'lgre_password_reset_recaptcha_failed', $token->get_error_message() );
		}
		if ( 'widget_error' === $status && function_exists( 'lgre_is_recaptcha_v3' ) && lgre_is_recaptcha_v3() ) {
			return lgre_password_reset_recaptcha_error( $ip );
		}

		return new WP_Error(
			'lgre_password_reset_recaptcha_missing',
			$token->get_error_message()
		);
	}

	if ( function_exists( 'lgre_is_recaptcha_v3' ) && lgre_is_recaptcha_v3() ) {
		$secret_key = function_exists( 'lgre_get_recaptcha_v3_secret_key' ) ? lgre_get_recaptcha_v3_secret_key() : '';
		$result     = function_exists( 'lgre_verify_recaptcha_v3_response' )
			? lgre_verify_recaptcha_v3_response(
				$token,
				$secret_key,
				'wp_password_reset',
				lgre_get_recaptcha_v3_score_threshold(),
				$ip
			)
			: array( 'success' => false );

		if ( ! empty( $result['success'] ) ) {
			return $errors;
		}

		return lgre_password_reset_recaptcha_error( $ip );
	}

	$result = function_exists( 'lgre_verify_recaptcha_response' )
		? lgre_verify_recaptcha_response( $token, $ip, true )
		: new WP_Error( 'lgre_recaptcha_failed' );

	if ( ! is_wp_error( $result ) ) {
		return $errors;
	}

	return lgre_password_reset_recaptcha_error( $ip );
}
