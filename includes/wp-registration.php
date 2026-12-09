<?php
/**
 * Adds reCAPTCHA validation to the WordPress registration form.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_wp_registration_should_protect' ) ) {
	/**
	 * Checks whether WordPress single-site registration needs CAPTCHA.
	 *
	 * @return bool Whether the current registration form requires validation.
	 */
	function lgre_wp_registration_should_protect() {
		return ! is_multisite()
			&& (bool) get_option( 'users_can_register' )
			&& lgre_form_recaptcha_should_protect( 'wp_registration' );
	}
}

if ( ! function_exists( 'lgre_wp_registration_setup' ) ) {
	/**
	 * Registers the CAPTCHA hooks for WordPress user registration.
	 */
	function lgre_wp_registration_setup() {
		if ( ! lgre_wp_registration_should_protect() ) {
			return;
		}

		// Hook only the native wp-login.php registration flow, not third-party account creation.
		add_action( 'register_form', 'lgre_wp_registration_render' );
		add_filter( 'registration_errors', 'lgre_wp_registration_validate', 10, 3 );
	}
}
add_action( 'login_form_register', 'lgre_wp_registration_setup', 20 );

if ( ! function_exists( 'lgre_wp_registration_enqueue_assets' ) ) {
	/**
	 * Loads the scripts needed by a protected WordPress registration form.
	 */
	function lgre_wp_registration_enqueue_assets() {
		if ( ! lgre_wp_registration_should_protect() || ! did_action( 'login_form_register' ) ) {
			return;
		}

		$config = lgre_form_recaptcha_get_public_config( 'wp_registration' );
		if ( empty( $config ) ) {
			return;
		}

		$script_path = LGRE_PLUGIN_DIR . 'assets/js/wp-registration.js';
		$version     = is_file( $script_path ) ? LGRE_VERSION . '.' . (string) filemtime( $script_path ) : LGRE_VERSION;
		$dependency  = 'v3' === $config['type'] ? 'lgre-google-recaptcha-login-v3' : 'lgre-google-recaptcha-login';

		wp_enqueue_script(
			'lgre-wp-registration',
			LGRE_PLUGIN_URL . 'assets/js/wp-registration.js',
			array( $dependency ),
			$version,
			true
		);

		wp_localize_script(
			'lgre-wp-registration',
			'LGREWPRegistrationRecaptcha',
			array(
				'siteKey'        => $config['siteKey'],
				'type'           => $config['type'],
				'action'         => $config['action'],
				'tokenName'      => $config['tokenName'],
				'errorMessage'   => __( 'reCAPTCHA verification could not be completed. Please try again.', 'webart-login-shield-recaptcha' ),
				'missingMessage' => __( 'reCAPTCHA response is missing.', 'webart-login-shield-recaptcha' ),
			)
		);
	}
}
add_action( 'login_enqueue_scripts', 'lgre_wp_registration_enqueue_assets', 11 );

if ( ! function_exists( 'lgre_wp_registration_render' ) ) {
	/**
	 * Outputs the CAPTCHA control on the WordPress registration page.
	 */
	function lgre_wp_registration_render() {
		if ( ! lgre_wp_registration_should_protect() ) {
			return;
		}

		$config = lgre_form_recaptcha_get_public_config( 'wp_registration' );
		if ( empty( $config ) ) {
			return;
		}

		$align = get_option( 'lgre_wp_registration_align', 'left' );
		$align = is_string( $align ) && in_array( $align, array( 'left', 'center', 'right' ), true ) ? $align : 'left';
		?>
		<div class="lgre-v2-container" data-lgre-wp-registration="1">
			<?php if ( 'v2' === $config['type'] ) : ?>
				<div class="lgre-v2-widget lgre-align-<?php echo esc_attr( $align ); ?>" data-lgre-wp-registration-widget="1"></div>
			<?php endif; ?>
			<input type="hidden" name="<?php echo esc_attr( $config['tokenName'] ); ?>" value="" />
			<?php wp_nonce_field( 'lgre_wp_registration', 'lgre_wp_registration_nonce', false ); ?>
		</div>
		<?php
	}
}

if ( ! function_exists( 'lgre_wp_registration_validate' ) ) {
	/**
	 * Adds a CAPTCHA failure to the WordPress registration errors.
	 *
	 * @param WP_Error $errors   Existing registration errors.
	 * @param string   $username Login name supplied by the registration hook.
	 * @param string   $email    Email address supplied by the registration hook.
	 * @return WP_Error Registration errors after the CAPTCHA check.
	 */
	function lgre_wp_registration_validate( $errors, $username, $email ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed, VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable -- WordPress filter signature.
		if ( ! $errors instanceof WP_Error || ! lgre_wp_registration_should_protect() || ! did_action( 'login_form_register' ) ) {
			return $errors;
		}

		$nonce = isset( $_POST['lgre_wp_registration_nonce'] ) && is_string( $_POST['lgre_wp_registration_nonce'] )
			? sanitize_text_field( wp_unslash( $_POST['lgre_wp_registration_nonce'] ) )
			: '';

		if ( ! wp_verify_nonce( $nonce, 'lgre_wp_registration' ) ) {
			$errors->add(
				'lgre_wp_registration_nonce_invalid',
				__( 'Session expired. Please reload the page and try again.', 'webart-login-shield-recaptcha' )
			);
			return $errors;
		}

		$result = lgre_form_recaptcha_verify_token( 'wp_registration', lgre_form_recaptcha_posted_token(), lgre_get_client_ip() );
		if ( is_wp_error( $result ) ) {
			$errors->add( $result->get_error_code(), $result->get_error_message() );
		}

		return $errors;
	}
}
