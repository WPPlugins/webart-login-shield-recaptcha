<?php
/**
 * Renders settings for the custom WordPress login URL and default login protection.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_render_advanced_section' ) ) {
	/**
	 * Renders the advanced login settings and route controls.
	 *
	 * @param string $advanced_section_enabled Stored flag for the advanced section.
	 * @param string $adv_login_url_slug       Configured custom login slug.
	 * @param string $adv_protect_default_slug Redirect slug for requests to the default login URL.
	 */
	function lgre_render_advanced_section(
		$advanced_section_enabled,
		$adv_login_url_slug,
		$adv_protect_default_slug
	) {
		$advanced_section_enabled = (string) $advanced_section_enabled;

		$adv_login_url_slug        = is_string( $adv_login_url_slug ) ? $adv_login_url_slug : (string) $adv_login_url_slug;
		$adv_protect_default_slug  = is_string( $adv_protect_default_slug ) ? $adv_protect_default_slug : (string) $adv_protect_default_slug;
			$login_slug_max_length = function_exists( 'lgre_get_advanced_login_slug_max_length' )
				? lgre_get_advanced_login_slug_max_length()
				: 100;

			$adv_login_url_slug   = substr( $adv_login_url_slug, 0, $login_slug_max_length );
		$adv_protect_default_slug = substr( $adv_protect_default_slug, 0, 100 );

		$is_advanced_enabled = ( '1' === $advanced_section_enabled );
		?>
		<h2><?php esc_html_e( 'Advanced', 'webart-login-shield-recaptcha' ); ?></h2>
		<p class="description">
			<?php
			esc_html_e(
				'Changes WordPress login URL behavior. May conflict with other login-hiding or security plugins.',
				'webart-login-shield-recaptcha'
			);
			?>
		</p>

		<table class="form-table" role="presentation">
			<tr>
				<th scope="row">
					<label for="lgre_advanced_section_enabled">
						<?php esc_html_e( 'Enable advanced login options', 'webart-login-shield-recaptcha' ); ?>
					</label>
				</th>
				<td>
					<label class="lgre-switch">
						<input type="hidden" name="<?php echo esc_attr( LGRE_OPTION_ADVANCED_SECTION_ENABLED ); ?>" value="0" />
						<input
							type="checkbox"
							id="lgre_advanced_section_enabled"
							name="<?php echo esc_attr( LGRE_OPTION_ADVANCED_SECTION_ENABLED ); ?>"
							value="1" <?php checked( '1', $advanced_section_enabled ); ?> />
						<span class="lgre-slider"></span>
					</label>
					<p class="description">
						<?php esc_html_e( 'Restricts wp-login.php and wp-admin for logged-out visitors. Login remains available at the custom URL.', 'webart-login-shield-recaptcha' ); ?>
					</p>
				</td>
			</tr>

			<tr class="lgre-advanced-row <?php echo esc_attr( $is_advanced_enabled ? '' : 'lgre-advanced-disabled' ); ?>">
				<th scope="row">
					<label for="lgre_adv_login_url_slug"><?php esc_html_e( 'Change login URL', 'webart-login-shield-recaptcha' ); ?></label>
				</th>
				<td>
					<span class="lgre-advanced-inline">
						<span class="lgre-advanced-login-url">
							<?php echo esc_url( home_url( '/' ) ); ?>
							<input
								type="text"
								id="lgre_adv_login_url_slug"
								name="<?php echo esc_attr( LGRE_OPTION_ADV_LOGIN_URL_SLUG ); ?>"
								value="<?php echo esc_attr( $adv_login_url_slug ); ?>"
								maxlength="<?php echo esc_attr( (string) $login_slug_max_length ); ?>"
								class="regular-text code"
								<?php disabled( ! $is_advanced_enabled ); ?> />
						</span>
					</span>
					<p class="description">
						<?php esc_html_e( 'Custom login path, e.g. "secure-login-1234". Required when advanced login is enabled.', 'webart-login-shield-recaptcha' ); ?>
					</p>
				</td>
			</tr>

			<tr class="lgre-advanced-row <?php echo esc_attr( $is_advanced_enabled ? '' : 'lgre-advanced-disabled' ); ?>">
				<th scope="row">
					<label for="lgre_adv_protect_default_slug"><?php esc_html_e( 'Protect default login URL', 'webart-login-shield-recaptcha' ); ?></label>
				</th>
				<td>
					<span class="lgre-advanced-inline">
						<span class="lgre-advanced-login-redirect">
							<?php echo esc_url( home_url( '/' ) ); ?>
							<input
								type="text"
								id="lgre_adv_protect_default_slug"
								name="<?php echo esc_attr( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG ); ?>"
								value="<?php echo esc_attr( $adv_protect_default_slug ); ?>"
								class="regular-text code"
								<?php disabled( ! $is_advanced_enabled ); ?> />
						</span>
					</span>

					<p class="description">
						<?php esc_html_e( 'Recommended: "404" (redirects to /404/). Required when advanced login is enabled.', 'webart-login-shield-recaptcha' ); ?>
					</p>

					<p class="description">
						<?php
						esc_html_e(
							'Do not combine this with another plugin that changes the login URL (e.g. WPS Hide Login).',
							'webart-login-shield-recaptcha'
						);
						?>
					</p>
				</td>
			</tr>
		</table>
		<?php
	}
}
