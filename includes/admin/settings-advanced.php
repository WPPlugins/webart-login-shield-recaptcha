<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_render_advanced_section' ) ) {
	function lgre_render_advanced_section(
		$advanced_section_enabled,
		$adv_login_url_slug,
		$adv_protect_default_slug
	) {
		$advanced_section_enabled = (string) $advanced_section_enabled;

		$adv_login_url_slug       = is_string( $adv_login_url_slug ) ? $adv_login_url_slug : (string) $adv_login_url_slug;
		$adv_protect_default_slug = is_string( $adv_protect_default_slug ) ? $adv_protect_default_slug : (string) $adv_protect_default_slug;
			$login_slug_max_length    = function_exists( 'lgre_get_advanced_login_slug_max_length' )
				? lgre_get_advanced_login_slug_max_length()
				: 100;

		
			$adv_login_url_slug       = substr( $adv_login_url_slug, 0, $login_slug_max_length );
		$adv_protect_default_slug = substr( $adv_protect_default_slug, 0, 100 );

		$is_advanced_enabled = ( '1' === $advanced_section_enabled );
		?>
		<h2><?php esc_html_e( 'Advanced', 'webart-login-shield-recaptcha' ); ?></h2>
		<p class="description">
			<?php
			esc_html_e(
				'These options change the default WordPress login URL behavior and may conflict with other “hide login” or security plugins.',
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
						<?php esc_html_e( 'When enabled, wp-login.php and wp-admin are protected for non-authenticated visitors. The login screen is served only under the custom URL below.', 'webart-login-shield-recaptcha' ); ?>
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
						<?php esc_html_e( 'Custom login URL slug. Example: "secure-login-1234". When Advanced is enabled, this must not be empty.', 'webart-login-shield-recaptcha' ); ?>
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
						<?php esc_html_e( 'Default recommended value: "404" (redirects to /404/ so your theme can display its 404 template). When Advanced is enabled, this must not be empty.', 'webart-login-shield-recaptcha' ); ?>
					</p>

					<p class="description">
						<?php
						esc_html_e(
							'Do not enable this if you already use plugins that change the login URL (e.g. WPS Hide Login, iThemes Security, All in One WP Security, or similar tools).',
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
