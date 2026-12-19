<?php
/**
 * Renders the Login Shield settings page and protection status.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'LGRE_TEXT_DOMAIN' ) ) {
	define( 'LGRE_TEXT_DOMAIN', 'webart-login-shield-recaptcha' );
}

require_once LGRE_PLUGIN_DIR . 'includes/admin/settings-logs.php';
require_once LGRE_PLUGIN_DIR . 'includes/admin/settings-advanced.php';

if ( ! function_exists( 'lgre_get_advanced_login_notice_data' ) ) {
	/**
	 * Builds the data used to describe the custom login endpoint in the settings UI.
	 *
	 * @return array Notice state and its display values.
	 */
	function lgre_get_advanced_login_notice_data() {

		$adv_enabled = ( '1' === (string) get_option( LGRE_OPTION_ADVANCED_SECTION_ENABLED, '0' ) );

		$login_slug = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
		$login_slug = is_string( $login_slug ) ? trim( $login_slug ) : '';
		$login_slug = sanitize_title( $login_slug );

		$protect_slug = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
		$protect_slug = is_string( $protect_slug ) ? trim( $protect_slug ) : '';
		$protect_slug = sanitize_title( $protect_slug );

		$active = false;

		if ( function_exists( 'lgre_is_advanced_login_active' ) ) {
			$active = (bool) lgre_is_advanced_login_active();
		} else {

			$active = ( $adv_enabled && '' !== $login_slug && '' !== $protect_slug );
		}

		if ( $active && '' !== $login_slug ) {
			$url = function_exists( 'lgre_get_advanced_login_base_url' )
				? lgre_get_advanced_login_base_url( 0, '', 'login' )
				: trailingslashit( home_url( '/' . ltrim( $login_slug, '/' ) ) );

			$url = is_string( $url ) ? esc_url_raw( $url ) : '';

			if ( '' === $url ) {
				return array(
					'show_notice' => false,
					'url'         => '',
				);
			}

			return array(
				'show_notice' => true,
				'url'         => $url,
			);
		}

		return array(
			'show_notice' => false,
			'url'         => '',
		);
	}
}

if ( ! function_exists( 'lgre_render_settings_page' ) ) {
	/**
	 * Renders the settings interface and current protection status.
	 */
	function lgre_render_settings_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$notice_data = lgre_get_advanced_login_notice_data();

		$site_key          = lgre_get_site_key();
		$secret_key        = lgre_get_secret_key();
		$recaptcha_enabled = lgre_is_recaptcha_enabled();
		$logout_redirect   = lgre_get_logout_redirect_url();
		$delete_data       = lgre_get_delete_data_flag();

		$recaptcha_type_v2     = defined( 'LGRE_RECAPTCHA_TYPE_V2' ) ? LGRE_RECAPTCHA_TYPE_V2 : 'v2_checkbox';
		$recaptcha_type_v3     = defined( 'LGRE_RECAPTCHA_TYPE_V3' ) ? LGRE_RECAPTCHA_TYPE_V3 : 'v3_score';
		$recaptcha_active_type = function_exists( 'lgre_get_recaptcha_type' ) ? lgre_get_recaptcha_type() : $recaptcha_type_v2;
		$recaptcha_active_type = ( $recaptcha_type_v3 === $recaptcha_active_type ) ? $recaptcha_type_v3 : $recaptcha_type_v2;
		$recaptcha_type        = function_exists( 'lgre_get_recaptcha_config_type' ) ? lgre_get_recaptcha_config_type() : $recaptcha_active_type;
		$recaptcha_type        = ( $recaptcha_type_v3 === $recaptcha_type ) ? $recaptcha_type_v3 : $recaptcha_type_v2;

		$v3_site_key        = function_exists( 'lgre_get_recaptcha_v3_site_key' ) ? lgre_get_recaptcha_v3_site_key() : (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY, '' );
		$v3_secret_key      = function_exists( 'lgre_get_recaptcha_v3_secret_key' ) ? lgre_get_recaptcha_v3_secret_key() : (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY, '' );
		$v3_score_threshold = function_exists( 'lgre_get_recaptcha_v3_score_threshold' ) ? lgre_get_recaptcha_v3_score_threshold() : (float) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD, '0.5' );

		$site_key      = is_string( $site_key ) ? substr( $site_key, 0, 200 ) : '';
		$secret_key    = is_string( $secret_key ) ? substr( $secret_key, 0, 200 ) : '';
		$v3_site_key   = is_string( $v3_site_key ) ? substr( $v3_site_key, 0, 200 ) : '';
		$v3_secret_key = is_string( $v3_secret_key ) ? substr( $v3_secret_key, 0, 200 ) : '';

		$elementor_login_recaptcha_enabled = get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' );
		$elementor_forms_recaptcha_enabled = get_option( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' );

		$elementor_login_align_raw = get_option( 'lgre_elementor_login_align', 'left' );
		$elementor_login_align     = is_string( $elementor_login_align_raw ) ? sanitize_key( $elementor_login_align_raw ) : 'left';
		if ( ! in_array( $elementor_login_align, array( 'left', 'center', 'right' ), true ) ) {
			$elementor_login_align = 'left';
		}

		$elementor_forms_align_raw = get_option( 'lgre_elementor_forms_align', 'left' );
		$elementor_forms_align     = is_string( $elementor_forms_align_raw ) ? sanitize_key( $elementor_forms_align_raw ) : 'left';
		if ( ! in_array( $elementor_forms_align, array( 'left', 'center', 'right' ), true ) ) {
			$elementor_forms_align = 'left';
		}

		$elementor_login_recaptcha_enabled = (string) $elementor_login_recaptcha_enabled;
		$elementor_forms_recaptcha_enabled = (string) $elementor_forms_recaptcha_enabled;

		$has_recaptcha_v2_keys = ( ! empty( $site_key ) && ! empty( $secret_key ) );
		$has_recaptcha_v3_keys = ( ! empty( $v3_site_key ) && ! empty( $v3_secret_key ) );
		$has_recaptcha_keys    = ( $recaptcha_type_v3 === $recaptcha_type ) ? $has_recaptcha_v3_keys : $has_recaptcha_v2_keys;

		if ( ! $has_recaptcha_keys ) {
			$elementor_login_recaptcha_enabled = '0';
			$elementor_forms_recaptcha_enabled = '0';
		}

		$recaptcha_form_rows = array(
			array(
				'label'       => __( 'WordPress — Registration (reCAPTCHA)', 'webart-login-shield-recaptcha' ),
				'status_icon' => 'dashicons-id',
				'status_on'   => _x( 'Active', 'WordPress registration status', 'webart-login-shield-recaptcha' ),
				'status_off'  => _x( 'Inactive', 'WordPress registration status', 'webart-login-shield-recaptcha' ),
				'option'      => 'lgre_wp_registration_recaptcha_enabled',
				'align'       => 'lgre_wp_registration_align',
				'woocommerce' => false,
				'redirect'    => '',
			),
			array(
				'label'       => __( 'WordPress — Comments (reCAPTCHA)', 'webart-login-shield-recaptcha' ),
				'status_icon' => 'dashicons-admin-comments',
				'status_on'   => _x( 'Active', 'WordPress comments status', 'webart-login-shield-recaptcha' ),
				'status_off'  => _x( 'Inactive', 'WordPress comments status', 'webart-login-shield-recaptcha' ),
				'option'      => 'lgre_wp_comments_recaptcha_enabled',
				'align'       => 'lgre_wp_comments_align',
				'woocommerce' => false,
				'redirect'    => '',
			),
			array(
				'label'       => __( 'Elementor — Forms (reCAPTCHA)', 'webart-login-shield-recaptcha' ),
				'status_icon' => 'dashicons-feedback',
				'status_on'   => _x( 'Active', 'Elementor Forms status', 'webart-login-shield-recaptcha' ),
				'status_off'  => _x( 'Inactive', 'Elementor Forms status', 'webart-login-shield-recaptcha' ),
				'option'      => LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED,
				'align'       => 'lgre_elementor_forms_align',
				'woocommerce' => false,
				'redirect'    => '',
			),
			array(
				'label'       => __( 'Elementor — Login (reCAPTCHA)', 'webart-login-shield-recaptcha' ),
				'status_icon' => 'dashicons-admin-users',
				'status_on'   => _x( 'Active', 'Elementor Login status', 'webart-login-shield-recaptcha' ),
				'status_off'  => _x( 'Inactive', 'Elementor Login status', 'webart-login-shield-recaptcha' ),
				'option'      => LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED,
				'align'       => 'lgre_elementor_login_align',
				'woocommerce' => false,
				'redirect'    => 'elementor',
			),
			array(
				'label'       => __( 'WooCommerce — Customer Registration (reCAPTCHA)', 'webart-login-shield-recaptcha' ),
				'status_icon' => 'dashicons-id',
				'status_on'   => _x( 'Active', 'WooCommerce customer registration status', 'webart-login-shield-recaptcha' ),
				'status_off'  => _x( 'Inactive', 'WooCommerce customer registration status', 'webart-login-shield-recaptcha' ),
				'option'      => 'lgre_wc_registration_recaptcha_enabled',
				'align'       => 'lgre_wc_registration_align',
				'woocommerce' => true,
				'redirect'    => '',
			),
			array(
				'label'       => __( 'WooCommerce — Product Reviews (reCAPTCHA)', 'webart-login-shield-recaptcha' ),
				'status_icon' => 'dashicons-star-filled',
				'status_on'   => _x( 'Active', 'WooCommerce product reviews status', 'webart-login-shield-recaptcha' ),
				'status_off'  => _x( 'Inactive', 'WooCommerce product reviews status', 'webart-login-shield-recaptcha' ),
				'option'      => 'lgre_wc_reviews_recaptcha_enabled',
				'align'       => 'lgre_wc_reviews_align',
				'woocommerce' => true,
				'redirect'    => '',
			),
			array(
				'label'       => __( 'WooCommerce — Customer Login (reCAPTCHA)', 'webart-login-shield-recaptcha' ),
				'status_icon' => 'dashicons-admin-users',
				'status_on'   => _x( 'Active', 'WooCommerce customer login status', 'webart-login-shield-recaptcha' ),
				'status_off'  => _x( 'Inactive', 'WooCommerce customer login status', 'webart-login-shield-recaptcha' ),
				'option'      => 'lgre_wc_login_recaptcha_enabled',
				'align'       => 'lgre_wc_login_align',
				'woocommerce' => true,
				'redirect'    => 'woocommerce',
			),
			array(
				'label'       => __( 'WooCommerce — Password Reset (reCAPTCHA)', 'webart-login-shield-recaptcha' ),
				'status_icon' => 'dashicons-lock',
				'status_on'   => _x( 'Active', 'WooCommerce password reset status', 'webart-login-shield-recaptcha' ),
				'status_off'  => _x( 'Inactive', 'WooCommerce password reset status', 'webart-login-shield-recaptcha' ),
				'option'      => 'lgre_wc_password_reset_recaptcha_enabled',
				'align'       => 'lgre_wc_password_reset_align',
				'woocommerce' => true,
				'redirect'    => '',
			),
		);

		$woocommerce_available = false;
		foreach ( $recaptcha_form_rows as $row_index => $form_row ) {
			$option_name           = $form_row['option'];
			$form_row['available'] = lgre_form_integration_is_available( $option_name );
			$enabled_raw           = get_option( $option_name, '0' );
			$form_row['enabled']   = is_scalar( $enabled_raw ) ? (string) $enabled_raw : '0';
			if ( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED === $option_name ) {
				$form_row['enabled'] = $elementor_login_recaptcha_enabled;
			} elseif ( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED === $option_name ) {
				$form_row['enabled'] = $elementor_forms_recaptcha_enabled;
			}
			if ( 'lgre_wc_login_recaptcha_enabled' === $option_name ) {
				$woocommerce_available = $form_row['available'];
			}
			$recaptcha_form_rows[ $row_index ] = $form_row;
		}

		$login_protect_enabled             = lgre_login_protect_enabled();
		$protect_rest                      = lgre_is_rest_protection_enabled();
		$protect_xmlrpc                    = lgre_is_xmlrpc_protection_enabled();
		$max_attempts                      = lgre_get_login_protect_max_attempts();
		$time_window                       = lgre_get_login_protect_time_window();
		$lockout_time                      = lgre_get_login_protect_lockout_time();
		$block_message                     = lgre_get_login_protect_message();
		$whitelist_raw                     = lgre_get_login_protect_whitelist_raw();
		$recaptcha_whitelist_raw           = lgre_get_recaptcha_whitelist_raw();
		$login_protect_effectively_enabled = function_exists( 'lgre_login_protect_is_effectively_enabled' )
			? lgre_login_protect_is_effectively_enabled()
			: ( $login_protect_enabled && $max_attempts > 0 && $lockout_time > 0 );

		$adv_login_url_slug       = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
		$adv_protect_default_slug = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
		$advanced_section_enabled = get_option( LGRE_OPTION_ADVANCED_SECTION_ENABLED, '0' );

		$advanced_section_enabled = (string) $advanced_section_enabled;
		$adv_login_url_slug       = is_string( $adv_login_url_slug ) ? $adv_login_url_slug : '';
		$adv_protect_default_slug = is_string( $adv_protect_default_slug ) ? $adv_protect_default_slug : '';

		$state = lgre_get_login_protect_state();
		$ips   = is_array( $state ) ? $state : array();

		$now          = time();
		$blocked_list = array();

		foreach ( $ips as $ip_addr => $entry ) {
			$ip_clean = is_string( $ip_addr ) ? sanitize_text_field( $ip_addr ) : '';
			$ip_clean = substr( $ip_clean, 0, 45 );

			if ( '' === $ip_clean || false === filter_var( $ip_clean, FILTER_VALIDATE_IP ) ) {
				continue;
			}

			$entry = is_array( $entry ) ? $entry : array();

			if ( ! empty( $entry['lockout_until'] ) && (int) $entry['lockout_until'] > $now ) {
				$blocked_list[ $ip_clean ] = $entry;
			}
		}

		$event_log = get_option( LGRE_OPTION_EVENT_LOG, array() );
		if ( ! is_array( $event_log ) ) {
			$event_log = array();
		}

		$verified_flag    = ( '1' === (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' ) );
		$v3_verified_flag = ( '1' === (string) lgre_get_recaptcha_option( LGRE_OPTION_RECAPTCHA_V3_VERIFIED, '0' ) );

		$verification_status_label = $verified_flag
			? __( 'Verified', 'webart-login-shield-recaptcha' )
			: __( 'Not verified', 'webart-login-shield-recaptcha' );

		$v3_verification_status_label = $v3_verified_flag
			? __( 'Verified', 'webart-login-shield-recaptcha' )
			: __( 'Not verified', 'webart-login-shield-recaptcha' );

		$active_verified_flag      = ( $recaptcha_type_v3 === $recaptcha_type ) ? $v3_verified_flag : $verified_flag;
		$verify_button_disabled    = ( ! $has_recaptcha_v2_keys );
		$verify_v3_button_disabled = ( ! $has_recaptcha_v3_keys );
		$recaptcha_toggle_disabled = ( ! $active_verified_flag );

		$ip_blocklist_enabled_raw = get_option( 'lgre_ip_blocklist_enabled', '0' );
		$ip_blocklist_enabled     = ( '1' === (string) $ip_blocklist_enabled_raw );

		$ip_blocklist_raw = get_option( 'lgre_ip_blocklist', '' );
		$ip_blocklist_raw = is_string( $ip_blocklist_raw ) ? $ip_blocklist_raw : '';

		$ip_blocklist_valid_count = 0;

		if ( function_exists( 'lgre_parse_ip_blocklist' ) ) {
			$parsed                   = lgre_parse_ip_blocklist( $ip_blocklist_raw );
			$ip_blocklist_valid_count = is_array( $parsed ) ? count( $parsed ) : 0;
		} else {
			$raw_norm = str_replace( array( "\r\n", "\r" ), "\n", $ip_blocklist_raw );
			$lines    = explode( "\n", $raw_norm );

			$seen    = array();
			$max_ips = 500;

			foreach ( $lines as $line ) {
				$line = trim( $line );
				if ( '' === $line ) {
					continue;
				}

				$ip_part = $line;

				if ( false !== strpos( $line, '|' ) ) {
					$parts   = explode( '|', $line, 2 );
					$ip_part = isset( $parts[0] ) ? trim( (string) $parts[0] ) : '';
				}

				$ip_part = sanitize_text_field( $ip_part );
				$ip_part = substr( $ip_part, 0, 45 );

				if ( '' === $ip_part || false === filter_var( $ip_part, FILTER_VALIDATE_IP ) ) {
					continue;
				}

				if ( isset( $seen[ $ip_part ] ) ) {
					continue;
				}

				$seen[ $ip_part ] = true;
				++$ip_blocklist_valid_count;

				if ( $ip_blocklist_valid_count >= $max_ips ) {
					break;
				}
			}
		}
		?>
		<div class="wrap lgre-admin-layout">
			<div class="lgre-page-header">
				<h1>
					<span class="lgre-brand-logo-frame" aria-hidden="true">
						<img class="lgre-brand-logo" src="<?php echo esc_url( LGRE_PLUGIN_URL . 'assets/images/icon-256x256.png' ); ?>" alt="" width="256" height="256" />
					</span>
					<?php esc_html_e( 'Web-Art Login Shield with reCAPTCHA', 'webart-login-shield-recaptcha' ); ?>
				</h1>
				<nav class="lgre-header-meta" aria-label="<?php esc_attr_e( 'Plugin information', 'webart-login-shield-recaptcha' ); ?>">
					<span class="lgre-header-version"><?php echo esc_html( 'v' . LGRE_VERSION ); ?></span>
					<a href="<?php echo esc_url( 'https://wordpress.org/plugins/webart-login-shield-recaptcha/#developers' ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Changelog', 'webart-login-shield-recaptcha' ); ?></a>
					<a href="<?php echo esc_url( 'https://wordpress.org/support/plugin/webart-login-shield-recaptcha/' ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Support', 'webart-login-shield-recaptcha' ); ?></a>
				</nav>
				<?php if ( ! empty( $notice_data['show_notice'] ) && ! empty( $notice_data['url'] ) ) : ?>
					<div class="notice notice-info is-dismissible lgre-advanced-login-notice">
						<p>
							<strong><?php esc_html_e( 'Custom login URL is active.', 'webart-login-shield-recaptcha' ); ?></strong><br />
							<?php esc_html_e( 'Your current login URL is:', 'webart-login-shield-recaptcha' ); ?>
							<code><?php echo esc_html( $notice_data['url'] ); ?></code>
							<button type="button" class="button lgre-copy-login-url" data-login-url="<?php echo esc_attr( $notice_data['url'] ); ?>">
								<?php esc_html_e( 'Copy URL', 'webart-login-shield-recaptcha' ); ?>
							</button>
						</p>
					</div>
				<?php endif; ?>
			</div>

			<section class="lgre-panel lgre-panel--overview">
				<span class="lgre-panel-icon dashicons dashicons-shield-alt" aria-hidden="true"></span>
				<div class="lgre-overview-grid">
					<div class="lgre-overview-modes">
						<div class="lgre-overview-heading">
							<span class="lgre-overview-heading-icon dashicons dashicons-screenoptions" aria-hidden="true"></span>
							<h2><?php esc_html_e( 'Protection modes', 'webart-login-shield-recaptcha' ); ?></h2>
						</div>

						<p class="description lgre-overview-modes-list">
							<span class="lgre-overview-mode-item"><?php esc_html_e( 'MODE 1 – reCAPTCHA', 'webart-login-shield-recaptcha' ); ?></span>
							<span class="lgre-overview-mode-item"><?php esc_html_e( 'MODE 2 – reCAPTCHA + Login Protection', 'webart-login-shield-recaptcha' ); ?></span>
							<span class="lgre-overview-mode-item"><?php esc_html_e( 'MODE 3 – Login Protection', 'webart-login-shield-recaptcha' ); ?></span>
						</p>

			<?php
			$has_recaptcha     = ( $recaptcha_enabled && $has_recaptcha_keys );
			$active_mode_label = '';

			if ( $has_recaptcha && ! $login_protect_effectively_enabled ) {
				$active_mode_label = __( 'MODE 1 – reCAPTCHA', 'webart-login-shield-recaptcha' );
			} elseif ( $has_recaptcha && $login_protect_effectively_enabled ) {
				$active_mode_label = __( 'MODE 2 – reCAPTCHA + Login Protection', 'webart-login-shield-recaptcha' );
			} elseif ( $login_protect_effectively_enabled ) {
				$active_mode_label = __( 'MODE 3 – Login Protection', 'webart-login-shield-recaptcha' );
			}
			?>

			<?php if ( $active_mode_label ) : ?>
				<div class="lgre-active-mode-box">
					<span class="lgre-active-mode-text">
						<strong><?php esc_html_e( 'Currently active:', 'webart-login-shield-recaptcha' ); ?></strong>
						<?php echo esc_html( $active_mode_label ); ?>
					</span>
				</div>
			<?php endif; ?>

					</div>
					<div class="lgre-overview-status">
			<h2><?php esc_html_e( 'Configuration status', 'webart-login-shield-recaptcha' ); ?></h2>

			<?php
			$status_items = array();

			$status_active = static function ( $label, $state, $details = '' ) {
				return array(
					'icon'    => '',
					'label'   => $label,
					'state'   => $state,
					'class'   => 'lgre-status-state--active',
					'details' => $details,
				);
			};

			$status_inactive = static function ( $label, $state, $details = '' ) {
				return array(
					'icon'    => '',
					'label'   => $label,
					'state'   => $state,
					'class'   => 'lgre-status-state--inactive',
					'details' => $details,
				);
			};

			$status_count = static function ( $label, $count ) {
				return array(
					'icon'  => '',
					'label' => $label,
					'text'  => (string) $count,
				);
			};

		if ( $has_recaptcha_keys ) {
			if ( $recaptcha_enabled ) {
				$status_item = $status_active(
					__( 'reCAPTCHA Protection:', 'webart-login-shield-recaptcha' ),
					_x( 'Active', 'reCAPTCHA protection status', 'webart-login-shield-recaptcha' )
				);
			} else {
				$status_item = $status_inactive(
					__( 'reCAPTCHA Protection:', 'webart-login-shield-recaptcha' ),
					_x( 'Inactive', 'reCAPTCHA protection status', 'webart-login-shield-recaptcha' ),
					__( '(manually disabled)', 'webart-login-shield-recaptcha' )
				);
			}
		} else {
			$status_item = $status_inactive(
				__( 'reCAPTCHA Protection:', 'webart-login-shield-recaptcha' ),
				_x( 'Inactive', 'reCAPTCHA protection status', 'webart-login-shield-recaptcha' ),
				__( '(missing API keys)', 'webart-login-shield-recaptcha' )
			);
		}

			$status_item['icon'] = 'dashicons-shield-alt';
			$status_items[]      = $status_item;

		foreach ( $recaptcha_form_rows as $form_row ) {
			$is_protected = $recaptcha_enabled
				&& $has_recaptcha_keys
				&& $form_row['available']
				&& '1' === $form_row['enabled'];

			$status_item         = $is_protected
				? $status_active( $form_row['label'] . ':', $form_row['status_on'] )
				: $status_inactive( $form_row['label'] . ':', $form_row['status_off'] );
			$status_item['icon'] = $form_row['status_icon'];
			$status_items[]      = $status_item;
		}

		if ( $login_protect_effectively_enabled ) {
			if ( $time_window > 0 ) {
				$login_protect_details = sprintf(
					/* translators: 1: max attempts, 2: time window in minutes. */
					__( '(limit: %1$d attempts / %2$d min)', 'webart-login-shield-recaptcha' ),
					(int) $max_attempts,
					(int) $time_window
				);
			} else {
				$login_protect_details = sprintf(
					/* translators: 1: max attempts. */
					__( '(limit: %1$d attempts / no time limit)', 'webart-login-shield-recaptcha' ),
					(int) $max_attempts
				);
			}

			$status_item = $status_active(
				__( 'Login Protection:', 'webart-login-shield-recaptcha' ),
				_x( 'Active', 'Login Protect status', 'webart-login-shield-recaptcha' ),
				$login_protect_details
			);
		} else {
			$login_protect_details = ( $login_protect_enabled && $max_attempts <= 0 )
				? __( '(no lockouts – limit 0)', 'webart-login-shield-recaptcha' )
				: '';

			$status_item = $status_inactive(
				__( 'Login Protection:', 'webart-login-shield-recaptcha' ),
				_x( 'Inactive', 'Login Protect status', 'webart-login-shield-recaptcha' ),
				$login_protect_details
			);
		}

			$status_item['icon'] = 'dashicons-admin-network';
			$status_items[]      = $status_item;

			$advanced_active = false;

		if ( function_exists( 'lgre_is_advanced_login_active' ) ) {
			$advanced_active = (bool) lgre_is_advanced_login_active();
		} else {
			$tmp_login_slug   = sanitize_title( (string) $adv_login_url_slug );
			$tmp_protect_slug = sanitize_title( (string) $adv_protect_default_slug );
			$advanced_active  = ( '1' === (string) $advanced_section_enabled && '' !== $tmp_login_slug && '' !== $tmp_protect_slug );
		}

		if ( $advanced_active ) {
			$status_item = $status_active(
				__( 'Hidden Login:', 'webart-login-shield-recaptcha' ),
				_x( 'Active', 'Hidden Login status', 'webart-login-shield-recaptcha' )
			);
		} else {
			$status_item = $status_inactive(
				__( 'Hidden Login:', 'webart-login-shield-recaptcha' ),
				_x( 'Inactive', 'Hidden Login status', 'webart-login-shield-recaptcha' )
			);
		}

			$status_item['icon'] = 'dashicons-admin-tools';
			$status_items[]      = $status_item;

		if ( $ip_blocklist_enabled ) {
			$status_item = $status_active(
				__( 'Blocked IPs (Permanent):', 'webart-login-shield-recaptcha' ),
				_x( 'Active', 'Permanent IP blocklist status', 'webart-login-shield-recaptcha' ),
				sprintf(
					/* translators: %d: number of permanently blocked IP addresses. */
					__( '(%d)', 'webart-login-shield-recaptcha' ),
					(int) $ip_blocklist_valid_count
				)
			);
		} else {
			$status_item = $status_inactive(
				__( 'Blocked IPs (Permanent):', 'webart-login-shield-recaptcha' ),
				_x( 'Inactive', 'Permanent IP blocklist status', 'webart-login-shield-recaptcha' )
			);
		}

			$status_item['icon'] = 'dashicons-shield';
			$status_items[]      = $status_item;

		$blocked_count = count( $blocked_list );

		if ( $login_protect_effectively_enabled ) {
			$status_item = $status_count(
				__( 'Blocked IPs (Temporary):', 'webart-login-shield-recaptcha' ),
				(int) $blocked_count
			);
		} else {
			$status_item = $status_inactive(
				__( 'Blocked IPs (Temporary):', 'webart-login-shield-recaptcha' ),
				_x( 'Inactive', 'Temporary IP lockouts status', 'webart-login-shield-recaptcha' )
			);
		}

			$status_item['icon'] = 'dashicons-lock';
			$status_items[]      = $status_item;
		?>

			<ul class="lgre-status-messages">
				<?php foreach ( $status_items as $item ) : ?>
					<li>
						<span class="lgre-status-icon dashicons <?php echo esc_attr( $item['icon'] ); ?>"></span>
						<span class="lgre-status-label"><?php echo esc_html( $item['label'] ); ?></span>
						<?php if ( ! empty( $item['details'] ) ) : ?>
							<span class="lgre-status-details"><?php echo esc_html( $item['details'] ); ?></span>
						<?php endif; ?>
						<?php if ( ! empty( $item['state'] ) ) : ?>
							<span class="lgre-status-state <?php echo esc_attr( $item['class'] ); ?>"><?php echo esc_html( $item['state'] ); ?></span>
						<?php elseif ( isset( $item['text'] ) ) : ?>
							<span class="lgre-status-count"><?php echo esc_html( $item['text'] ); ?></span>
						<?php endif; ?>
					</li>
				<?php endforeach; ?>
			</ul>
					</div>
				</div>
			</section>

			<?php settings_errors( 'lgre_recaptcha_v3_rotation' ); ?>
			<form id="lgre-settings-form" method="post" action="options.php">
				<?php settings_fields( 'lgre_recaptcha_group' ); ?>

				<section class="lgre-panel lgre-panel--recaptcha">
					<span class="lgre-panel-icon dashicons dashicons-update" aria-hidden="true"></span>
				<h2 id="lgre-recaptcha-settings"><?php esc_html_e( 'reCAPTCHA Settings', 'webart-login-shield-recaptcha' ); ?></h2>

				<p class="description">
					<?php
					printf(
						wp_kses_post(
							'<strong>%1$s</strong> %2$s<br />' .
							'<strong>%3$s</strong> %4$s<br />' .
							'<strong>%5$s</strong> %6$s'
						),
						esc_html__( 'Step 1:', 'webart-login-shield-recaptcha' ),
						esc_html__( 'Enter your reCAPTCHA Site Key and Secret Key.', 'webart-login-shield-recaptcha' ),
						esc_html__( 'Step 2:', 'webart-login-shield-recaptcha' ),
						esc_html__( 'Save the keys.', 'webart-login-shield-recaptcha' ),
						esc_html__( 'Step 3:', 'webart-login-shield-recaptcha' ),
						esc_html__( 'Verify the keys to enable reCAPTCHA.', 'webart-login-shield-recaptcha' )
					);
					?>
				</p>

				<table class="form-table" role="presentation">
					<tr>
						<th scope="row">
							<label for="lgre_recaptcha_enabled"><?php esc_html_e( 'Enable reCAPTCHA', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<label class="lgre-switch">
								<input type="hidden" name="<?php echo esc_attr( LGRE_OPTION_RECAPTCHA_ENABLED ); ?>" value="0" />
								<input
									type="checkbox"
									id="lgre_recaptcha_enabled"
									name="<?php echo esc_attr( LGRE_OPTION_RECAPTCHA_ENABLED ); ?>"
									value="1"
									<?php checked( $recaptcha_enabled ); ?>
									<?php disabled( $recaptcha_toggle_disabled ); ?> />
								<span class="lgre-slider"></span>
							</label>

							<p class="description">
								<?php esc_html_e( 'Protects WordPress login and password reset, plus enabled reCAPTCHA protection areas.', 'webart-login-shield-recaptcha' ); ?>
							</p>

							<?php if ( $recaptcha_toggle_disabled ) : ?>
								<p class="description">
									<strong><?php esc_html_e( 'Verify the saved keys below before enabling reCAPTCHA.', 'webart-login-shield-recaptcha' ); ?></strong>
								</p>
							<?php endif; ?>
						</td>
					</tr>

					<tr>
						<th scope="row">
							<label for="lgre_recaptcha_type"><?php esc_html_e( 'reCAPTCHA type', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<select name="<?php echo esc_attr( LGRE_OPTION_RECAPTCHA_CONFIG_TYPE ); ?>" id="lgre_recaptcha_type">
								<option value="<?php echo esc_attr( $recaptcha_type_v2 ); ?>" <?php selected( $recaptcha_type, $recaptcha_type_v2 ); ?>><?php esc_html_e( 'reCAPTCHA v2', 'webart-login-shield-recaptcha' ); ?></option>
								<option value="<?php echo esc_attr( $recaptcha_type_v3 ); ?>" <?php selected( $recaptcha_type, $recaptcha_type_v3 ); ?>><?php esc_html_e( 'reCAPTCHA v3', 'webart-login-shield-recaptcha' ); ?></option>
							</select>
							<p class="description">
								<?php esc_html_e( 'Choose a reCAPTCHA version (v2 or v3).', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-recaptcha-row lgre-recaptcha-v2-row">
						<th scope="row">
							<label for="lgre_recaptcha_site_key"><?php esc_html_e( 'Site key (reCAPTCHA v2)', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<input
								type="text"
								id="lgre_recaptcha_site_key"
								name="<?php echo esc_attr( LGRE_OPTION_SITE_KEY ); ?>"
								value="<?php echo esc_attr( $site_key ); ?>"
								class="regular-text lgre-recaptcha-key-field" />
							<p class="description">
								<?php esc_html_e( 'Paste your Google reCAPTCHA v2 Site Key.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-recaptcha-row lgre-recaptcha-v2-row">
						<th scope="row">
							<label for="lgre_recaptcha_secret_key"><?php esc_html_e( 'Secret Key (reCAPTCHA v2)', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<input
								type="password"
								autocomplete="new-password"
								spellcheck="false"
								id="lgre_recaptcha_secret_key"
								name="<?php echo esc_attr( LGRE_OPTION_SECRET_KEY ); ?>"
								value="<?php echo esc_attr( $secret_key ); ?>"
								class="regular-text lgre-recaptcha-key-field" />
							<p class="description">
								<?php esc_html_e( 'Paste your Google reCAPTCHA v2 Secret Key.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-recaptcha-row lgre-recaptcha-v2-row">
						<th scope="row">
							<?php esc_html_e( 'Verification', 'webart-login-shield-recaptcha' ); ?>
						</th>
						<td>
							<p style="margin:0;">
								<strong><?php esc_html_e( 'Verification status:', 'webart-login-shield-recaptcha' ); ?></strong>
								<?php $verification_badge_class = $verified_flag ? 'lgre-badge--success' : 'lgre-badge--danger'; ?>
								<span
									class="lgre-badge <?php echo esc_attr( $verification_badge_class ); ?>"
									id="lgre-recaptcha-verification-status"
									role="status"
									aria-live="polite"
								>
									<?php echo esc_html( $verification_status_label ); ?>
								</span>
							</p>

							<div style="height:30px;"></div>

							<p style="margin:0;">
								<button
									type="submit"
									class="button button-primary"
									name="submit"
									value="1"
									id="lgre-recaptcha-save-keys"
								>
									<?php esc_html_e( 'Save keys', 'webart-login-shield-recaptcha' ); ?>
								</button>

								<span style="display:inline-block;width:10px;"></span>

								<button
									type="button"
									class="button"
									id="lgre-recaptcha-verify-button"
									<?php disabled( $verify_button_disabled ); ?>
								>
									<?php esc_html_e( 'Verify reCAPTCHA', 'webart-login-shield-recaptcha' ); ?>
								</button>
							</p>

							<p class="description" style="margin-top:10px;">
								<?php esc_html_e( 'After entering or changing the keys, save and verify them.', 'webart-login-shield-recaptcha' ); ?>
							</p>

							<div id="lgre-recaptcha-verify-modal" style="display:none;">
								<div class="lgre-tb-verify">
									<p class="lgre-tb-verify__title">
										<strong><?php esc_html_e( 'Complete the reCAPTCHA challenge to verify your keys.', 'webart-login-shield-recaptcha' ); ?></strong>
									</p>

									<div id="lgre-recaptcha-verify-widget" class="lgre-tb-verify__widget"></div>

									<p id="lgre-recaptcha-verify-message" class="lgre-tb-verify__message"></p>

									<p class="lgre-tb-verify__actions">
										<a href="#" class="button" id="lgre-recaptcha-verify-close">
											<?php esc_html_e( 'Close', 'webart-login-shield-recaptcha' ); ?>
										</a>
									</p>
								</div>
							</div>
						</td>
					</tr>

					<tr class="lgre-recaptcha-row lgre-recaptcha-v3-row">
						<th scope="row">
							<label for="lgre_recaptcha_v3_site_key"><?php esc_html_e( 'Site key (reCAPTCHA v3)', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<input
								type="text"
								id="lgre_recaptcha_v3_site_key"
								name="<?php echo esc_attr( LGRE_OPTION_RECAPTCHA_V3_SITE_KEY ); ?>"
								value="<?php echo esc_attr( $v3_site_key ); ?>"
								class="regular-text lgre-recaptcha-key-field lgre-recaptcha-v3-key-field" />
							<p class="description">
								<?php esc_html_e( 'Paste your Google reCAPTCHA v3 Site Key.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-recaptcha-row lgre-recaptcha-v3-row">
						<th scope="row">
							<label for="lgre_recaptcha_v3_secret_key"><?php esc_html_e( 'Secret Key (reCAPTCHA v3)', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<input
								type="password"
								autocomplete="new-password"
								spellcheck="false"
								id="lgre_recaptcha_v3_secret_key"
								name="<?php echo esc_attr( LGRE_OPTION_RECAPTCHA_V3_SECRET_KEY ); ?>"
								value="<?php echo esc_attr( $v3_secret_key ); ?>"
								class="regular-text lgre-recaptcha-key-field lgre-recaptcha-v3-key-field" />
							<p class="description">
								<?php esc_html_e( 'Paste your Google reCAPTCHA v3 Secret Key.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-recaptcha-row lgre-recaptcha-v3-row">
						<th scope="row">
							<label for="lgre_recaptcha_v3_score_threshold"><?php esc_html_e( 'Score threshold (reCAPTCHA v3)', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<input
								type="number"
								id="lgre_recaptcha_v3_score_threshold"
								name="<?php echo esc_attr( LGRE_OPTION_RECAPTCHA_V3_SCORE_THRESHOLD ); ?>"
								min="0"
								max="1"
								step="0.1"
								value="<?php echo esc_attr( (string) $v3_score_threshold ); ?>" />
							<p class="description">
								<?php esc_html_e( 'Lower thresholds are less strict; higher thresholds are stricter. Recommended: 0.5.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-recaptcha-row lgre-recaptcha-v3-row">
						<th scope="row">
							<?php esc_html_e( 'Verification (reCAPTCHA v3)', 'webart-login-shield-recaptcha' ); ?>
						</th>
						<td>
							<p style="margin:0;">
								<strong><?php esc_html_e( 'Verification status:', 'webart-login-shield-recaptcha' ); ?></strong>
								<?php $v3_verification_badge_class = $v3_verified_flag ? 'lgre-badge--success' : 'lgre-badge--danger'; ?>
								<span
									class="lgre-badge <?php echo esc_attr( $v3_verification_badge_class ); ?>"
									id="lgre-recaptcha-v3-verification-status"
									role="status"
									aria-live="polite"
								>
									<?php echo esc_html( $v3_verification_status_label ); ?>
								</span>
							</p>

							<div style="height:30px;"></div>

							<p style="margin:0;">
								<button
									type="submit"
									class="button button-primary"
									name="submit"
									value="1"
									id="lgre-recaptcha-v3-save-keys"
								>
									<?php esc_html_e( 'Save keys', 'webart-login-shield-recaptcha' ); ?>
								</button>

								<span style="display:inline-block;width:10px;"></span>

								<button
									type="button"
									class="button"
									id="lgre-recaptcha-v3-verify-button"
									<?php disabled( $verify_v3_button_disabled ); ?>
								>
									<?php esc_html_e( 'Verify reCAPTCHA v3', 'webart-login-shield-recaptcha' ); ?>
								</button>
							</p>

							<p id="lgre-recaptcha-v3-verify-message" class="lgre-tb-verify__message" aria-live="polite"></p>

							<p class="description" style="margin-top:10px;">
								<?php esc_html_e( 'reCAPTCHA v3 uses risk scores and displays a Google badge. Save and verify the keys to enable it.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-recaptcha-row">
						<th scope="row">
							<label for="lgre_recaptcha_whitelist"><?php esc_html_e( 'Whitelist IPs (reCAPTCHA)', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<textarea
								id="lgre_recaptcha_whitelist"
								name="<?php echo esc_attr( LGRE_OPTION_RECAPTCHA_WHITELIST ); ?>"
								rows="6"
								class="large-text"><?php echo esc_textarea( $recaptcha_whitelist_raw ); ?></textarea>
							<p class="description">
								<?php esc_html_e( 'One IP per line (optional: IP | reason). These IPs bypass reCAPTCHA.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>
				</table>
				</section>

				<?php
				$wc_logout_redirect_raw = get_option( 'lgre_wc_logout_redirect_url', '' );
				$wc_logout_redirect     = is_string( $wc_logout_redirect_raw ) ? $wc_logout_redirect_raw : '';

				?>
				<section class="lgre-panel lgre-panel--form-protection">
					<span class="lgre-panel-icon dashicons dashicons-feedback" aria-hidden="true"></span>
					<h2><?php esc_html_e( 'reCAPTCHA Protection Areas', 'webart-login-shield-recaptcha' ); ?></h2>
					<p class="description lgre-form-protection-intro"><?php esc_html_e( 'Choose the areas to protect with reCAPTCHA.', 'webart-login-shield-recaptcha' ); ?></p>

					<table class="lgre-form-protection-table">
						<colgroup>
							<col style="width:32%" />
							<col style="width:12%" />
							<col style="width:23%" />
							<col style="width:33%" />
						</colgroup>
						<thead>
							<tr>
								<th scope="col"><?php esc_html_e( 'Area', 'webart-login-shield-recaptcha' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Activation', 'webart-login-shield-recaptcha' ); ?></th>
								<th scope="col"><?php esc_html_e( 'reCAPTCHA Alignment', 'webart-login-shield-recaptcha' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Additional Settings', 'webart-login-shield-recaptcha' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ( $recaptcha_form_rows as $form_row ) : ?>
								<?php
								$option_name        = $form_row['option'];
								$align_name         = $form_row['align'];
								$is_available       = $form_row['available'];
								$dependency_message = '';
								if ( ! $is_available ) {
									if ( 'lgre_wp_registration_recaptcha_enabled' === $option_name ) {
										$dependency_message = __( 'Enable public registration in WordPress Settings → General to use this feature (single-site only).', 'webart-login-shield-recaptcha' );
									} elseif ( 'lgre_wp_comments_recaptcha_enabled' === $option_name ) {
										$dependency_message = __( 'No public post type allows new comments by default, and no published content with open comments was found. Enable comments for new posts or an existing post to use this option.', 'webart-login-shield-recaptcha' );
									} elseif ( 'lgre_wc_reviews_recaptcha_enabled' === $option_name && function_exists( 'wc_reviews_enabled' ) ) {
										$dependency_message = __( 'Enable product reviews in WooCommerce settings to use this feature.', 'webart-login-shield-recaptcha' );
									} elseif ( $form_row['woocommerce'] ) {
										$dependency_message = file_exists( WP_PLUGIN_DIR . '/woocommerce/woocommerce.php' )
											? __( 'Activate WooCommerce to use this feature.', 'webart-login-shield-recaptcha' )
											: __( 'Install and activate WooCommerce to use this feature.', 'webart-login-shield-recaptcha' );
									} elseif ( function_exists( 'is_plugin_active' ) && is_plugin_active( 'elementor/elementor.php' ) ) {
										$dependency_message = file_exists( WP_PLUGIN_DIR . '/elementor-pro/elementor-pro.php' )
											? __( 'Activate Elementor Pro to use this feature.', 'webart-login-shield-recaptcha' )
											: __( 'Install and activate Elementor Pro to use this feature.', 'webart-login-shield-recaptcha' );
									} else {
										$dependency_message = file_exists( WP_PLUGIN_DIR . '/elementor/elementor.php' )
											? __( 'Activate Elementor to use this feature.', 'webart-login-shield-recaptcha' )
											: __( 'Install and activate Elementor to use this feature.', 'webart-login-shield-recaptcha' );
									}
								}
								$dependency_tooltip_id = $option_name . '-dependency-tooltip';
								$enabled_value         = $form_row['enabled'];
								$align_value           = get_option( $align_name, 'left' );
								$align_value           = is_string( $align_value ) && in_array( $align_value, array( 'left', 'center', 'right' ), true ) ? $align_value : 'left';
								?>
								<tr>
									<th scope="row" class="lgre-form-protection-name">
										<label for="<?php echo esc_attr( $option_name ); ?>"><?php echo esc_html( $form_row['label'] ); ?></label>
									</th>
									<td class="lgre-form-protection-toggle">
										<span class="lgre-form-protection-mobile-label" aria-hidden="true"><?php esc_html_e( 'Activation', 'webart-login-shield-recaptcha' ); ?></span>
										<?php if ( $is_available ) : ?>
											<input type="hidden" name="<?php echo esc_attr( $option_name ); ?>" value="0" />
										<?php endif; ?>
										<?php if ( $is_available ) : ?>
											<label class="lgre-switch">
												<input type="checkbox" id="<?php echo esc_attr( $option_name ); ?>" name="<?php echo esc_attr( $option_name ); ?>" value="1" <?php checked( '1', $enabled_value ); ?> <?php disabled( $form_row['woocommerce'] && ! $recaptcha_enabled ); ?> />
												<span class="lgre-slider"></span>
											</label>
										<?php else : ?>
											<span class="lgre-form-protection-unavailable">
												<button type="button" id="<?php echo esc_attr( $option_name ); ?>" class="lgre-switch lgre-form-protection-unavailable-trigger" aria-expanded="false" aria-controls="<?php echo esc_attr( $dependency_tooltip_id ); ?>" aria-label="<?php echo esc_attr( $form_row['label'] . '. ' . $dependency_message ); ?>">
													<span class="lgre-slider" aria-hidden="true"></span>
												</button>
												<span class="lgre-form-protection-tooltip" id="<?php echo esc_attr( $dependency_tooltip_id ); ?>" role="tooltip" hidden><?php echo esc_html( $dependency_message ); ?></span>
											</span>
										<?php endif; ?>
									</td>
									<td class="lgre-form-protection-alignment">
										<span class="lgre-form-protection-mobile-label" aria-hidden="true"><?php esc_html_e( 'reCAPTCHA Alignment', 'webart-login-shield-recaptcha' ); ?></span>
										<label class="screen-reader-text" for="<?php echo esc_attr( $align_name ); ?>"><?php esc_html_e( 'reCAPTCHA Alignment', 'webart-login-shield-recaptcha' ); ?></label>
										<select id="<?php echo esc_attr( $align_name ); ?>" name="<?php echo esc_attr( $align_name ); ?>" <?php disabled( ! $is_available || '1' !== $enabled_value || $recaptcha_type_v3 === $recaptcha_type ); ?>>
											<option value="left" <?php selected( 'left', $align_value ); ?>><?php esc_html_e( 'Left', 'webart-login-shield-recaptcha' ); ?></option>
											<option value="center" <?php selected( 'center', $align_value ); ?>><?php esc_html_e( 'Center', 'webart-login-shield-recaptcha' ); ?></option>
											<option value="right" <?php selected( 'right', $align_value ); ?>><?php esc_html_e( 'Right', 'webart-login-shield-recaptcha' ); ?></option>
										</select>
									</td>
									<td class="lgre-form-protection-additional<?php echo esc_attr( '' === $form_row['redirect'] ? ' lgre-form-protection-additional--empty' : '' ); ?>">
										<?php if ( 'elementor' === $form_row['redirect'] ) : ?>
											<input type="url" id="lgre_logout_redirect_url" name="<?php echo esc_attr( LGRE_OPTION_LOGOUT_REDIRECT ); ?>" value="<?php echo esc_attr( $logout_redirect ); ?>" class="regular-text" <?php disabled( ! $is_available || '1' !== (string) get_option( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' ) ); ?> />
											<label for="lgre_logout_redirect_url"><?php esc_html_e( 'Logout redirect URL (frontend)', 'webart-login-shield-recaptcha' ); ?></label>
										<?php elseif ( 'woocommerce' === $form_row['redirect'] ) : ?>
											<input type="url" id="lgre_wc_logout_redirect_url" name="lgre_wc_logout_redirect_url" value="<?php echo esc_attr( $wc_logout_redirect ); ?>" class="regular-text" <?php disabled( ! $woocommerce_available ); ?> />
											<label for="lgre_wc_logout_redirect_url"><?php esc_html_e( 'Logout redirect URL', 'webart-login-shield-recaptcha' ); ?></label>
											<?php if ( $woocommerce_available ) : ?>
												<span class="lgre-form-protection-help"><?php esc_html_e( 'Optional destination after logging out through WooCommerce.', 'webart-login-shield-recaptcha' ); ?></span>
											<?php endif; ?>
										<?php else : ?>
											<span class="lgre-form-protection-empty" aria-hidden="true">—</span>
										<?php endif; ?>
									</td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
				</section>

				<section class="lgre-panel lgre-panel--login-protect">
					<span class="lgre-panel-icon dashicons dashicons-admin-network" aria-hidden="true"></span>
					<h2><?php esc_html_e( 'Login Protect', 'webart-login-shield-recaptcha' ); ?></h2>

				<table class="form-table" role="presentation">
					<tr class="lgre-login-protect-grid-row">
						<td colspan="2">
							<div class="lgre-login-protect-grid">
								<div class="lgre-login-protect-grid-item">
									<label class="lgre-login-protect-grid-label" for="lgre_login_protect_enabled"><?php esc_html_e( 'Enable Login Protect', 'webart-login-shield-recaptcha' ); ?></label>
									<label class="lgre-switch">
										<input type="hidden" name="<?php echo esc_attr( LGRE_OPTION_LOGIN_PROTECT_ENABLED ); ?>" value="0" />
										<input
											type="checkbox"
											id="lgre_login_protect_enabled"
											name="<?php echo esc_attr( LGRE_OPTION_LOGIN_PROTECT_ENABLED ); ?>"
											value="1" <?php checked( $login_protect_enabled ); ?> />
										<span class="lgre-slider"></span>
									</label>
									<p class="description">
										<?php esc_html_e( 'Limits failed login attempts by IP address.', 'webart-login-shield-recaptcha' ); ?>
									</p>
								</div>
								<div class="lgre-login-protect-grid-item lgre-login-protect-row <?php echo esc_attr( $login_protect_enabled ? '' : 'lgre-login-protect-disabled' ); ?>">
									<label class="lgre-login-protect-grid-label" for="lgre_login_protect_max_attempts"><?php esc_html_e( 'Maximum login attempts', 'webart-login-shield-recaptcha' ); ?></label>
									<input
										type="number"
										id="lgre_login_protect_max_attempts"
										name="<?php echo esc_attr( LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS ); ?>"
										min="0"
										max="99"
										class="lgre-login-protect-field"
										value="<?php echo esc_attr( (string) $max_attempts ); ?>"
										<?php disabled( ! $login_protect_enabled ); ?> />
									<p class="description">
										<?php esc_html_e( 'Number of failed attempts before blocking an IP.', 'webart-login-shield-recaptcha' ); ?>
										<br />
										<?php esc_html_e( '0 = No attempt limit.', 'webart-login-shield-recaptcha' ); ?>
									</p>
								</div>
								<div class="lgre-login-protect-grid-item lgre-login-protect-row <?php echo esc_attr( $login_protect_enabled ? '' : 'lgre-login-protect-disabled' ); ?>">
									<label class="lgre-login-protect-grid-label" for="lgre_login_protect_time_window"><?php esc_html_e( 'Time window (minutes)', 'webart-login-shield-recaptcha' ); ?></label>
									<input
										type="number"
										id="lgre_login_protect_time_window"
										name="<?php echo esc_attr( LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW ); ?>"
										min="0"
										max="60"
										class="lgre-login-protect-field"
										value="<?php echo esc_attr( (string) $time_window ); ?>"
										<?php disabled( ! $login_protect_enabled ); ?> />
									<p class="description">
										<?php esc_html_e( 'Time period for counting failed attempts.', 'webart-login-shield-recaptcha' ); ?>
										<br />
										<?php esc_html_e( '0 = No time limit.', 'webart-login-shield-recaptcha' ); ?>
									</p>
								</div>
								<div class="lgre-login-protect-grid-item lgre-login-protect-row <?php echo esc_attr( $login_protect_enabled ? '' : 'lgre-login-protect-disabled' ); ?>">
									<label class="lgre-login-protect-grid-label" for="lgre_login_protect_lockout_time"><?php esc_html_e( 'Lockout duration (minutes)', 'webart-login-shield-recaptcha' ); ?></label>
									<input
										type="number"
										id="lgre_login_protect_lockout_time"
										name="<?php echo esc_attr( LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME ); ?>"
										min="0"
										max="60"
										class="lgre-login-protect-field"
										value="<?php echo esc_attr( (string) $lockout_time ); ?>"
										<?php disabled( ! $login_protect_enabled ); ?> />
									<p class="description">
										<?php esc_html_e( 'How long an IP remains blocked.', 'webart-login-shield-recaptcha' ); ?>
										<br />
										<?php esc_html_e( '0 = No lockout.', 'webart-login-shield-recaptcha' ); ?>
									</p>
								</div>
							</div>
						</td>
					</tr>

					<tr class="lgre-login-protect-row <?php echo esc_attr( $login_protect_enabled ? '' : 'lgre-login-protect-disabled' ); ?>">
						<th scope="row">
							<label for="lgre_login_protect_message"><?php esc_html_e( 'Block message', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<textarea
								id="lgre_login_protect_message"
								name="<?php echo esc_attr( LGRE_OPTION_LOGIN_PROTECT_MESSAGE ); ?>"
								rows="6"
								class="large-text lgre-login-protect-field"
								<?php disabled( ! $login_protect_enabled ); ?>><?php echo esc_textarea( $block_message ); ?></textarea>
							<p class="description">
								<?php esc_html_e( 'Message shown to blocked users. Leave blank to use the default.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-login-protect-row <?php echo esc_attr( $login_protect_enabled ? '' : 'lgre-login-protect-disabled' ); ?>">
						<th scope="row">
							<label for="lgre_login_protect_whitelist"><?php esc_html_e( 'Whitelist IPs (Login Protect)', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<textarea
								id="lgre_login_protect_whitelist"
								name="<?php echo esc_attr( LGRE_OPTION_LOGIN_PROTECT_WHITELIST ); ?>"
								rows="6"
								class="large-text lgre-login-protect-field"
								<?php disabled( ! $login_protect_enabled ); ?>><?php echo esc_textarea( $whitelist_raw ); ?></textarea>
							<p class="description">
								<?php esc_html_e( 'One IP per line (optional: IP | reason). These IPs bypass Login Protect limits.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-login-protect-row <?php echo esc_attr( $login_protect_enabled ? '' : 'lgre-login-protect-disabled' ); ?>">
						<th scope="row">
							<label for="lgre_protect_rest"><?php esc_html_e( 'Protect login via REST API', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<label>
								<input type="hidden" name="<?php echo esc_attr( LGRE_OPTION_PROTECT_REST ); ?>" value="0" />
								<input
									type="checkbox"
									id="lgre_protect_rest"
									name="<?php echo esc_attr( LGRE_OPTION_PROTECT_REST ); ?>"
									value="1"
									class="lgre-login-protect-field"
									<?php checked( $protect_rest ); ?>
									<?php disabled( ! $login_protect_enabled ); ?> />
								<?php esc_html_e( 'Apply Login Protect limits to REST API logins', 'webart-login-shield-recaptcha' ); ?>
							</label>
							<p class="description">
								<?php esc_html_e( 'Enable only if no external integrations depend on REST API logins.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-login-protect-row <?php echo esc_attr( $login_protect_enabled ? '' : 'lgre-login-protect-disabled' ); ?>">
						<th scope="row">
							<label for="lgre_protect_xmlrpc"><?php esc_html_e( 'Protect login via XML-RPC', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<label>
								<input type="hidden" name="<?php echo esc_attr( LGRE_OPTION_PROTECT_XMLRPC ); ?>" value="0" />
								<input
									type="checkbox"
									id="lgre_protect_xmlrpc"
									name="<?php echo esc_attr( LGRE_OPTION_PROTECT_XMLRPC ); ?>"
									value="1"
									class="lgre-login-protect-field"
									<?php checked( $protect_xmlrpc ); ?>
									<?php disabled( ! $login_protect_enabled ); ?> />
								<?php esc_html_e( 'Apply Login Protect limits to XML-RPC logins', 'webart-login-shield-recaptcha' ); ?>
							</label>
							<p class="description">
								<?php esc_html_e( 'May affect mobile apps and integrations using XML-RPC. Enable only if they are not needed.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>
				</table>
				</section>

				<section class="lgre-panel lgre-panel--advanced">
					<span class="lgre-panel-icon dashicons dashicons-admin-generic" aria-hidden="true"></span>
				<?php

				lgre_render_advanced_section(
					$advanced_section_enabled,
					$adv_login_url_slug,
					$adv_protect_default_slug
				);
				?>
				</section>

				<section class="lgre-panel lgre-panel--ip-blocklist">
					<span class="lgre-panel-icon dashicons dashicons-shield" aria-hidden="true"></span>
				<h2><?php esc_html_e( 'IP Blocklist (WordPress requests)', 'webart-login-shield-recaptcha' ); ?></h2>

				<p class="description">
					<?php esc_html_e( 'Blocks selected IP addresses when requests are processed by WordPress. Cached pages and static files served without WordPress may remain accessible.', 'webart-login-shield-recaptcha' ); ?>
				</p>

				<table class="form-table" role="presentation">
					<tr>
						<th scope="row">
							<label for="lgre_ip_blocklist_enabled"><?php esc_html_e( 'Enable IP blocking', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<label class="lgre-switch">
								<input type="hidden" name="lgre_ip_blocklist_enabled" value="0" />
								<input
									type="checkbox"
									id="lgre_ip_blocklist_enabled"
									name="lgre_ip_blocklist_enabled"
									value="1"
									<?php checked( $ip_blocklist_enabled ); ?> />
								<span class="lgre-slider"></span>
							</label>

							<p class="description">
								<?php esc_html_e( 'Blocked requests processed by WordPress receive HTTP 403. Protection of requests handled before WordPress depends on the server configuration.', 'webart-login-shield-recaptcha' ); ?>
							</p>
						</td>
					</tr>

					<tr class="lgre-ip-blocklist-row <?php echo esc_attr( $ip_blocklist_enabled ? '' : 'lgre-ip-blocklist-disabled' ); ?>">
						<th scope="row">
							<label for="lgre_ip_blocklist"><?php esc_html_e( 'Permanent IP blocklist', 'webart-login-shield-recaptcha' ); ?></label>
						</th>
						<td>
							<textarea
								id="lgre_ip_blocklist"
								name="lgre_ip_blocklist"
								rows="6"
								class="large-text lgre-ip-blocklist-field"
								<?php disabled( ! $ip_blocklist_enabled ); ?>><?php echo esc_textarea( $ip_blocklist_raw ); ?></textarea>

							<p class="description">
								<?php esc_html_e( 'One IP per line (optional: IP | reason).', 'webart-login-shield-recaptcha' ); ?>
							</p>

							<p class="description">
								<strong><?php esc_html_e( 'Do not block your own IP unless you can disable the plugin using FTP or another access method.', 'webart-login-shield-recaptcha' ); ?></strong>
							</p>
						</td>
					</tr>
				</table>
				</section>
			</form>

			<section class="lgre-panel lgre-panel--events">
				<span class="lgre-panel-icon dashicons dashicons-list-view" aria-hidden="true"></span>
			<h2><?php esc_html_e( 'Recent protection events', 'webart-login-shield-recaptcha' ); ?></h2>

			<?php lgre_render_event_log_table( $event_log ); ?>
			</section>

			<section class="lgre-panel lgre-panel--blocked-ips">
				<span class="lgre-panel-icon dashicons dashicons-lock" aria-hidden="true"></span>
			<h2><?php esc_html_e( 'Blocked IP addresses', 'webart-login-shield-recaptcha' ); ?></h2>

			<?php lgre_render_blocked_ips_table( $blocked_list ); ?>
			</section>

			<section class="lgre-panel lgre-panel--uninstall">
				<span class="lgre-panel-icon dashicons dashicons-trash" aria-hidden="true"></span>
			<h2><?php esc_html_e( 'Delete data on uninstall', 'webart-login-shield-recaptcha' ); ?></h2>

			<table class="form-table" role="presentation">
				<tr>
					<th scope="row">
						<label for="lgre_delete_data_on_uninstall"><?php esc_html_e( 'Delete plugin data', 'webart-login-shield-recaptcha' ); ?></label>
					</th>
					<td>
						<label>
							<input form="lgre-settings-form" type="hidden" name="<?php echo esc_attr( LGRE_OPTION_DELETE_DATA ); ?>" value="0" />
							<input
								form="lgre-settings-form"
								type="checkbox"
								id="lgre_delete_data_on_uninstall"
								name="<?php echo esc_attr( LGRE_OPTION_DELETE_DATA ); ?>"
								value="1" <?php checked( '1', $delete_data ); ?> />
							<?php esc_html_e( 'Remove saved plugin data when the plugin is uninstalled.', 'webart-login-shield-recaptcha' ); ?>
						</label>
					</td>
				</tr>
			</table>
			</section>

			<div class="lgre-save-toolbar lgre-save-toolbar--bottom">
				<?php submit_button( '', 'primary', 'submit', true, array( 'form' => 'lgre-settings-form' ) ); ?>
			</div>
		</div>
		<?php
	}
}
