<?php
/**
 * Event log and blocked IPs admin UI for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Internal helper: check if the current admin request targets this plugin settings page.
 *
 * @return bool
 */
if ( ! function_exists( 'lgre_is_settings_page_request' ) ) {
    function lgre_is_settings_page_request() {
        // HARDENING: Use $_GET directly for reliability.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $page = ( isset( $_GET['page'] ) && is_string( $_GET['page'] ) ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
        $page = substr( $page, 0, 100 );

        if ( '' === $page ) {
            return false;
        }

        // Prefer constant when available, otherwise fall back to the known default slug.
        $expected = defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ? (string) LGRE_SETTINGS_PAGE_SLUG : 'webart-login-shield-recaptcha';
        $expected = sanitize_key( $expected );
        $expected = substr( $expected, 0, 100 );

        return ( $expected === $page );
    }
}

if ( ! function_exists( 'lgre_get_event_source_label' ) ) {
    function lgre_get_event_source_label( $source ) {
        $source = sanitize_key( (string) $source );

        switch ( $source ) {
            case 'elementor':
                return __( 'Elementor Login', 'webart-login-shield-recaptcha' );
            case 'elementor-form':
                return __( 'Elementor Form', 'webart-login-shield-recaptcha' );
            case 'wp-login':
                return __( 'WordPress login form', 'webart-login-shield-recaptcha' );
            case 'rest':
                return __( 'REST API', 'webart-login-shield-recaptcha' );
            case 'xmlrpc':
                return __( 'XML-RPC', 'webart-login-shield-recaptcha' );
            default:
                return __( 'Other / unknown', 'webart-login-shield-recaptcha' );
        }
    }
}

if ( ! function_exists( 'lgre_get_event_type_label' ) ) {
    function lgre_get_event_type_label( $type ) {
        $type = sanitize_key( (string) $type );

        switch ( $type ) {
            case 'failed_login':
                return __( 'Failed login', 'webart-login-shield-recaptcha' );
            case 'blocked_login':
                return __( 'Login blocked (IP locked)', 'webart-login-shield-recaptcha' );
            case 'captcha_missing':
                return __( 'reCAPTCHA error: response missing', 'webart-login-shield-recaptcha' );
            case 'captcha_failed':
                return __( 'reCAPTCHA error: verification failed', 'webart-login-shield-recaptcha' );
            case 'login_success':
                return __( 'Successful login', 'webart-login-shield-recaptcha' );
            case 'unblock_ip':
                return __( 'IP address unlocked', 'webart-login-shield-recaptcha' );
            case 'unblock_all':
                return __( 'All IP addresses unlocked', 'webart-login-shield-recaptcha' );
            case 'ip_locked':
                return __( 'IP address locked (Login Protect)', 'webart-login-shield-recaptcha' );
            case 'captcha_skipped_whitelist':
                return __( 'reCAPTCHA skipped (IP allowlisted)', 'webart-login-shield-recaptcha' );
            case 'login_protect_skipped_whitelist':
                return __( 'Login Protect skipped (IP allowlisted)', 'webart-login-shield-recaptcha' );
            case 'login_protect_skipped_noncredential':
                return __( 'Login Protect skipped (non-credential error)', 'webart-login-shield-recaptcha' );
            default:
                return __( 'Protection event', 'webart-login-shield-recaptcha' );
        }
    }
}

if ( ! function_exists( 'lgre_get_event_type_icon_class' ) ) {
    function lgre_get_event_type_icon_class( $type ) {
        $type = sanitize_key( (string) $type );

        switch ( $type ) {
            case 'login_success':
                return 'dashicons-yes';
            case 'failed_login':
                return 'dashicons-no-alt';
            case 'blocked_login':
            case 'ip_locked':
                return 'dashicons-lock';
            case 'captcha_failed':
                return 'dashicons-shield-alt';
            case 'unblock_ip':
            case 'unblock_all':
                return 'dashicons-unlock';
            case 'captcha_skipped_whitelist':
                return 'dashicons-shield-alt';
            case 'login_protect_skipped_whitelist':
            case 'login_protect_skipped_noncredential':
                return 'dashicons-admin-network';
            default:
                return 'dashicons-shield-alt';
        }
    }
}

if ( ! function_exists( 'lgre_handle_unblock_ip_request' ) ) {
    function lgre_handle_unblock_ip_request() {
        if ( ! is_admin() || ! current_user_can( 'manage_options' ) ) {
            return;
        }

        // Only handle requests on our settings screen.
        if ( ! lgre_is_settings_page_request() ) {
            return;
        }

        $is_get  = ( isset( $_GET['lgre_unblock_ip'] ) && is_string( $_GET['lgre_unblock_ip'] ) );
        $is_post = ( isset( $_POST['lgre_unblock_ip'] ) && is_string( $_POST['lgre_unblock_ip'] ) );

        if ( ! $is_get && ! $is_post ) {
            return;
        }

        if ( $is_get ) {
            if ( ! check_admin_referer( 'lgre_unblock_ip_action' ) ) {
                return;
            }

            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $unblock_ip = sanitize_text_field( wp_unslash( $_GET['lgre_unblock_ip'] ) );
        } else {
            if ( ! check_admin_referer( 'lgre_unblock_ip_action', '_wpnonce_lgre_unblock_ip' ) ) {
                return;
            }

            // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
            $unblock_ip = sanitize_text_field( wp_unslash( $_POST['lgre_unblock_ip'] ) );
        }

        // HARDENING: Bound length (IPv6 textual max length is 45).
        $unblock_ip = substr( $unblock_ip, 0, 45 );

        if ( '' === $unblock_ip ) {
            return;
        }

        if ( false === filter_var( $unblock_ip, FILTER_VALIDATE_IP ) ) {
            return;
        }

        if ( ! function_exists( 'lgre_reset_ip_lock' ) ) {
            return;
        }

        lgre_reset_ip_lock( $unblock_ip );

        if ( function_exists( 'lgre_log_event' ) ) {
            lgre_log_event(
                'unblock_ip',
                array(
                    'ip'       => $unblock_ip,
                    'username' => '',
                    'source'   => 'wp-login',
                )
            );
        }

        $redirect_url = wp_get_referer();
        if ( ! $redirect_url ) {
            $slug         = defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ? (string) LGRE_SETTINGS_PAGE_SLUG : 'webart-login-shield-recaptcha';
            $redirect_url = admin_url( 'admin.php?page=' . rawurlencode( $slug ) );
        }

        $redirect_url = remove_query_arg(
            array( 'lgre_unblock_ip', 'lgre_unblock_all', '_wpnonce', '_wpnonce_lgre_unblock_ip' ),
            $redirect_url
        );

        wp_safe_redirect( $redirect_url );
        exit;
    }
}

if ( ! function_exists( 'lgre_handle_unblock_all_request' ) ) {
    function lgre_handle_unblock_all_request() {
        if ( ! is_admin() || ! current_user_can( 'manage_options' ) ) {
            return;
        }

        // Only handle requests on our settings screen.
        if ( ! lgre_is_settings_page_request() ) {
            return;
        }

        $is_get  = ( isset( $_GET['lgre_unblock_all'] ) && is_string( $_GET['lgre_unblock_all'] ) );
        $is_post = ( isset( $_POST['lgre_unblock_all'] ) && is_string( $_POST['lgre_unblock_all'] ) );

        if ( ! $is_get && ! $is_post ) {
            return;
        }

        if ( $is_get ) {
            if ( ! check_admin_referer( 'lgre_unblock_all_action' ) ) {
                return;
            }

            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $requested = sanitize_key( wp_unslash( $_GET['lgre_unblock_all'] ) );
        } else {
            if ( ! check_admin_referer( 'lgre_unblock_all_action', '_wpnonce_lgre_unblock_all' ) ) {
                return;
            }

            // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
            $requested = sanitize_key( wp_unslash( $_POST['lgre_unblock_all'] ) );
        }

        $requested = substr( $requested, 0, 5 );

        if ( '1' !== $requested ) {
            return;
        }

        if ( ! function_exists( 'lgre_reset_ip_lock' ) ) {
            return;
        }

        lgre_reset_ip_lock( '' );

        if ( function_exists( 'lgre_log_event' ) ) {
            lgre_log_event(
                'unblock_all',
                array(
                    'ip'       => '',
                    'username' => '',
                    'source'   => 'wp-login',
                )
            );
        }

        $redirect_url = wp_get_referer();
        if ( ! $redirect_url ) {
            $slug         = defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ? (string) LGRE_SETTINGS_PAGE_SLUG : 'webart-login-shield-recaptcha';
            $redirect_url = admin_url( 'admin.php?page=' . rawurlencode( $slug ) );
        }

        $redirect_url = remove_query_arg(
            array( 'lgre_unblock_ip', 'lgre_unblock_all', '_wpnonce', '_wpnonce_lgre_unblock_all' ),
            $redirect_url
        );

        wp_safe_redirect( $redirect_url );
        exit;
    }
}

if ( ! function_exists( 'lgre_handle_clear_event_log_request' ) ) {
    function lgre_handle_clear_event_log_request() {
        if ( ! is_admin() || ! current_user_can( 'manage_options' ) ) {
            return;
        }

        // Only handle requests on our settings screen.
        if ( ! lgre_is_settings_page_request() ) {
            return;
        }

        // HARDENING: Use $_GET directly.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $clear_requested = ( isset( $_GET['lgre_clear_event_log'] ) && is_string( $_GET['lgre_clear_event_log'] ) )
            ? sanitize_key( wp_unslash( $_GET['lgre_clear_event_log'] ) )
            : '';
        $clear_requested = substr( $clear_requested, 0, 5 );

        if ( '1' !== $clear_requested ) {
            return;
        }

        if ( ! check_admin_referer( 'lgre_clear_event_log_action' ) ) {
            return;
        }

        if ( function_exists( 'lgre_update_option_noautoload' ) ) {
            lgre_update_option_noautoload( LGRE_OPTION_EVENT_LOG, array() );
        } else {
            update_option( LGRE_OPTION_EVENT_LOG, array(), false );
        }

        $redirect_url = wp_get_referer();
        if ( ! $redirect_url ) {
            $slug         = defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ? (string) LGRE_SETTINGS_PAGE_SLUG : 'webart-login-shield-recaptcha';
            $redirect_url = admin_url( 'admin.php?page=' . rawurlencode( $slug ) );
        }

        $redirect_url = remove_query_arg(
            array( 'lgre_clear_event_log', '_wpnonce' ),
            $redirect_url
        );

        wp_safe_redirect( $redirect_url );
        exit;
    }
}

if ( ! function_exists( 'lgre_render_event_log_table' ) ) {
    function lgre_render_event_log_table( $event_log ) {
        if ( ! is_array( $event_log ) ) {
            $event_log = array();
        }

        if ( ! empty( $event_log ) ) {
            $event_log = array_slice( $event_log, -30, null, true );
            $event_log = array_reverse( $event_log, true );
        }

        if ( empty( $event_log ) ) :
            ?>
            <p><?php esc_html_e( 'No events have been logged yet.', 'webart-login-shield-recaptcha' ); ?></p>
            <?php
            return;
        endif;
        ?>
        <table class="widefat striped">
            <thead>
                <tr>
                    <th><?php esc_html_e( 'Time', 'webart-login-shield-recaptcha' ); ?></th>
                    <th><?php esc_html_e( 'IP address', 'webart-login-shield-recaptcha' ); ?></th>
                    <th><?php esc_html_e( 'Login / email', 'webart-login-shield-recaptcha' ); ?></th>
                    <th><?php esc_html_e( 'Source', 'webart-login-shield-recaptcha' ); ?></th>
                    <th><?php esc_html_e( 'Event', 'webart-login-shield-recaptcha' ); ?></th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ( $event_log as $event ) : ?>
                    <?php
                    if ( ! is_array( $event ) ) {
                        continue;
                    }

                    $type = isset( $event['type'] ) ? sanitize_key( (string) $event['type'] ) : '';

                    if ( 'captcha_missing' === $type ) {
                        continue;
                    }

                    // HARDENING (2): Normalize and bound output lengths to mitigate UI/DOM bloat from polluted stored values.
                    $event_ip       = isset( $event['ip'] ) ? (string) $event['ip'] : '';
                    $event_username = isset( $event['username'] ) ? (string) $event['username'] : '';

                    $event_ip       = sanitize_text_field( $event_ip );
                    $event_username = sanitize_text_field( $event_username );

                    $event_ip       = substr( $event_ip, 0, 45 );
                    $event_username = substr( $event_username, 0, 100 );
                    ?>
                    <tr>
                        <td>
                            <?php
                            $time = isset( $event['time'] ) ? (int) $event['time'] : 0;

                            if ( $time > 0 ) {
                                echo esc_html(
                                    date_i18n(
                                        get_option( 'date_format' ) . ' ' . get_option( 'time_format' ),
                                        $time
                                    )
                                );
                            } else {
                                esc_html_e( 'N/A', 'webart-login-shield-recaptcha' );
                            }
                            ?>
                        </td>
                        <td><?php echo esc_html( $event_ip ); ?></td>
                        <td><?php echo esc_html( $event_username ); ?></td>
                        <td>
                            <?php
                            $source       = isset( $event['source'] ) ? (string) $event['source'] : '';
                            $source_label = lgre_get_event_source_label( $source );
                            echo esc_html( $source_label );
                            ?>
                        </td>
                        <td>
                            <?php
                            $label      = lgre_get_event_type_label( $type );
                            $icon_class = lgre_get_event_type_icon_class( $type );

                            if ( $icon_class ) :
                                ?>
                                <span class="lgre-status-icon dashicons <?php echo esc_attr( $icon_class ); ?>"></span>
                                <?php
                            endif;

                            echo esc_html( $label );
                            ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
        <?php
        $base_url = admin_url( 'admin.php' );
        $slug     = defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ? (string) LGRE_SETTINGS_PAGE_SLUG : 'webart-login-shield-recaptcha';

        $clear_log_url = wp_nonce_url(
            add_query_arg(
                array(
                    'page'                 => $slug,
                    'lgre_clear_event_log' => '1',
                ),
                $base_url
            ),
            'lgre_clear_event_log_action'
        );
        ?>

        <p class="lgre-clear-event-log-actions" style="margin-top:10px;">
            <a class="button" href="<?php echo esc_url( $clear_log_url ); ?>">
                <?php esc_html_e( 'Clear events', 'webart-login-shield-recaptcha' ); ?>
            </a>
        </p>
        <?php
    }
}

if ( ! function_exists( 'lgre_render_blocked_ips_table' ) ) {
    function lgre_render_blocked_ips_table( $blocked_list ) {
        if ( ! is_array( $blocked_list ) ) {
            $blocked_list = array();
        }

        $blocked_count = count( $blocked_list );

        if ( $blocked_count > 0 ) :
            ?>
            <p class="description">
                <?php
                printf(
                    /* translators: %d: number of blocked IP addresses. */
                    esc_html__( 'Number of blocked IP addresses: %d', 'webart-login-shield-recaptcha' ),
                    (int) $blocked_count
                );
                ?>
            </p>
            <?php
        endif;

        // HARDENING (1): Normalize/validate current IP before using it in UI and lookups.
        $current_ip_raw = function_exists( 'lgre_get_client_ip' ) ? lgre_get_client_ip() : '';
        $current_ip_raw = is_string( $current_ip_raw ) ? trim( $current_ip_raw ) : '';
        $current_ip_raw = sanitize_text_field( $current_ip_raw );
        $current_ip_raw = substr( $current_ip_raw, 0, 45 );

        $current_ip = ( '' !== $current_ip_raw && false !== filter_var( $current_ip_raw, FILTER_VALIDATE_IP ) )
            ? $current_ip_raw
            : '';

        if ( '' !== $current_ip ) {
            if ( isset( $blocked_list[ $current_ip ] ) ) {
                $entry        = is_array( $blocked_list[ $current_ip ] ) ? $blocked_list[ $current_ip ] : array();
                $locked_until = isset( $entry['lockout_until'] ) ? (int) $entry['lockout_until'] : 0;

                if ( $locked_until > 0 ) {
                    $locked_until_str = date_i18n(
                        get_option( 'date_format' ) . ' ' . get_option( 'time_format' ),
                        $locked_until
                    );

                    printf(
                        '<p class="lgre-ip-status-blocked">' .
                        /* translators: 1: current IP address, 2: lockout end date/time. */
                        esc_html__( 'Your current IP (%1$s) is currently blocked by Login Protect until %2$s.', 'webart-login-shield-recaptcha' ) .
                        '</p>',
                        esc_html( $current_ip ),
                        esc_html( $locked_until_str )
                    );
                } else {
                    printf(
                        '<p class="lgre-ip-status-blocked">' .
                        /* translators: %s: current IP address. */
                        esc_html__( 'Your current IP (%s) is currently blocked by Login Protect.', 'webart-login-shield-recaptcha' ) .
                        '</p>',
                        esc_html( $current_ip )
                    );
                }
            } else {
                printf(
                    '<p class="lgre-ip-status-ok">' .
                    /* translators: %s: current IP address. */
                    esc_html__( 'Your current IP (%s) is not blocked by Login Protect.', 'webart-login-shield-recaptcha' ) .
                    '</p>',
                    esc_html( $current_ip )
                );
            }
        }

        if ( empty( $blocked_list ) ) :
            ?>
            <p><?php esc_html_e( 'No IP addresses are currently blocked.', 'webart-login-shield-recaptcha' ); ?></p>
            <?php
            return;
        endif;

        $base_url = admin_url( 'admin.php' );
        ?>
        <table class="widefat striped">
            <thead>
                <tr>
                    <th><?php esc_html_e( 'IP address', 'webart-login-shield-recaptcha' ); ?></th>
                    <th><?php esc_html_e( 'Last username', 'webart-login-shield-recaptcha' ); ?></th>
                    <th><?php esc_html_e( 'Attempts', 'webart-login-shield-recaptcha' ); ?></th>
                    <th><?php esc_html_e( 'Locked until', 'webart-login-shield-recaptcha' ); ?></th>
                    <th><?php esc_html_e( 'Actions', 'webart-login-shield-recaptcha' ); ?></th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ( $blocked_list as $ip_addr => $entry ) : ?>
                    <?php
                    $ip_addr = (string) $ip_addr;
                    $entry   = is_array( $entry ) ? $entry : array();

                    // HARDENING (3): Validate/bound IP before using it in URLs and UI.
                    $ip_addr_safe = sanitize_text_field( $ip_addr );
                    $ip_addr_safe = substr( $ip_addr_safe, 0, 45 );

                    if ( '' === $ip_addr_safe || false === filter_var( $ip_addr_safe, FILTER_VALIDATE_IP ) ) {
                        continue;
                    }

                    $slug = defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ? (string) LGRE_SETTINGS_PAGE_SLUG : 'webart-login-shield-recaptcha';

                    $unlock_url = wp_nonce_url(
                        add_query_arg(
                            array(
                                'page'            => $slug,
                                'lgre_unblock_ip' => $ip_addr_safe,
                            ),
                            $base_url
                        ),
                        'lgre_unblock_ip_action'
                    );

                    $last_username = isset( $entry['last_username'] ) ? (string) $entry['last_username'] : '';
                    $last_username = sanitize_text_field( $last_username );
                    $last_username = substr( $last_username, 0, 100 );

                    $attempts = isset( $entry['attempts'] ) ? (int) $entry['attempts'] : 0;
                    if ( $attempts < 0 ) {
                        $attempts = 0;
                    } elseif ( $attempts > 9999 ) {
                        $attempts = 9999;
                    }
                    ?>
                    <tr>
                        <td><?php echo esc_html( $ip_addr_safe ); ?></td>
                        <td><?php echo esc_html( $last_username ); ?></td>
                        <td><?php echo esc_html( (int) $attempts ); ?></td>
                        <td>
                            <?php
                            $locked_until = isset( $entry['lockout_until'] ) ? (int) $entry['lockout_until'] : 0;

                            if ( $locked_until > 0 ) {
                                echo esc_html(
                                    date_i18n(
                                        get_option( 'date_format' ) . ' ' . get_option( 'time_format' ),
                                        $locked_until
                                    )
                                );
                            } else {
                                esc_html_e( 'Not locked', 'webart-login-shield-recaptcha' );
                            }
                            ?>
                        </td>
                        <td>
                            <a class="button" href="<?php echo esc_url( $unlock_url ); ?>">
                                <?php esc_html_e( 'Unlock', 'webart-login-shield-recaptcha' ); ?>
                            </a>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>

        <?php
        $slug = defined( 'LGRE_SETTINGS_PAGE_SLUG' ) ? (string) LGRE_SETTINGS_PAGE_SLUG : 'webart-login-shield-recaptcha';

        $unlock_all_url = wp_nonce_url(
            add_query_arg(
                array(
                    'page'             => $slug,
                    'lgre_unblock_all' => '1',
                ),
                $base_url
            ),
            'lgre_unblock_all_action'
        );
        ?>

        <p class="lgre-unblock-all-actions" style="margin-top:10px;">
            <a class="button" href="<?php echo esc_url( $unlock_all_url ); ?>">
                <?php esc_html_e( 'Unlock all', 'webart-login-shield-recaptcha' ); ?>
            </a>
        </p>
        <?php
    }
}

/**
 * IMPORTANT UX FIX:
 * Run unblock handlers early (admin_init) so redirects happen before any admin HTML is rendered.
 * This prevents the "grey screen / partial admin UI" after clicking Unlock / Unlock all.
 */
if ( ! has_action( 'admin_init', 'lgre_handle_unblock_ip_request' ) ) {
    add_action( 'admin_init', 'lgre_handle_unblock_ip_request' );
}
if ( ! has_action( 'admin_init', 'lgre_handle_unblock_all_request' ) ) {
    add_action( 'admin_init', 'lgre_handle_unblock_all_request' );
}
if ( ! has_action( 'admin_init', 'lgre_handle_clear_event_log_request' ) ) {
    add_action( 'admin_init', 'lgre_handle_clear_event_log_request' );
}
