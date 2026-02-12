<?php
/**
 * Register plugin settings for Web-Art Login Shield with reCAPTCHA.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

if ( ! defined( 'LGRE_OPTION_PROTECT_REST' ) ) {
    define( 'LGRE_OPTION_PROTECT_REST', 'lgre_protect_rest' );
}

if ( ! defined( 'LGRE_OPTION_PROTECT_XMLRPC' ) ) {
    define( 'LGRE_OPTION_PROTECT_XMLRPC', 'lgre_protect_xmlrpc' );
}

if ( ! defined( 'LGRE_OPTION_IP_BLOCKLIST_ENABLED' ) ) {
    define( 'LGRE_OPTION_IP_BLOCKLIST_ENABLED', 'lgre_ip_blocklist_enabled' );
}

if ( ! defined( 'LGRE_OPTION_IP_BLOCKLIST' ) ) {
    define( 'LGRE_OPTION_IP_BLOCKLIST', 'lgre_ip_blocklist' );
}

function lgre_register_settings() {

    $normalize_checkbox = static function ( $value ) {
        $v = is_string( $value ) ? strtolower( trim( $value ) ) : (string) $value;
        return in_array( $v, array( '1', 'on', 'true', 'yes' ), true ) ? '1' : '0';
    };

    $get_existing_10 = static function ( $option, $default = '0' ) {
        $existing = get_option( $option, $default );
        return ( '1' === (string) $existing ) ? '1' : '0';
    };

    $get_existing_string = static function ( $option, $default = '' ) {
        $existing = get_option( $option, $default );
        return is_string( $existing ) ? $existing : (string) $default;
    };

    /**
     * HARDENING: Size limits to prevent oversized option payloads.
     * - Keys: short, single-line identifiers.
     * - Whitelists: multiline text, allow more but cap to protect DB/options storage.
     */
    $max_key_len       = 200;
    $max_whitelist_len = 65535;

    $limit_string = static function ( $value, $max_len ) {
        $value   = is_string( $value ) ? $value : '';
        $max_len = (int) $max_len;

        if ( $max_len < 1 ) {
            return '';
        }

        if ( strlen( $value ) > $max_len ) {
            return substr( $value, 0, $max_len );
        }

        return $value;
    };

    $normalize_textarea_eol = static function ( $value ) {
        $value = is_string( $value ) ? $value : '';
        // Normalize Windows/mac EOLs to "\n" for consistency.
        $value = str_replace( array( "\r\n", "\r" ), "\n", $value );
        return $value;
    };

    /**
     * HARDENING + PHPCS:
     * Capture POST only when nonce is valid for our settings group.
     * This eliminates "NonceVerification.Missing" and ensures we never use POST unless verified.
     */
    $posted    = array();
    $nonce_ok  = false;
    $opt_page  = '';

    if ( isset( $_POST['option_page'] ) ) {
        $opt_page = sanitize_key( wp_unslash( (string) $_POST['option_page'] ) );
    }

    if ( 'lgre_recaptcha_group' === $opt_page ) {
        $nonce = isset( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['_wpnonce'] ) ) : '';
        if ( '' !== $nonce && wp_verify_nonce( $nonce, 'lgre_recaptcha_group-options' ) ) {
            $nonce_ok = true;
            // Unslash once, then use $posted everywhere below (no direct $_POST access).
            $posted = is_array( $_POST ) ? wp_unslash( $_POST ) : array();
        }
    }

    $has_posted = static function ( $key ) use ( $nonce_ok, $posted ) {
        if ( ! $nonce_ok ) {
            return false;
        }
        return array_key_exists( (string) $key, $posted );
    };

    $get_posted_string = static function ( $key ) use ( $has_posted, $posted ) {
        if ( ! $has_posted( $key ) ) {
            return '';
        }

        $raw = isset( $posted[ (string) $key ] ) ? $posted[ (string) $key ] : '';
        $raw = is_string( $raw ) ? $raw : '';
        return sanitize_text_field( $raw );
    };

    $get_posted_checkbox_10 = static function ( $key ) use ( $normalize_checkbox, $has_posted, $posted ) {
        if ( ! $has_posted( $key ) ) {
            return '0';
        }

        $raw = isset( $posted[ (string) $key ] ) ? $posted[ (string) $key ] : '';
        $raw = is_string( $raw ) ? $raw : '';
        return $normalize_checkbox( $raw );
    };

    $compute_fp = static function ( $site_key, $secret_key ) {
        $site_key   = is_string( $site_key ) ? trim( $site_key ) : '';
        $secret_key = is_string( $secret_key ) ? trim( $secret_key ) : '';
        return hash( 'sha256', $site_key . '|' . $secret_key );
    };

    $is_recaptcha_enable_allowed = static function () use ( $get_posted_string, $compute_fp, $has_posted ) {

        $verified = ( '1' === (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED, '0' ) );
        if ( ! $verified ) {
            return false;
        }

        if ( ! defined( 'LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT' ) ) {
            return true;
        }

        $stored_fp = (string) get_option( LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT, '' );
        if ( '' === $stored_fp ) {
            return false;
        }

        $has_post_site   = $has_posted( LGRE_OPTION_SITE_KEY );
        $has_post_secret = $has_posted( LGRE_OPTION_SECRET_KEY );

        if ( $has_post_site && $has_post_secret ) {
            $posted_site   = $get_posted_string( LGRE_OPTION_SITE_KEY );
            $posted_secret = $get_posted_string( LGRE_OPTION_SECRET_KEY );

            $current_fp = $compute_fp( $posted_site, $posted_secret );
            return hash_equals( $stored_fp, $current_fp );
        }

        $site_key   = (string) get_option( LGRE_OPTION_SITE_KEY, '' );
        $secret_key = (string) get_option( LGRE_OPTION_SECRET_KEY, '' );

        $current_fp = $compute_fp( $site_key, $secret_key );
        return hash_equals( $stored_fp, $current_fp );
    };

    /**
     * Sanitize IP list with optional note format: "IP | reason".
     *
     * - Keeps only valid IPs.
     * - Dedupe by IP.
     * - Bounds list size and line length (defense-in-depth).
     *
     * @param mixed $value Raw input.
     * @return string
     */
    $sanitize_ip_list_with_notes = static function ( $value ) use ( $normalize_textarea_eol, $limit_string, $max_whitelist_len ) {
        $value = is_string( $value ) ? wp_unslash( $value ) : '';
        $value = sanitize_textarea_field( $value );
        $value = $normalize_textarea_eol( $value );

        // HARDENING: Keep the option bounded and stable even if the textarea is polluted.
        $value = $limit_string( $value, $max_whitelist_len );

        $lines       = explode( "\n", $value );
        $max_lines   = 500;
        $max_linelen = 200;

        $out  = array();
        $seen = array();

        foreach ( $lines as $line ) {
            $line = is_string( $line ) ? trim( $line ) : '';
            if ( '' === $line ) {
                continue;
            }

            if ( strlen( $line ) > $max_linelen ) {
                $line = substr( $line, 0, $max_linelen );
                $line = rtrim( $line );
            }

            $ip_part     = $line;
            $reason_part = '';

            if ( false !== strpos( $line, '|' ) ) {
                $parts       = explode( '|', $line, 2 );
                $ip_part     = isset( $parts[0] ) ? trim( (string) $parts[0] ) : '';
                $reason_part = isset( $parts[1] ) ? trim( (string) $parts[1] ) : '';
            }

            $ip_part = sanitize_text_field( $ip_part );
            $ip_part = trim( (string) $ip_part );
            $ip_part = substr( $ip_part, 0, 45 );

            if ( '' === $ip_part || false === filter_var( $ip_part, FILTER_VALIDATE_IP ) ) {
                continue;
            }

            // Dedupe by IP to prevent DB bloat and ambiguity.
            if ( isset( $seen[ $ip_part ] ) ) {
                continue;
            }
            $seen[ $ip_part ] = true;

            if ( '' !== $reason_part ) {
                // Keep note lightweight and safe; no tags, no newlines.
                $reason_part = sanitize_text_field( $reason_part );
                $reason_part = trim( $reason_part );

                if ( '' !== $reason_part ) {
                    $line = $ip_part . ' | ' . $reason_part;
                } else {
                    $line = $ip_part;
                }
            } else {
                $line = $ip_part;
            }

            if ( strlen( $line ) > $max_linelen ) {
                $line = substr( $line, 0, $max_linelen );
                $line = rtrim( $line );
            }

            $out[] = $line;

            if ( count( $out ) >= $max_lines ) {
                break;
            }
        }

        $value = implode( "\n", $out );
        $value = trim( $value );

        return $value;
    };

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_SITE_KEY,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $has_posted, $limit_string, $max_key_len ) {
                if ( ! $has_posted( LGRE_OPTION_SITE_KEY ) ) {
                    return lgre_get_site_key();
                }

                $value = is_string( $value ) ? wp_unslash( $value ) : '';
                $value = sanitize_text_field( $value );
                return $limit_string( $value, $max_key_len );
            },
            'default'           => '',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_SECRET_KEY,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $has_posted, $limit_string, $max_key_len ) {
                if ( ! $has_posted( LGRE_OPTION_SECRET_KEY ) ) {
                    return lgre_get_secret_key();
                }

                $value = is_string( $value ) ? wp_unslash( $value ) : '';
                $value = sanitize_text_field( $value );
                return $limit_string( $value, $max_key_len );
            },
            'default'           => '',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_RECAPTCHA_ENABLED,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $normalize_checkbox, $get_existing_10, $is_recaptcha_enable_allowed, $has_posted ) {

                if ( ! $has_posted( LGRE_OPTION_RECAPTCHA_ENABLED ) ) {
                    return $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
                }

                $requested = $normalize_checkbox( $value );

                if ( '0' === $requested ) {
                    return '0';
                }

                return $is_recaptcha_enable_allowed() ? '1' : '0';
            },
            'default'           => '0',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $normalize_checkbox, $get_existing_10, $has_posted ) {

                $recaptcha_enabled = $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
                if ( '1' !== $recaptcha_enabled ) {
                    return '0';
                }

                if ( ! $has_posted( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED ) ) {
                    return $get_existing_10( LGRE_OPTION_ELEMENTOR_LOGIN_RECAPTCHA_ENABLED, '0' );
                }

                return $normalize_checkbox( $value );
            },
            'default'           => '0',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $normalize_checkbox, $get_existing_10, $has_posted ) {

                $recaptcha_enabled = $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
                if ( '1' !== $recaptcha_enabled ) {
                    return '0';
                }

                if ( ! $has_posted( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED ) ) {
                    return $get_existing_10( LGRE_OPTION_ELEMENTOR_FORMS_RECAPTCHA_ENABLED, '0' );
                }

                return $normalize_checkbox( $value );
            },
            'default'           => '0',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_LOGOUT_REDIRECT,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $has_posted ) {
                if ( ! $has_posted( LGRE_OPTION_LOGOUT_REDIRECT ) ) {
                    $existing = get_option( LGRE_OPTION_LOGOUT_REDIRECT, '' );
                    return is_string( $existing ) ? $existing : '';
                }

                $value = is_string( $value ) ? wp_unslash( $value ) : '';
                return esc_url_raw( $value );
            },
            'default'           => '',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        'lgre_elementor_login_align',
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) {
                $allowed = array( 'left', 'center', 'right' );
                $value   = is_string( $value ) ? sanitize_key( $value ) : 'left';
                return in_array( $value, $allowed, true ) ? $value : 'left';
            },
            'default'           => 'left',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        'lgre_elementor_forms_align',
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) {
                $allowed = array( 'left', 'center', 'right' );
                $value   = is_string( $value ) ? sanitize_key( $value ) : 'left';
                return in_array( $value, $allowed, true ) ? $value : 'left';
            },
            'default'           => 'left',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_DELETE_DATA,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $normalize_checkbox ) {
                return $normalize_checkbox( $value );
            },
            'default'           => '0',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_LOGIN_PROTECT_ENABLED,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $normalize_checkbox ) {
                return $normalize_checkbox( $value );
            },
            'default'           => '0',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS,
        array(
            'type'              => 'integer',
            'sanitize_callback' => function ( $value ) use ( $has_posted ) {
                if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_MAX_ATTEMPTS ) ) {
                    return lgre_get_login_protect_max_attempts();
                }

                $value = is_string( $value ) ? wp_unslash( $value ) : $value;
                $value = absint( $value );

                // HARDENING: Cap only; allow 0 as documented (no blocking).
                if ( $value > 99 ) {
                    $value = 99;
                }

                return $value;
            },
            'default'           => 5,
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW,
        array(
            'type'              => 'integer',
            'sanitize_callback' => function ( $value ) use ( $has_posted ) {
                if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_TIME_WINDOW ) ) {
                    return lgre_get_login_protect_time_window();
                }

                $value = is_string( $value ) ? wp_unslash( $value ) : $value;
                $value = absint( $value );

                if ( $value > 60 ) {
                    $value = 60;
                }

                return $value;
            },
            'default'           => 15,
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME,
        array(
            'type'              => 'integer',
            'sanitize_callback' => function ( $value ) use ( $has_posted ) {
                if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_LOCKOUT_TIME ) ) {
                    return lgre_get_login_protect_lockout_time();
                }

                $value = is_string( $value ) ? wp_unslash( $value ) : $value;
                $value = absint( $value );

                if ( $value > 60 ) {
                    $value = 60;
                }

                return $value;
            },
            'default'           => 30,
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_LOGIN_PROTECT_MESSAGE,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $has_posted ) {
                if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_MESSAGE ) ) {
                    $existing = get_option(
                        LGRE_OPTION_LOGIN_PROTECT_MESSAGE,
                        __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' )
                    );
                    return is_string( $existing ) ? $existing : '';
                }

                $value     = is_string( $value ) ? wp_unslash( $value ) : '';
                $sanitized = wp_kses_post( $value );

                if ( '' === trim( $sanitized ) ) {
                    return __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' );
                }

                return $sanitized;
            },
            'default'           => __( 'Too many failed login attempts. Please try again later.', 'webart-login-shield-recaptcha' ),
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_LOGIN_PROTECT_WHITELIST,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $has_posted, $sanitize_ip_list_with_notes ) {
                if ( ! $has_posted( LGRE_OPTION_LOGIN_PROTECT_WHITELIST ) ) {
                    $existing = get_option( LGRE_OPTION_LOGIN_PROTECT_WHITELIST, '' );
                    return is_string( $existing ) ? $existing : '';
                }

                return $sanitize_ip_list_with_notes( $value );
            },
            'default'           => '',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_RECAPTCHA_WHITELIST,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $get_existing_10, $get_existing_string, $has_posted, $sanitize_ip_list_with_notes ) {

                $recaptcha_enabled = $get_existing_10( LGRE_OPTION_RECAPTCHA_ENABLED, '0' );
                if ( '1' !== $recaptcha_enabled ) {
                    return $get_existing_string( LGRE_OPTION_RECAPTCHA_WHITELIST, '' );
                }

                if ( ! $has_posted( LGRE_OPTION_RECAPTCHA_WHITELIST ) ) {
                    return $get_existing_string( LGRE_OPTION_RECAPTCHA_WHITELIST, '' );
                }

                return $sanitize_ip_list_with_notes( $value );
            },
            'default'           => '',
        )
    );

    $sanitize_boolean = function ( $value ) {
        // Accept common checkbox payloads safely.
        if ( is_string( $value ) ) {
            $value = strtolower( trim( $value ) );
            return in_array( $value, array( '1', 'true', 'yes', 'on' ), true );
        }
        return (bool) $value;
    };

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_PROTECT_REST,
        array(
            'type'              => 'boolean',
            'sanitize_callback' => $sanitize_boolean,
            'default'           => false,
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_PROTECT_XMLRPC,
        array(
            'type'              => 'boolean',
            'sanitize_callback' => $sanitize_boolean,
            'default'           => false,
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_ADVANCED_SECTION_ENABLED,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $normalize_checkbox ) {
                return $normalize_checkbox( $value );
            },
            'default'           => '0',
        )
    );

    $advanced_required_error = static function ( $code ) {
        add_settings_error(
            'lgre_recaptcha_group',
            (string) $code,
            __( 'Both fields are required when Advanced is enabled.', 'webart-login-shield-recaptcha' ),
            'error'
        );
    };

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_ADV_LOGIN_URL_SLUG,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $has_posted, $get_posted_checkbox_10, $advanced_required_error ) {

                if ( ! $has_posted( LGRE_OPTION_ADV_LOGIN_URL_SLUG ) ) {
                    $existing = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
                    $existing = is_string( $existing ) ? $existing : '';
                    return sanitize_title( $existing );
                }

                $adv_enabled = $get_posted_checkbox_10( LGRE_OPTION_ADVANCED_SECTION_ENABLED );

                $value = is_string( $value ) ? wp_unslash( $value ) : '';
                $slug  = sanitize_title( $value );

                if ( '1' === (string) $adv_enabled && '' === $slug ) {
                    $advanced_required_error( 'lgre_adv_login_slug_required' );

                    $existing = get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' );
                    $existing = is_string( $existing ) ? $existing : '';
                    return sanitize_title( $existing );
                }

                return $slug;
            },
            'default'           => '',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $has_posted, $get_posted_checkbox_10, $advanced_required_error ) {

                if ( ! $has_posted( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG ) ) {
                    $existing = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
                    $existing = is_string( $existing ) ? $existing : '';
                    return sanitize_title( $existing );
                }

                $adv_enabled = $get_posted_checkbox_10( LGRE_OPTION_ADVANCED_SECTION_ENABLED );

                $value = is_string( $value ) ? wp_unslash( $value ) : '';
                $slug  = sanitize_title( $value );

                if ( '1' === (string) $adv_enabled && '' === $slug ) {
                    $advanced_required_error( 'lgre_adv_protect_slug_required' );

                    $existing = get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' );
                    $existing = is_string( $existing ) ? $existing : '';
                    return sanitize_title( $existing );
                }

                return $slug;
            },
            'default'           => '',
        )
    );

    // IP Blocklist (site-wide).
    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_IP_BLOCKLIST_ENABLED,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $normalize_checkbox, $get_existing_10, $has_posted ) {
                if ( ! $has_posted( LGRE_OPTION_IP_BLOCKLIST_ENABLED ) ) {
                    return $get_existing_10( LGRE_OPTION_IP_BLOCKLIST_ENABLED, '0' );
                }
                return $normalize_checkbox( $value );
            },
            'default'           => '0',
        )
    );

    register_setting(
        'lgre_recaptcha_group',
        LGRE_OPTION_IP_BLOCKLIST,
        array(
            'type'              => 'string',
            'sanitize_callback' => function ( $value ) use ( $get_existing_string, $has_posted, $normalize_textarea_eol, $limit_string, $max_whitelist_len ) {

                if ( ! $has_posted( LGRE_OPTION_IP_BLOCKLIST ) ) {
                    return $get_existing_string( LGRE_OPTION_IP_BLOCKLIST, '' );
                }

                $value = is_string( $value ) ? wp_unslash( $value ) : '';
                $value = sanitize_textarea_field( $value );
                $value = $normalize_textarea_eol( $value );

                // HARDENING: Keep the option bounded and stable even if the textarea is polluted.
                $value = $limit_string( $value, $max_whitelist_len );

                $lines       = explode( "\n", $value );
                $max_lines   = 500;
                $max_linelen = 200;

                $out  = array();
                $seen = array();

                foreach ( $lines as $line ) {
                    $line = is_string( $line ) ? trim( $line ) : '';
                    if ( '' === $line ) {
                        continue;
                    }

                    if ( strlen( $line ) > $max_linelen ) {
                        $line = substr( $line, 0, $max_linelen );
                        $line = rtrim( $line );
                    }

                    $ip_part     = $line;
                    $reason_part = '';

                    if ( false !== strpos( $line, '|' ) ) {
                        $parts       = explode( '|', $line, 2 );
                        $ip_part     = isset( $parts[0] ) ? trim( (string) $parts[0] ) : '';
                        $reason_part = isset( $parts[1] ) ? trim( (string) $parts[1] ) : '';
                    }

                    $ip_part = substr( $ip_part, 0, 45 );

                    if ( '' === $ip_part || false === filter_var( $ip_part, FILTER_VALIDATE_IP ) ) {
                        continue;
                    }

                    // Dedupe by IP to prevent DB bloat and ambiguity.
                    if ( isset( $seen[ $ip_part ] ) ) {
                        continue;
                    }
                    $seen[ $ip_part ] = true;

                    if ( '' !== $reason_part ) {
                        // Keep note lightweight and safe; no tags, no newlines.
                        $reason_part = sanitize_text_field( $reason_part );
                        $reason_part = trim( $reason_part );

                        if ( '' !== $reason_part ) {
                            $line = $ip_part . ' | ' . $reason_part;
                        } else {
                            $line = $ip_part;
                        }
                    } else {
                        $line = $ip_part;
                    }

                    if ( strlen( $line ) > $max_linelen ) {
                        $line = substr( $line, 0, $max_linelen );
                        $line = rtrim( $line );
                    }

                    $out[] = $line;

                    if ( count( $out ) >= $max_lines ) {
                        break;
                    }
                }

                $value = implode( "\n", $out );
                $value = trim( $value );

                return $value;
            },
            'default'           => '',
        )
    );
}

add_action( 'admin_init', 'lgre_register_settings' );
