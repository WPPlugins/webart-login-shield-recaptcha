<?php

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

if ( ! function_exists( 'lgre_is_advanced_login_disabled_by_config' ) ) {
    function lgre_is_advanced_login_disabled_by_config() {
        if ( function_exists( 'lgre_is_config_flag_enabled' ) ) {
            return lgre_is_config_flag_enabled( 'LGRE_DISABLE_ADVANCED_LOGIN' );
        }

        if ( ! defined( 'LGRE_DISABLE_ADVANCED_LOGIN' ) ) {
            return false;
        }

        return (bool) constant( 'LGRE_DISABLE_ADVANCED_LOGIN' );
    }
}

function lgre_maybe_migrate_advanced_settings_schema() {
    $migrated = get_option( 'lgre_adv_schema_migrated', '0' );
    if ( '1' === (string) $migrated ) {
        return;
    }

    $adv_enabled = get_option( LGRE_OPTION_ADVANCED_SECTION_ENABLED, '0' );

    
    $legacy_login_enabled_key   = defined( 'LGRE_OPTION_ADV_LOGIN_URL_ENABLED' ) ? LGRE_OPTION_ADV_LOGIN_URL_ENABLED : 'lgre_adv_login_url_enabled';
    $legacy_protect_enabled_key = defined( 'LGRE_OPTION_ADV_PROTECT_DEFAULT_ENABLED' ) ? LGRE_OPTION_ADV_PROTECT_DEFAULT_ENABLED : 'lgre_adv_protect_default_enabled';

    if ( '1' !== (string) $adv_enabled ) {
        $legacy_login_enabled   = get_option( $legacy_login_enabled_key, '0' );
        $legacy_protect_enabled = get_option( $legacy_protect_enabled_key, '0' );

        $login_slug   = sanitize_title( (string) get_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '' ) );
        $protect_slug = sanitize_title( (string) get_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '' ) );

        
        if (
            ( '1' === (string) $legacy_login_enabled || '1' === (string) $legacy_protect_enabled ) &&
            '' !== $login_slug &&
            '' !== $protect_slug
        ) {
            update_option( LGRE_OPTION_ADVANCED_SECTION_ENABLED, '1' );
        }
    }

    
    delete_option( $legacy_login_enabled_key );
    delete_option( $legacy_protect_enabled_key );

    update_option( 'lgre_adv_schema_migrated', '1', false );
}
add_action( 'init', 'lgre_maybe_migrate_advanced_settings_schema', -1 );

// Block sanitized core endpoint names too: wp-login.php becomes wp-login-php.
function lgre_is_disallowed_advanced_slug( $slug ) {
    $slug = sanitize_title( (string) $slug );
    $slug = trim( $slug, '/' );

    if ( '' === $slug ) {
        return false;
    }

    $disallowed = array(
        'wp-login-php',
        'wp-admin',
        'admin-ajax-php',
        'wp-json',
        'login',
        'admin',
        'dashboard',
        'trackback',
        'feed',
        'rdf',
        'rss',
        'rss2',
        'atom',
    );

    global $wp_rewrite;

    if (
        isset( $wp_rewrite ) &&
        is_object( $wp_rewrite ) &&
        isset( $wp_rewrite->feeds ) &&
        is_array( $wp_rewrite->feeds )
    ) {
        foreach ( $wp_rewrite->feeds as $feed ) {
            $feed = sanitize_title( (string) $feed );
            if ( '' !== $feed ) {
                $disallowed[] = $feed;
            }
        }
    }

    return in_array( $slug, array_unique( $disallowed ), true );
}

function lgre_get_advanced_login_slug_max_length() {
    return 100;
}

function lgre_is_advanced_login_slug_too_long( $slug ) {
    $slug = sanitize_title( (string) $slug );
    return strlen( $slug ) > lgre_get_advanced_login_slug_max_length();
}

// Match wp-login.php action precedence so a logout parameter cannot expose another action.
function lgre_get_login_action() {
    $action = 'login';

    // phpcs:disable WordPress.Security.NonceVerification.Recommended
    // phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
    // phpcs:disable WordPress.Security.ValidatedSanitizedInput.MissingUnslash
    if ( isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ) {
        $action = $_REQUEST['action'];
    }

    if ( isset( $_GET['key'] ) ) {
        $action = 'resetpass';
    }

    if ( isset( $_GET['checkemail'] ) ) {
        $action = 'checkemail';
    }
    // phpcs:enable WordPress.Security.NonceVerification.Recommended
    // phpcs:enable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
    // phpcs:enable WordPress.Security.ValidatedSanitizedInput.MissingUnslash

    return $action;
}

// Mirror core reauth handling before nonce-protected actions run.
function lgre_is_login_reauthentication_requested() {
    // phpcs:disable WordPress.Security.NonceVerification.Recommended,WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
    $get_reauth  = isset( $_GET['reauth'] ) ? wp_unslash( $_GET['reauth'] ) : '';
    $post_reauth = isset( $_POST['reauth'] ) ? wp_unslash( $_POST['reauth'] ) : '';
    // phpcs:enable WordPress.Security.NonceVerification.Recommended,WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

    return ! empty( $get_reauth ) || ! empty( $post_reauth );
}

function lgre_get_advanced_login_blog_option( $option_name, $default, $blog_id = 0 ) {
    $blog_id = absint( $blog_id );

    if ( $blog_id > 0 && is_multisite() && get_current_blog_id() !== $blog_id ) {
        return get_blog_option( $blog_id, $option_name, $default );
    }

    return get_option( $option_name, $default );
}

function lgre_is_advanced_section_enabled( $blog_id = 0 ) {
    if ( lgre_is_advanced_login_disabled_by_config() ) {
        return false;
    }

    $enabled = lgre_get_advanced_login_blog_option( LGRE_OPTION_ADVANCED_SECTION_ENABLED, '0', $blog_id );
    return ( '1' === (string) $enabled );
}

function lgre_get_advanced_login_slug( $blog_id = 0 ) {
    $slug = lgre_get_advanced_login_blog_option( LGRE_OPTION_ADV_LOGIN_URL_SLUG, '', $blog_id );
    $slug = is_string( $slug ) ? $slug : '';
    $slug = sanitize_title( $slug );

    if ( lgre_is_advanced_login_slug_too_long( $slug ) || lgre_is_disallowed_advanced_slug( $slug ) ) {
        return '';
    }

    return $slug;
}

function lgre_get_protect_default_slug( $blog_id = 0 ) {
    $slug = lgre_get_advanced_login_blog_option( LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG, '', $blog_id );
    $slug = is_string( $slug ) ? $slug : '';
    $slug = sanitize_title( $slug );

    if ( lgre_is_disallowed_advanced_slug( $slug ) ) {
        return '';
    }

    return $slug;
}

function lgre_is_advanced_login_active( $blog_id = 0 ) {
    if ( ! lgre_is_advanced_section_enabled( $blog_id ) ) {
        return false;
    }

    $login_slug   = lgre_get_advanced_login_slug( $blog_id );
    $protect_slug = lgre_get_protect_default_slug( $blog_id );

    if ( '' === $login_slug || '' === $protect_slug || $login_slug === $protect_slug ) {
        return false;
    }

    return true;
}

function lgre_is_protect_default_login_active( $blog_id = 0 ) {
    return lgre_is_advanced_login_active( $blog_id );
}

function lgre_advanced_login_uses_index_permalinks( $blog_id = 0 ) {
    $structure = lgre_get_advanced_login_blog_option( 'permalink_structure', '', $blog_id );
    $structure = is_string( $structure ) ? trim( $structure ) : '';

    if ( '' === $structure ) {
        return false;
    }

    return 1 === preg_match( '#^/*index\.php(?:/|$)#i', $structure );
}

// Plain and PATHINFO permalinks require the query-string login endpoint.
function lgre_advanced_login_uses_pretty_permalinks( $blog_id = 0 ) {
    $structure = lgre_get_advanced_login_blog_option( 'permalink_structure', '', $blog_id );
    $structure = is_string( $structure ) ? trim( $structure ) : '';

    return '' !== $structure && ! lgre_advanced_login_uses_index_permalinks( $blog_id );
}

function lgre_get_advanced_login_effective_scheme( $source_url = '', $scheme = null ) {
    $source_url = is_string( $source_url ) ? trim( $source_url ) : '';

    if ( 'relative' === $scheme || ( '' !== $source_url && '/' === substr( $source_url, 0, 1 ) && 0 !== strpos( $source_url, '//' ) ) ) {
        return 'relative';
    }

    $source_parts  = wp_parse_url( $source_url );
    $source_scheme = isset( $source_parts['scheme'] ) ? strtolower( (string) $source_parts['scheme'] ) : '';

    if ( in_array( $source_scheme, array( 'http', 'https' ), true ) ) {
        return $source_scheme;
    }

    if ( in_array( $scheme, array( 'http', 'https' ), true ) ) {
        return $scheme;
    }

    if ( in_array( $scheme, array( 'login', 'login_post', 'admin' ), true ) ) {
        return ( is_ssl() || force_ssl_admin() ) ? 'https' : 'http';
    }

    return null;
}

function lgre_get_advanced_login_base_url( $blog_id = 0, $source_url = '', $scheme = null ) {
    $blog_id = absint( $blog_id );

    if ( ! lgre_is_advanced_login_active( $blog_id ) ) {
        return false;
    }

    $slug = lgre_get_advanced_login_slug( $blog_id );
    if ( '' === $slug ) {
        return false;
    }

    $effective_scheme = lgre_get_advanced_login_effective_scheme( $source_url, $scheme );
    $home_base        = get_home_url( $blog_id > 0 ? $blog_id : null, '', $effective_scheme );

    if ( lgre_advanced_login_uses_pretty_permalinks( $blog_id ) ) {
        return trailingslashit( untrailingslashit( $home_base ) . '/' . ltrim( $slug, '/' ) );
    }

    if ( 'relative' === $effective_scheme && '' === $home_base ) {
        $home_base = '/';
    }

    return add_query_arg( 'lgre_login', $slug, trailingslashit( $home_base ) );
}


function lgre_get_advanced_login_cache_url( $slug, $blog_id = 0, $permalink_structure = null ) {
    $blog_id = absint( $blog_id );
    $slug    = is_string( $slug ) ? sanitize_title( $slug ) : '';

    if ( '' === $slug || lgre_is_advanced_login_slug_too_long( $slug ) || lgre_is_disallowed_advanced_slug( $slug ) ) {
        return false;
    }

    if ( null === $permalink_structure ) {
        $permalink_structure = lgre_get_advanced_login_blog_option( 'permalink_structure', '', $blog_id );
    }

    $permalink_structure = is_string( $permalink_structure ) ? trim( $permalink_structure ) : '';
    $uses_index          = 1 === preg_match( '#^/*index\.php(?:/|$)#i', $permalink_structure );
    $uses_pretty         = '' !== $permalink_structure && ! $uses_index;
    $home_base           = get_home_url( $blog_id > 0 ? $blog_id : null, '' );

    if ( $uses_pretty ) {
        return trailingslashit( untrailingslashit( $home_base ) . '/' . ltrim( $slug, '/' ) );
    }

    return add_query_arg( 'lgre_login', $slug, trailingslashit( $home_base ) );
}

function &lgre_get_advanced_login_cache_purge_queue() {
    static $queue = array();

    return $queue;
}

// LiteSpeed purge is optional; no-cache headers still apply without the plugin.
function lgre_schedule_advanced_login_cache_purge( $url ) {
    if ( ! is_string( $url ) || '' === trim( $url ) ) {
        return;
    }

    $url = esc_url_raw( $url );
    if ( '' === $url ) {
        return;
    }

    $queue         =& lgre_get_advanced_login_cache_purge_queue();
    $queue[ $url ] = true;

    static $shutdown_registered = false;
    if ( ! $shutdown_registered ) {
        add_action( 'shutdown', 'lgre_flush_advanced_login_cache_purge_queue', PHP_INT_MAX );
        $shutdown_registered = true;
    }
}

function lgre_flush_advanced_login_cache_purge_queue() {
    $queue =& lgre_get_advanced_login_cache_purge_queue();
    $urls  = array_keys( $queue );
    $queue = array();

    foreach ( $urls as $url ) {
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
        do_action( 'litespeed_purge_url', $url );
    }
}

function lgre_maybe_schedule_advanced_login_cache_purge_after_option_update( $option, $old_value, $value ) {
    if ( $old_value === $value ) {
        return;
    }

    $watched_options = array(
        LGRE_OPTION_ADVANCED_SECTION_ENABLED,
        LGRE_OPTION_ADV_LOGIN_URL_SLUG,
        LGRE_OPTION_ADV_PROTECT_DEFAULT_SLUG,
        LGRE_OPTION_RECAPTCHA_ENABLED,
        LGRE_OPTION_RECAPTCHA_TYPE,
        LGRE_OPTION_SITE_KEY,
        LGRE_OPTION_RECAPTCHA_VERIFIED,
        LGRE_OPTION_RECAPTCHA_VERIFIED_FINGERPRINT,
        LGRE_OPTION_RECAPTCHA_V3_SITE_KEY,
        LGRE_OPTION_RECAPTCHA_V3_VERIFIED,
        LGRE_OPTION_RECAPTCHA_V3_VERIFIED_FINGERPRINT,
        LGRE_OPTION_RECAPTCHA_WHITELIST,
        'permalink_structure',
    );

    if ( ! in_array( $option, $watched_options, true ) ) {
        return;
    }

    if ( LGRE_OPTION_ADV_LOGIN_URL_SLUG === $option ) {
        lgre_schedule_advanced_login_cache_purge( lgre_get_advanced_login_cache_url( $old_value ) );
        lgre_schedule_advanced_login_cache_purge( lgre_get_advanced_login_cache_url( $value ) );
        return;
    }

    $slug = lgre_get_advanced_login_slug();
    if ( '' === $slug ) {
        return;
    }

    if ( 'permalink_structure' === $option ) {
        lgre_schedule_advanced_login_cache_purge( lgre_get_advanced_login_cache_url( $slug, 0, $old_value ) );
        lgre_schedule_advanced_login_cache_purge( lgre_get_advanced_login_cache_url( $slug, 0, $value ) );
        return;
    }

    lgre_schedule_advanced_login_cache_purge( lgre_get_advanced_login_cache_url( $slug ) );
}
add_action( 'updated_option', 'lgre_maybe_schedule_advanced_login_cache_purge_after_option_update', 10, 3 );

function lgre_maybe_schedule_advanced_login_cache_purge_after_option_add( $option, $value ) {
    lgre_maybe_schedule_advanced_login_cache_purge_after_option_update( $option, null, $value );
}
add_action( 'added_option', 'lgre_maybe_schedule_advanced_login_cache_purge_after_option_add', 10, 2 );

// Purge legacy cached login responses once without writing persistent LiteSpeed settings.
function lgre_maybe_purge_advanced_login_cache_after_cache_guard_upgrade() {
    $guard_version = (string) get_option( LGRE_OPTION_ADV_LOGIN_CACHE_GUARD_VERSION, '' );
    if ( '4' === $guard_version ) {
        return;
    }

    $slug = lgre_get_advanced_login_slug();
    if ( '' !== $slug ) {
        lgre_schedule_advanced_login_cache_purge( lgre_get_advanced_login_cache_url( $slug ) );
    }

    update_option( LGRE_OPTION_ADV_LOGIN_CACHE_GUARD_VERSION, '4', false );
}
add_action( 'admin_init', 'lgre_maybe_purge_advanced_login_cache_after_cache_guard_upgrade', 1 );

function lgre_normalize_advanced_login_uri_path( $path ) {
    $path = is_string( $path ) ? $path : '';

    if ( strlen( $path ) > 2048 ) {
        return false;
    }

    if ( preg_match( '/[\x00-\x1F\x7F]/', $path ) ) {
        return false;
    }

    if ( false !== strpos( $path, '\\' ) ) {
        return false;
    }

    if ( preg_match( '/%(?![0-9A-Fa-f]{2})/', $path ) ) {
        return false;
    }

    $path = rawurldecode( $path );

    if ( preg_match( '/[\x00-\x1F\x7F]/', $path ) ) {
        return false;
    }

    if ( '' === $path ) {
        return '';
    }

    $path = wp_check_invalid_utf8( $path );
    if ( '' === $path ) {
        return false;
    }

    $path = preg_replace( '~/{2,}~', '/', $path );
    if ( ! is_string( $path ) ) {
        return false;
    }

    return trim( $path, '/' );
}

function lgre_make_advanced_login_path_relative( $path, $base_url ) {
    $path = lgre_normalize_advanced_login_uri_path( $path );
    if ( false === $path ) {
        return false;
    }

    $base_url       = is_string( $base_url ) && '' !== $base_url ? $base_url : home_url( '/' );
    $base_url_parts = wp_parse_url( $base_url );
    $base_path_raw  = isset( $base_url_parts['path'] ) ? (string) $base_url_parts['path'] : '';
    $base_path      = lgre_normalize_advanced_login_uri_path( $base_path_raw );

    if ( false === $base_path ) {
        return false;
    }

    if ( '' === $base_path ) {
        return $path;
    }

    if ( $path === $base_path ) {
        return '';
    }

    if ( 0 === strpos( $path, $base_path . '/' ) ) {
        return substr( $path, strlen( $base_path ) + 1 );
    }

    return $path;
}

function lgre_get_relative_request_path( $base_url = '' ) {
    // Keep the URI otherwise unmodified until the dedicated parser validates
    // literal backslashes and percent-encoded octets.
    // phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
    $uri_raw = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
    // phpcs:enable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

    if ( ! is_string( $uri_raw ) ) {
        return false;
    }

    if ( strlen( $uri_raw ) > 2048 || preg_match( '/[\x00-\x1F\x7F]/', $uri_raw ) ) {
        return false;
    }

    if ( '' !== $uri_raw && '/' !== substr( $uri_raw, 0, 1 ) && ! preg_match( '#^https?://#i', $uri_raw ) ) {
        $uri_raw = '/' . ltrim( $uri_raw, '/' );
    }

    $uri_parts = wp_parse_url( $uri_raw );
    if ( false === $uri_parts ) {
        return false;
    }

    $path = isset( $uri_parts['path'] ) ? (string) $uri_parts['path'] : '';

    return lgre_make_advanced_login_path_relative( $path, $base_url );
}

function lgre_get_relative_server_script_path( $base_url = '' ) {
    $candidates = array( 'SCRIPT_NAME', 'PHP_SELF' );

    foreach ( $candidates as $key ) {
        if ( ! isset( $_SERVER[ $key ] ) ) {
            continue;
        }

        // Keep the server path otherwise unmodified until the dedicated parser
        // validates literal backslashes.
        // phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $script_path = wp_unslash( $_SERVER[ $key ] );
        // phpcs:enable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        if ( ! is_string( $script_path ) ) {
            continue;
        }

        $parts = wp_parse_url( $script_path );

        if ( false === $parts ) {
            continue;
        }

        $path     = isset( $parts['path'] ) ? (string) $parts['path'] : '';
        $relative = lgre_make_advanced_login_path_relative( $path, $base_url );

        if ( is_string( $relative ) && '' !== $relative ) {
            return $relative;
        }
    }

    return '';
}

function lgre_request_matches_login_slug( $relative_path, $slug ) {
    if ( ! is_string( $relative_path ) ) {
        return false;
    }

    $relative_path = trim( $relative_path, '/' );
    $slug          = trim( (string) $slug, '/' );

    if ( '' === $slug || '' === $relative_path || false !== strpos( $relative_path, '/' ) ) {
        return false;
    }

    return rawurldecode( $slug ) === $relative_path;
}

function lgre_is_allowed_advanced_login_system_endpoint( $relative_path ) {
    $relative_path = is_string( $relative_path ) ? trim( $relative_path, '/' ) : '';

    // Never exempt PATH_INFO appended to the physical login script.
    if ( 'wp-login.php' === $relative_path || 0 === strpos( $relative_path, 'wp-login.php/' ) ) {
        return false;
    }

    return in_array(
        $relative_path,
        array(
            'wp-admin/admin-ajax.php',
            'wp-admin/async-upload.php',
            'wp-admin/admin-post.php',
        ),
        true
    );
}

function lgre_request_matches_advanced_login( $relative_path, $slug ) {
    if ( ! is_string( $relative_path ) ) {
        return false;
    }

    if ( lgre_advanced_login_uses_pretty_permalinks() ) {
        return lgre_request_matches_login_slug( $relative_path, $slug );
    }

    // This read-only public login route must not require a session-specific nonce.
    // phpcs:disable WordPress.Security.NonceVerification.Recommended
    if ( ! isset( $_GET['lgre_login'] ) || ! is_string( $_GET['lgre_login'] ) ) {
        return false;
    }

    $requested_slug = sanitize_title( wp_unslash( $_GET['lgre_login'] ) );
    // phpcs:enable WordPress.Security.NonceVerification.Recommended
    $relative_path = trim( (string) $relative_path, '/' );

    return in_array( $relative_path, array( '', 'index.php' ), true ) && '' !== $slug && $requested_slug === $slug;
}

function lgre_get_advanced_login_context_script_name() {
    $base = lgre_get_advanced_login_base_url( 0, '', 'login' );
    if ( ! $base ) {
        return '/';
    }

    $parts = wp_parse_url( $base );
    $path  = is_array( $parts ) && isset( $parts['path'] ) ? (string) $parts['path'] : '/';

    if ( '' === $path ) {
        $path = '/';
    }

    if ( '/' !== substr( $path, 0, 1 ) ) {
        $path = '/' . $path;
    }

    return $path;
}

function lgre_filter_advanced_login_nocache_headers( $headers ) {
    if ( ! defined( 'LGRE_LOGIN_PROXY_REQUEST' ) || ! LGRE_LOGIN_PROXY_REQUEST ) {
        return $headers;
    }

    $headers = is_array( $headers ) ? $headers : array();

    $headers['Expires']       = 'Wed, 11 Jan 1984 05:00:00 GMT';
    $headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0, private';
    $headers['Pragma']        = 'no-cache';

    unset( $headers['Last-Modified'] );

    return $headers;
}
add_filter( 'nocache_headers', 'lgre_filter_advanced_login_nocache_headers' );

function lgre_mark_advanced_login_request_nocache() {
    if ( ! defined( 'LGRE_LOGIN_PROXY_REQUEST' ) || ! LGRE_LOGIN_PROXY_REQUEST ) {
        return;
    }

    if ( ! defined( 'DONOTCACHEPAGE' ) ) {
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound
        define( 'DONOTCACHEPAGE', true );
    }

    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
    do_action( 'litespeed_control_set_nocache', 'Web-Art Login Shield custom login endpoint' );

    if ( headers_sent() ) {
        return;
    }

    nocache_headers();

    if ( function_exists( 'header_remove' ) ) {
        header_remove( 'Last-Modified' );
    }
}
add_action( 'init', 'lgre_mark_advanced_login_request_nocache', PHP_INT_MIN );

function lgre_set_advanced_login_request_context() {
    global $pagenow;

    $pagenow     = 'wp-login.php';
    $script_name = lgre_get_advanced_login_context_script_name();

    $_SERVER['SCRIPT_NAME'] = $script_name; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated -- Internal request context, not user-controlled output.
    $_SERVER['PHP_SELF']    = $script_name; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated -- Internal request context, not user-controlled output.
}

function lgre_prepare_advanced_login_request_context() {
    if ( defined( 'LGRE_LOGIN_PROXY_REQUEST' ) && LGRE_LOGIN_PROXY_REQUEST ) {
        lgre_set_advanced_login_request_context();
        lgre_mark_advanced_login_request_nocache();
        return true;
    }

    if ( lgre_is_advanced_login_disabled_by_config() ) {
        return false;
    }

    if ( defined( 'WP_CLI' ) && WP_CLI ) {
        return false;
    }
    if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
        return false;
    }
    if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
        return false;
    }
    if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
        return false;
    }

    if ( ! lgre_is_advanced_login_active() ) {
        return false;
    }

    $relative_path = lgre_get_relative_request_path();
    $slug          = lgre_get_advanced_login_slug();

    if ( ! lgre_request_matches_advanced_login( $relative_path, $slug ) ) {
        return false;
    }

    define( 'LGRE_LOGIN_PROXY_REQUEST', true );
    lgre_set_advanced_login_request_context();
    lgre_mark_advanced_login_request_nocache();

    return true;
}

// The module is loaded during plugins_loaded; establish context immediately for later callbacks.
lgre_prepare_advanced_login_request_context();
add_action( 'plugins_loaded', 'lgre_prepare_advanced_login_request_context', 1 );

function lgre_handle_advanced_login_routing() {

    if ( lgre_prepare_advanced_login_request_context() ) {
        return;
    }

    if ( lgre_is_advanced_login_disabled_by_config() ) {
        return;
    }

    if ( defined( 'WP_CLI' ) && WP_CLI ) {
        return;
    }
    if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
        return;
    }
    if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
        return;
    }
    if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
        return;
    }

    $site_url_base      = site_url( '/' );
    $site_relative_path = lgre_get_relative_request_path( $site_url_base );
    $site_relative_path = is_string( $site_relative_path ) ? $site_relative_path : '';
    $server_script_path = lgre_get_relative_server_script_path( $site_url_base );

    
    if ( lgre_is_protect_default_login_active() ) {

        $is_wp_login = (
            'wp-login.php' === $site_relative_path ||
            0 === strpos( $site_relative_path, 'wp-login.php/' ) ||
            'wp-login.php' === $server_script_path ||
            0 === strpos( $server_script_path, 'wp-login.php/' )
        );
        $is_wp_admin = (
            'wp-admin' === $site_relative_path ||
            0 === strpos( $site_relative_path, 'wp-admin/' ) ||
            'wp-admin' === $server_script_path ||
            0 === strpos( $server_script_path, 'wp-admin/' )
        );

        if ( ! $is_wp_login && ! $is_wp_admin ) {
            return;
        }

        // Only canonical wp-admin endpoints may bypass this routing guard.
        // A request executed through wp-login.php remains protected even if its
        // PATH_INFO contains the name of an otherwise allowed endpoint.
        if ( ! $is_wp_login && $is_wp_admin && lgre_is_allowed_advanced_login_system_endpoint( $site_relative_path ) ) {
            return;
        }

        if ( is_user_logged_in() ) {
            return;
        }

        // Allow wp-login.php?action=logout to avoid logout loops.
        if ( $is_wp_login ) {
            $action = lgre_get_login_action();
            if ( 'logout' === $action ) {
                return;
            }
        }

        $slug = lgre_get_protect_default_slug();

        
        if ( '404' === trim( (string) $slug, '/' ) ) {
            wp_safe_redirect( home_url( '/404/' ), 302 );
            exit;
        }

        if ( '' !== $slug ) {
            $target = trailingslashit( home_url( '/' . ltrim( $slug, '/' ) ) );
            wp_safe_redirect( $target, 302 );
            exit;
        }

        status_header( 404 );
        nocache_headers();

        global $wp_query;

        if ( isset( $wp_query ) && is_object( $wp_query ) ) {
            $wp_query->set_404();
        }

        $template_404 = get_404_template();

        if ( $template_404 ) {
            include $template_404;
            exit;
        }

        wp_die(
            esc_html__( 'Page not found.', 'webart-login-shield-recaptcha' ),
            '',
            array(
                'response' => 404,
            )
        );
    }
}
add_action( 'init', 'lgre_handle_advanced_login_routing', 0 );

function lgre_serve_advanced_login_request() {
    if ( ! defined( 'LGRE_LOGIN_PROXY_REQUEST' ) || ! LGRE_LOGIN_PROXY_REQUEST ) {
        return;
    }

    if ( defined( 'LGRE_SERVING_LOGIN_PROXY' ) && LGRE_SERVING_LOGIN_PROXY ) {
        return;
    }

    define( 'LGRE_SERVING_LOGIN_PROXY', true );
    lgre_set_advanced_login_request_context();

    if ( is_user_logged_in() ) {
        $action = lgre_get_login_action();

        if ( ( '' === $action || 'login' === $action ) && ! lgre_is_login_reauthentication_requested() ) {
            wp_safe_redirect( admin_url(), 302 );
            exit;
        }
    }

    global $pagenow, $user_login, $error, $action, $interim_login;

    $pagenow = 'wp-login.php';

    if ( ! isset( $user_login ) ) {
        $user_login = '';
    }
    if ( ! isset( $error ) ) {
        $error = '';
    }

    status_header( 200 );

    require ABSPATH . 'wp-login.php';
    exit;
}
add_action( 'parse_request', 'lgre_serve_advanced_login_request', PHP_INT_MIN, 0 );

// Rewrite only core relative login redirects while serving the custom endpoint.
function lgre_filter_advanced_login_lostpassword_redirect( $location, $status ) {
    if ( ! defined( 'LGRE_LOGIN_PROXY_REQUEST' ) || ! LGRE_LOGIN_PROXY_REQUEST ) {
        return $location;
    }

    if ( ! is_string( $location ) || '' === trim( $location ) ) {
        return $location;
    }

    $parts = wp_parse_url( $location );
    if ( false === $parts ) {
        return $location;
    }

    $path = isset( $parts['path'] ) ? ltrim( (string) $parts['path'], '/' ) : '';
    if ( 'wp-login.php' !== $path ) {
        return $location;
    }

    $query_args = array();
    if ( ! empty( $parts['query'] ) ) {
        parse_str( (string) $parts['query'], $query_args );
    }

    if (
        ! isset( $query_args['checkemail'] ) ||
        ! is_string( $query_args['checkemail'] ) ||
        ! in_array( $query_args['checkemail'], array( 'confirm', 'registered' ), true )
    ) {
        return $location;
    }

    $base = lgre_get_advanced_login_base_url( 0, '', 'login' );
    if ( ! $base ) {
        return $location;
    }

    return add_query_arg( $query_args, $base );
}
add_filter( 'wp_redirect', 'lgre_filter_advanced_login_lostpassword_redirect', 10, 2 );

// Preserve caller-supplied redirects; replace only the empty WordPress default.
function lgre_filter_advanced_login_lostpassword_success_redirect( $redirect_to ) {
    if ( lgre_is_advanced_login_disabled_by_config() ) {
        return $redirect_to;
    }

    if ( ! is_string( $redirect_to ) || '' !== trim( $redirect_to ) ) {
        return $redirect_to;
    }

    $base = lgre_get_advanced_login_base_url( 0, '', 'login' );
    if ( ! $base ) {
        return $redirect_to;
    }

    return add_query_arg( 'checkemail', 'confirm', $base );
}
add_filter( 'lostpassword_redirect', 'lgre_filter_advanced_login_lostpassword_success_redirect', 10, 1 );

// URL filters may decode the reset login; encode it again before sending the email.
function lgre_filter_advanced_login_retrieve_password_message( $message, $key, $user_login, $user_data ) {
    if ( lgre_is_advanced_login_disabled_by_config() ) {
        return $message;
    }

    if ( ! is_string( $message ) || '' === $message || ! is_string( $key ) || '' === $key || ! is_string( $user_login ) || '' === $user_login ) {
        return $message;
    }

    $base = lgre_get_advanced_login_base_url( 0, '', 'login' );
    if ( ! $base ) {
        return $message;
    }

    $pattern = '~' . preg_quote( $base, '~' ) . '[^\r\n<>"\']*~u';

    $filtered_message = preg_replace_callback(
        $pattern,
        static function ( $matches ) use ( $base, $key, $user_login ) {
            $candidate = isset( $matches[0] ) && is_string( $matches[0] ) ? $matches[0] : '';
            if ( '' === $candidate ) {
                return $candidate;
            }

            $decoded    = html_entity_decode( $candidate, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
            $parts      = wp_parse_url( $decoded );
            $base_parts = wp_parse_url( $base );

            if ( ! is_array( $parts ) || ! is_array( $base_parts ) ) {
                return $candidate;
            }

            foreach ( array( 'scheme', 'host', 'port', 'path' ) as $part ) {
                $candidate_value = isset( $parts[ $part ] ) ? (string) $parts[ $part ] : '';
                $base_value      = isset( $base_parts[ $part ] ) ? (string) $base_parts[ $part ] : '';

                if ( $candidate_value !== $base_value ) {
                    return $candidate;
                }
            }

            $query_args = array();
            if ( ! empty( $parts['query'] ) ) {
                parse_str( (string) $parts['query'], $query_args );
            }

            if (
                ! isset( $query_args['login'], $query_args['key'], $query_args['action'] ) ||
                ! is_string( $query_args['login'] ) ||
                ! is_string( $query_args['key'] ) ||
                ! is_string( $query_args['action'] ) ||
                $user_login !== $query_args['login'] ||
                $key !== $query_args['key'] ||
                'rp' !== $query_args['action']
            ) {
                return $candidate;
            }

            $separator = false === strpos( $base, '?' ) ? '?' : '&';
            $url       = $base
                . $separator
                . 'login=' . rawurlencode( $user_login )
                . '&key=' . rawurlencode( $key )
                . '&action=rp';

            if (
                isset( $query_args['wp_lang'] ) &&
                is_string( $query_args['wp_lang'] ) &&
                1 === preg_match( '/\A[A-Za-z0-9_-]+\z/', $query_args['wp_lang'] )
            ) {
                $url .= '&wp_lang=' . rawurlencode( $query_args['wp_lang'] );
            }

            if ( false !== stripos( $candidate, '&amp;' ) ) {
                return esc_html( $url );
            }

            return $url;
        },
        $message
    );

    return is_string( $filtered_message ) ? $filtered_message : $message;
}
add_filter( 'retrieve_password_message', 'lgre_filter_advanced_login_retrieve_password_message', PHP_INT_MAX, 4 );

function lgre_filter_login_url( $login_url, $redirect, $force_reauth ) {
    if ( lgre_is_advanced_login_disabled_by_config() ) {
        return $login_url;
    }

    $base = lgre_get_advanced_login_base_url( 0, $login_url );

    if ( ! $base ) {
        return $login_url;
    }

    $url = $base;

    if ( ! empty( $redirect ) ) {
        $url = add_query_arg( 'redirect_to', wp_sanitize_redirect( $redirect ), $url );
    }

    if ( $force_reauth ) {
        $url = add_query_arg( 'reauth', '1', $url );
    }

    return $url;
}
add_filter( 'login_url', 'lgre_filter_login_url', 10, 3 );

function lgre_filter_lostpassword_url( $lostpassword_url, $redirect ) {
    if ( lgre_is_advanced_login_disabled_by_config() ) {
        return $lostpassword_url;
    }

    $base = lgre_get_advanced_login_base_url( 0, $lostpassword_url );

    if ( ! $base ) {
        return $lostpassword_url;
    }

    $args = array( 'action' => 'lostpassword' );

    if ( ! empty( $redirect ) ) {
        $args['redirect_to'] = wp_sanitize_redirect( $redirect );
    }

    return add_query_arg( $args, $base );
}
add_filter( 'lostpassword_url', 'lgre_filter_lostpassword_url', 10, 2 );

function lgre_filter_register_url( $register_url ) {
    if ( lgre_is_advanced_login_disabled_by_config() ) {
        return $register_url;
    }

    $base = lgre_get_advanced_login_base_url( 0, $register_url );

    if ( ! $base ) {
        return $register_url;
    }

    return add_query_arg(
        array(
            'action' => 'register',
        ),
        $base
    );
}
add_filter( 'register_url', 'lgre_filter_register_url', 10, 1 );

function lgre_filter_site_url_for_login( $url, $path, $scheme, $blog_id ) {
    if ( lgre_is_advanced_login_disabled_by_config() ) {
        return $url;
    }

    $base = lgre_get_advanced_login_base_url( $blog_id, $url, $scheme );

    if ( ! $base ) {
        return $url;
    }

    $path_parts = wp_parse_url( '/' . ltrim( (string) $path, '/' ) );
    $path_norm  = isset( $path_parts['path'] ) ? ltrim( (string) $path_parts['path'], '/' ) : '';

    if ( 'wp-login.php' !== $path_norm ) {
        return $url;
    }

    $query_args = array();

    if ( ! empty( $path_parts['query'] ) ) {
        parse_str( (string) $path_parts['query'], $query_args );
    }

    $url_parts = wp_parse_url( $url );
    if ( ! empty( $url_parts['query'] ) ) {
        $url_query_args = array();
        parse_str( (string) $url_parts['query'], $url_query_args );
        if ( is_array( $url_query_args ) ) {
            $query_args = array_merge( $query_args, $url_query_args );
        }
    }

    if ( ! empty( $query_args ) ) {
        $base = add_query_arg( $query_args, $base );
    }

    return $base;
}
add_filter( 'site_url', 'lgre_filter_site_url_for_login', 10, 4 );

function lgre_filter_network_site_url_for_login( $url, $path, $scheme ) {
    if ( ! is_multisite() ) {
        $path_parts = wp_parse_url( '/' . ltrim( (string) $path, '/' ) );
        $path_norm  = isset( $path_parts['path'] ) ? ltrim( (string) $path_parts['path'], '/' ) : '';
        $query_args = array();

        if ( 'wp-login.php' !== $path_norm ) {
            return $url;
        }

        if ( ! empty( $path_parts['query'] ) ) {
            parse_str( (string) $path_parts['query'], $query_args );
        }

        $action = isset( $query_args['action'] ) && is_string( $query_args['action'] ) ? $query_args['action'] : '';
        if ( ! in_array( $action, array( 'lostpassword', 'retrievepassword', 'rp', 'resetpass' ), true ) ) {
            return $url;
        }

        return lgre_filter_site_url_for_login( $url, $path, $scheme, 0 );
    }

    $network = get_network();
    if ( ! $network ) {
        return $url;
    }

    $main_site_id = get_main_site_id( (int) $network->id );
    if ( $main_site_id < 1 ) {
        return $url;
    }

    return lgre_filter_site_url_for_login( $url, $path, $scheme, $main_site_id );
}
add_filter( 'network_site_url', 'lgre_filter_network_site_url_for_login', 10, 3 );

function lgre_redirect_logged_in_from_login_screen() {
    if ( ! lgre_is_advanced_login_active() ) {
        return;
    }

    if ( ! is_user_logged_in() ) {
        return;
    }

    $action = lgre_get_login_action();

    if ( ( '' === $action || 'login' === $action ) && ! lgre_is_login_reauthentication_requested() ) {
        wp_safe_redirect( admin_url(), 302 );
        exit;
    }
}
add_action( 'login_init', 'lgre_redirect_logged_in_from_login_screen' );
