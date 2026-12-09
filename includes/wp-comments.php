<?php
/**
 * Validates protected WordPress comments and WooCommerce reviews.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'lgre_wp_comments_initialize' ) ) {
	/**
	 * Registers CAPTCHA validation and rendering for comments and product reviews.
	 */
	function lgre_wp_comments_initialize() {
		add_filter( 'comment_id_fields', 'lgre_wp_comments_capture_form_post_id', 10, 2 );
		add_filter( 'comment_form_submit_field', 'lgre_wp_comments_render_recaptcha', 10, 2 );
		add_filter( 'pre_comment_approved', 'lgre_wp_comments_validate_classic', 10, 2 );
		add_filter( 'rest_pre_insert_comment', 'lgre_wp_comments_validate_rest', 10, 2 );
		add_action( 'woocommerce_review_order_form_fields', 'lgre_wc_reviews_render_order_field', 10, 4 );
		add_action( 'wp_ajax_woocommerce_submit_order_reviews', 'lgre_wc_reviews_prevalidate_order_ajax', -100 );
		add_action( 'wp_ajax_nopriv_woocommerce_submit_order_reviews', 'lgre_wc_reviews_prevalidate_order_ajax', -100 );
	}
}
add_action( 'init', 'lgre_wp_comments_initialize', 20 );

if ( ! function_exists( 'lgre_wp_comments_is_public_comment' ) ) {
	/**
	 * Checks whether the submitted comment type uses a public form.
	 *
	 * @param mixed $comment_type Comment type supplied by the request.
	 * @return bool Whether the type is a comment or review.
	 */
	function lgre_wp_comments_is_public_comment( $comment_type ) {
		return is_string( $comment_type ) && in_array( $comment_type, array( '', 'comment', 'review' ), true );
	}
}

if ( ! function_exists( 'lgre_wp_comments_get_context' ) ) {
	/**
	 * Selects the CAPTCHA context for a post comment or product review.
	 *
	 * @param int $post_id Comment target ID.
	 * @return string Form context to verify.
	 */
	function lgre_wp_comments_get_context( $post_id ) {
		return 'product' === get_post_type( (int) $post_id ) ? 'wc_review' : 'wp_comment';
	}
}

if ( ! function_exists( 'lgre_wp_comments_render_field' ) ) {
	/**
	 * Builds the required CAPTCHA markup for the selected comment or review form.
	 *
	 * @param string $context Comment form or product review context.
	 * @return string CAPTCHA markup, or an empty string when the form is exempt.
	 */
	function lgre_wp_comments_render_field( $context ) {
		if ( ! lgre_form_recaptcha_context_is_enabled( $context ) ) {
			return '';
		}

		$config = lgre_form_recaptcha_get_public_config( $context );
		if ( empty( $config ) ) {
			return '';
		}

		lgre_enqueue_recaptcha_ip_policy();

		if ( ! wp_script_is( 'lgre-wp-comments-recaptcha', 'enqueued' ) ) {
			$script_path    = LGRE_PLUGIN_DIR . 'assets/js/wp-comments.js';
			$script_version = is_file( $script_path ) ? LGRE_VERSION . '.' . (string) filemtime( $script_path ) : LGRE_VERSION;
			wp_enqueue_script(
				'lgre-wp-comments-recaptcha',
				LGRE_PLUGIN_URL . 'assets/js/wp-comments.js',
				array( 'lgre-recaptcha-ip-policy' ),
				$script_version,
				true
			);

			wp_localize_script(
				'lgre-wp-comments-recaptcha',
				'LGREWPCommentsRecaptcha',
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

		$alignment_option = 'wc_review' === $context ? 'lgre_wc_reviews_align' : 'lgre_wp_comments_align';
		$alignment        = get_option( $alignment_option, 'left' );
		$alignment        = is_string( $alignment ) && in_array( $alignment, array( 'left', 'center', 'right' ), true ) ? $alignment : 'left';

		if ( 'v2' === $config['type'] ) {
			$html  = '<div class="lgre-wp-comment-captcha lgre-v2-container" hidden data-lgre-wp-comment="1" data-lgre-comment-action="' . esc_attr( $config['action'] ) . '">';
			$html .= '<div class="lgre-wp-comment-widget lgre-v2-widget lgre-align-' . esc_attr( $alignment ) . '"></div>';
		} else {
			$html = '<div class="lgre-wp-comment-captcha" data-lgre-wp-comment="1" data-lgre-comment-action="' . esc_attr( $config['action'] ) . '" style="margin:8px 0;">';
		}
		$html .= '<input type="hidden" name="' . esc_attr( $config['tokenName'] ) . '" value="" />';
		$html .= '</div>';

		return $html;
	}
}

if ( ! function_exists( 'lgre_wp_comments_form_post_id' ) ) {
	/**
	 * Stores or retrieves the target of the current comment form.
	 *
	 * @param int|null $post_id New target ID, or null to keep the current one.
	 * @return int Current form's post or product ID.
	 */
	function lgre_wp_comments_form_post_id( $post_id = null ) {
		static $form_post_id = 0;
		if ( null !== $post_id ) {
			$form_post_id = (int) $post_id;
		}
		return $form_post_id;
	}
}

if ( ! function_exists( 'lgre_wp_comments_capture_form_post_id' ) ) {
	/**
	 * Records the post ID passed to the WordPress comment form filter.
	 *
	 * @param array $fields  Submit fields supplied by WordPress.
	 * @param int   $post_id Comment target ID.
	 * @return array Original comment form fields.
	 */
	function lgre_wp_comments_capture_form_post_id( $fields, $post_id ) {
		// Core provides the target post ID here, not in comment_form_submit_field.
		lgre_wp_comments_form_post_id( $post_id );
		return $fields;
	}
}

if ( ! function_exists( 'lgre_wp_comments_render_recaptcha' ) ) {
	/**
	 * Prepends the reCAPTCHA field to a protected comment form's submit control.
	 *
	 * @param string $submit_field Submit field markup from WordPress.
	 * @param array  $args         Arguments supplied by comment_form_submit_field.
	 * @return string Submit field markup with CAPTCHA when required.
	 */
	function lgre_wp_comments_render_recaptcha( $submit_field, $args ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed, VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable -- WordPress filter signature.
		if ( ! is_string( $submit_field ) ) {
			return $submit_field;
		}

		$post_id = lgre_wp_comments_form_post_id();
		lgre_wp_comments_form_post_id( 0 );
		if ( ! $post_id ) {
			return $submit_field;
		}

		$context = lgre_wp_comments_get_context( $post_id );
		return lgre_wp_comments_render_field( $context ) . $submit_field;
	}
}

if ( ! function_exists( 'lgre_wc_reviews_render_order_field' ) ) {
	/**
	 * Renders CAPTCHA protection for a WooCommerce order review form.
	 *
	 * @param WC_Order_Item $item      Order line item.
	 * @param WC_Product    $product   Product being reviewed.
	 * @param WC_Order      $order     Order associated with the form.
	 * @param int           $row_index Order line index supplied by WooCommerce.
	 */
	function lgre_wc_reviews_render_order_field( $item, $product, $order, $row_index ) {
		// The native WooCommerce hook runs once per item; one CAPTCHA covers the entire form.
		if ( 0 !== (int) $row_index ) {
			return;
		}

		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in lgre_wp_comments_render_field().
		echo lgre_wp_comments_render_field( 'wc_review' );
	}
}

if ( ! function_exists( 'lgre_wc_reviews_order_verified' ) ) {
	/**
	 * Tracks whether the current request already verified a CAPTCHA for the order review.
	 *
	 * @param bool $mark_verified Whether to mark the request as verified.
	 * @return bool Whether the request has passed verification.
	 */
	function lgre_wc_reviews_order_verified( $mark_verified = false ) {
		static $verified = false;
		if ( true === $mark_verified ) {
			$verified = true;
		}
		return $verified;
	}
}

if ( ! function_exists( 'lgre_wc_reviews_prevalidate_order_ajax' ) ) {
	/**
	 * Verifies the CAPTCHA for the WooCommerce order review AJAX request.
	 */
	function lgre_wc_reviews_prevalidate_order_ajax() {
		if ( ! lgre_form_recaptcha_should_protect( 'wc_review' ) ) {
			return;
		}

		// Let WooCommerce handle an invalid nonce through its own request validation.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$nonce = isset( $_POST['_wcnonce'] ) && is_string( $_POST['_wcnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wcnonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, 'woocommerce_submit_order_reviews' ) ) {
			return;
		}

		$result = lgre_form_recaptcha_verify_token( 'wc_review', lgre_form_recaptcha_posted_token(), lgre_get_client_ip() );
		if ( is_wp_error( $result ) ) {
			wp_send_json_error( array( 'message' => $result->get_error_message() ), 403 );
		}

		// The same AJAX request can insert several reviews and edit existing ones.
		lgre_wc_reviews_order_verified( true );
	}
}

if ( ! function_exists( 'lgre_wp_comments_validate_classic' ) ) {
	/**
	 * Refuses protected classic comments and product reviews on CAPTCHA failure.
	 *
	 * @param int|string|WP_Error $approved    Approval value from earlier WordPress filters.
	 * @param array               $commentdata Comment awaiting insertion.
	 * @return int|string|WP_Error Approval status or the validation error.
	 */
	function lgre_wp_comments_validate_classic( $approved, $commentdata ) {
		static $verified = array();

		if ( is_wp_error( $approved ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			return $approved;
		}

		if ( ! is_array( $commentdata ) || ! lgre_wp_comments_is_public_comment( isset( $commentdata['comment_type'] ) ? $commentdata['comment_type'] : '' ) ) {
			return $approved;
		}

		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) ) {
			return $approved;
		}

		if ( is_admin() && ! wp_doing_ajax() && current_user_can( 'moderate_comments' ) ) {
			return $approved;
		}

		// Exempt only WordPress's authenticated admin reply, not public AJAX comments.
		if (
			is_admin()
			&& wp_doing_ajax()
			&& doing_action( 'wp_ajax_replyto-comment' )
			&& isset( $commentdata['comment_post_ID'], $_POST['_ajax_nonce-replyto-comment'] )
			&& is_string( $_POST['_ajax_nonce-replyto-comment'] )
			&& current_user_can( 'edit_post', (int) $commentdata['comment_post_ID'] )
			&& wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_ajax_nonce-replyto-comment'] ) ), 'replyto-comment' )
		) {
			return $approved;
		}

		$context = lgre_wp_comments_get_context( isset( $commentdata['comment_post_ID'] ) ? $commentdata['comment_post_ID'] : 0 );
		if ( ! lgre_form_recaptcha_should_protect( $context ) ) {
			return $approved;
		}

		if (
			'wc_review' === $context
			&& ( doing_action( 'wp_ajax_woocommerce_submit_order_reviews' ) || doing_action( 'wp_ajax_nopriv_woocommerce_submit_order_reviews' ) )
			&& lgre_wc_reviews_order_verified()
		) {
			return $approved;
		}

		$token   = lgre_form_recaptcha_posted_token();
		$post_id = (int) ( $commentdata['comment_post_ID'] ?? 0 );
		$key     = $post_id . ':' . $context . ':' . hash( 'sha256', $token );

		// WordPress can check approval again after filtering the same comment.
		if ( isset( $verified[ $key ] ) ) {
			return $approved;
		}

		$result = lgre_form_recaptcha_verify_token( $context, $token, lgre_get_client_ip() );
		if ( is_wp_error( $result ) ) {
			return new WP_Error( $result->get_error_code(), $result->get_error_message(), 403 );
		}

		$verified[ $key ] = true;

		return $approved;
	}
}

if ( ! function_exists( 'lgre_wp_comments_validate_rest' ) ) {
	/**
	 * Validates protected comments before WordPress inserts them through REST.
	 *
	 * @param array|WP_Error  $prepared_comment Comment prepared by the REST controller.
	 * @param WP_REST_Request $request          Current REST request.
	 * @return array|WP_Error The prepared comment or the validation error.
	 */
	function lgre_wp_comments_validate_rest( $prepared_comment, $request ) {
		if ( is_wp_error( $prepared_comment ) || ! is_array( $prepared_comment ) || ! $request instanceof WP_REST_Request ) {
			return $prepared_comment;
		}

		$comment_type = isset( $prepared_comment['comment_type'] ) ? $prepared_comment['comment_type'] : '';
		if ( ! lgre_wp_comments_is_public_comment( $comment_type ) ) {
			return $prepared_comment;
		}

		$post_id = isset( $prepared_comment['comment_post_ID'] ) ? (int) $prepared_comment['comment_post_ID'] : (int) $request->get_param( 'post' );
		$context = lgre_wp_comments_get_context( $post_id );
		if ( ! lgre_form_recaptcha_should_protect( $context ) ) {
			return $prepared_comment;
		}

		if ( current_user_can( 'moderate_comments' ) ) {
			return $prepared_comment;
		}

		$token  = $request->get_param( 'lgre_form_recaptcha_token' );
		$result = lgre_form_recaptcha_verify_token( $context, $token, lgre_get_client_ip() );
		if ( is_wp_error( $result ) ) {
			return new WP_Error( $result->get_error_code(), $result->get_error_message(), array( 'status' => 403 ) );
		}

		return $prepared_comment;
	}
}
