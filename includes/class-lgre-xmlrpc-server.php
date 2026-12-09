<?php
/**
 * Provides the WordPress XML-RPC server with Login Shield method restrictions.
 *
 * @package WebArtLoginShield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Applies method restrictions after WordPress builds its callback table.
 */
class LGRE_XMLRPC_Server extends wp_xmlrpc_server {
	/**
	 * Initializes the parent callbacks and filters the exposed methods.
	 */
	public function setCallbacks() {
		parent::setCallbacks();

		// IXR registers its built-in callbacks after WordPress filters the method list.
		$this->callbacks = lgre_harden_xmlrpc_methods( $this->callbacks );
	}
}
