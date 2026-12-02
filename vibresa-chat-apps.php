<?php
/**
 * Plugin Name:       Vibresa Chat Apps
 * Plugin URI:        https://standard.vibresa.com/standard/share
 * Description:       Lets ChatGPT and Claude search your products, pages and posts, lets your visitors send you a contact request or fill in your Elementor Pro forms from inside the chat, and lets your customers sign in with their account on your site to see their own orders. Requires a Vibresa account.
 * Version:           0.7.1
 * Requires at least: 6.4
 * Requires PHP:      7.4
 * Author:            Vibresa
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       vibresa-chat-apps
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

define( 'VIBRESA_CHAT_APPS_VERSION', '0.7.1' );
define( 'VIBRESA_CHAT_APPS_FILE', __FILE__ );
define( 'VIBRESA_CHAT_APPS_DIR', plugin_dir_path( __FILE__ ) );

/*
 * The Vibresa page the Connect button opens. Filterable so a staging
 * platform can be used while testing: add_filter( 'vibresa_connect_base_url', ... ).
 */
define( 'VIBRESA_CHAT_APPS_CONNECT_URL', 'https://standard.vibresa.com/standard/web' );

require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-rate-limit.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-signature.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-contact.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-abilities.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-signin-jose.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-signin-store.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-signin-clients.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-signin.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-customer.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-rest.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-claim.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-admin.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-elementor.php';
require_once VIBRESA_CHAT_APPS_DIR . 'includes/class-vibresa-elementor-forms.php';

Vibresa_Contact::init();
Vibresa_Abilities::init();
Vibresa_Rest::init();
Vibresa_Signin::init();
Vibresa_Claim::init();
Vibresa_Admin::init();
Vibresa_Elementor::init();
Vibresa_Elementor_Forms::init();

/**
 * Activation: add the options, secrets with autoload off. The claim file at
 * /.well-known/vibresa-claim.txt is matched on the request path, so no
 * rewrite rule is needed; the flush is for the private post type.
 */
function vibresa_chat_apps_activate() {
	add_option( 'vibresa_door_enabled', '0' );
	add_option( 'vibresa_contact_enabled', '0' );
	add_option( 'vibresa_elementor_forms_enabled', '0' );
	add_option( 'vibresa_delete_data_on_uninstall', '0' );
	add_option( 'vibresa_signin_enabled', '0' );
	add_option( 'vibresa_signin_clients', array(), '', false );
	add_option( 'vibresa_shared_secret', '', '', false );
	add_option( 'vibresa_claim', array(), '', false );
	Vibresa_Contact::register_post_type();
	flush_rewrite_rules();
}
register_activation_hook( __FILE__, 'vibresa_chat_apps_activate' );

/**
 * Deactivation: data stays until the plugin is deleted. The hourly clean-up
 * of the sign-in table stops (it is scheduled again while the plugin is
 * active and customer sign-in is on).
 */
function vibresa_chat_apps_deactivate() {
	wp_clear_scheduled_hook( 'vibresa_signin_gc' );
	flush_rewrite_rules();
}
register_deactivation_hook( __FILE__, 'vibresa_chat_apps_deactivate' );
