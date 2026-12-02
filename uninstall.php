<?php
/**
 * Runs when the plugin is deleted from the Plugins screen.
 *
 * Removes the plugin's options, user meta, rate-limit transients and the
 * customer sign-in table (which ends every customer's sign-in). Saved
 * chat requests (the vibresa_contact post type) are deleted only when the
 * admin ticked "Also delete saved chat requests", because they are the site
 * owner's messages from real people.
 *
 * @package VibresaChatApps
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

global $wpdb;

/**
 * Cleans one site.
 */
function vibresa_chat_apps_uninstall_site() {
	global $wpdb;

	if ( '1' === get_option( 'vibresa_delete_data_on_uninstall', '0' ) ) {
		// Straight from the table: the post type is not registered while
		// uninstall.php runs, and 'any' would skip trashed requests.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$ids = $wpdb->get_col( $wpdb->prepare( "SELECT ID FROM {$wpdb->posts} WHERE post_type = %s", 'vibresa_contact' ) );
		foreach ( $ids as $id ) {
			wp_delete_post( (int) $id, true );
		}
	}

	foreach ( array(
		'vibresa_door_enabled',
		'vibresa_contact_enabled',
		'vibresa_elementor_forms_enabled',
		'vibresa_delete_data_on_uninstall',
		'vibresa_shared_secret',
		'vibresa_claim',
		'vibresa_connected_at',
		'vibresa_signin_enabled',
		'vibresa_signin_clients',
		'vibresa_signin_clients_notice',
		'vibresa_signin_db',
	) as $option ) {
		delete_option( $option );
	}

	// Customer sign-in: the codes and tokens (hashes only) and the hourly clean-up.
	wp_clear_scheduled_hook( 'vibresa_signin_gc' );
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'vibresa_signin' ) );

	// Rate-limit, replay, form-list and client-document transients: vibresa_rl_*, vibresa_rid_*, vibresa_el_forms, vibresa_cimd_*.
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
			$wpdb->esc_like( '_transient_vibresa_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_vibresa_' ) . '%',
			$wpdb->esc_like( '_site_transient_vibresa_' ) . '%',
			$wpdb->esc_like( '_site_transient_timeout_vibresa_' ) . '%'
		)
	);
}

if ( is_multisite() ) {
	$vibresa_site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( $vibresa_site_ids as $vibresa_site_id ) {
		switch_to_blog( $vibresa_site_id );
		vibresa_chat_apps_uninstall_site();
		restore_current_blog();
	}
} else {
	vibresa_chat_apps_uninstall_site();
}

// User meta is in one table for the whole network.
delete_metadata( 'user', 0, 'vibresa_notice_dismissed', '', true );
// Who each customer was to the app (customer sign-in's "sub"): random ids, of no use without the plugin.
delete_metadata( 'user', 0, '_vibresa_signin_sub', '', true );
