<?php
/**
 * What a signed-in customer can ask for: their own account and their own
 * orders. Nothing else, and nobody else's.
 *
 * These run through the Vibresa door (/wp-json/vibresa/v1/run/<name>) like
 * the other abilities, with one difference: the caller must present an
 * access token this site issued to that customer (class-vibresa-signin.php).
 * The app's signature alone does not open them. The person is taken from
 * the token; there is no "customer" parameter to change.
 *
 * They are deliberately NOT registered with the WordPress Abilities API:
 * that door runs as the logged-in WordPress user, and these answer only to
 * the customer the token belongs to.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * Customer abilities.
 */
class Vibresa_Customer {

	const MAX_ORDERS = 20;

	/**
	 * Definitions, keyed by ability name. Empty while sign-in is off.
	 * "customer" marks them for the REST door; "scope" is what the token
	 * must carry.
	 *
	 * @return array<string, array>
	 */
	public static function definitions() {
		if ( ! Vibresa_Signin::enabled() ) {
			return array();
		}
		$meta = array(
			'annotations' => array(
				'readonly'    => true,
				'destructive' => false,
				'idempotent'  => true,
			),
		);
		$none = array(
			'type'                 => 'object',
			'default'              => array(),
			'properties'           => array(),
			'additionalProperties' => false,
		);

		$defs = array(
			'vibresa/my-account' => array(
				'customer'         => true,
				'scope'            => 'profile',
				'label'            => __( 'My account', 'vibresa-chat-apps' ),
				'description'      => __( 'The signed-in customer\'s own name, and their email address if they allowed it.', 'vibresa-chat-apps' ),
				'input_schema'     => $none,
				'output_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'name'       => array( 'type' => 'string' ),
						'first_name' => array( 'type' => 'string' ),
						'last_name'  => array( 'type' => 'string' ),
						'email'      => array( 'type' => 'string' ),
					),
				),
				'execute_callback' => array( __CLASS__, 'my_account' ),
				'meta'             => $meta,
			),
		);

		if ( Vibresa_Abilities::has_woocommerce() && function_exists( 'wc_get_orders' ) ) {
			$defs['vibresa/my-orders'] = array(
				'customer'         => true,
				'scope'            => 'orders',
				'label'            => __( 'My orders', 'vibresa-chat-apps' ),
				'description'      => __( 'The signed-in customer\'s own orders, newest first: number, date, status, total and items.', 'vibresa-chat-apps' ),
				'input_schema'     => array(
					'type'                 => 'object',
					'default'              => array(),
					'properties'           => array(
						'limit' => array(
							'type'    => 'integer',
							'minimum' => 1,
							'maximum' => self::MAX_ORDERS,
							'default' => 10,
						),
						'page'  => array(
							'type'    => 'integer',
							'minimum' => 1,
							'maximum' => 50,
							'default' => 1,
						),
					),
					'additionalProperties' => false,
				),
				'output_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'orders'   => array( 'type' => 'array' ),
						'page'     => array( 'type' => 'integer' ),
						'has_more' => array( 'type' => 'boolean' ),
					),
				),
				'execute_callback' => array( __CLASS__, 'my_orders' ),
				'meta'             => $meta,
			);
		}
		return $defs;
	}

	/**
	 * The customer's own account.
	 *
	 * @param int      $user_id The person the token belongs to.
	 * @param string[] $scopes  What they allowed.
	 * @return array|WP_Error
	 */
	public static function my_account( $user_id, $scopes ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user instanceof WP_User || $user->ID <= 0 ) {
			return new WP_Error( 'vibresa_invalid_token', __( 'The access token is not valid.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
		}
		$out = array(
			'name'       => wp_strip_all_tags( $user->display_name ),
			'first_name' => wp_strip_all_tags( (string) $user->first_name ),
			'last_name'  => wp_strip_all_tags( (string) $user->last_name ),
		);
		if ( in_array( 'email', (array) $scopes, true ) ) {
			$out['email'] = $user->user_email;
		}
		return $out;
	}

	/**
	 * The customer's own orders.
	 *
	 * @param int      $user_id The person the token belongs to.
	 * @param string[] $scopes  What they allowed.
	 * @param array    $input   limit, page.
	 * @return array|WP_Error
	 */
	public static function my_orders( $user_id, $scopes, $input = array() ) {
		$user_id = (int) $user_id;
		// Customer id 0 is "guest" in WooCommerce: it must never be queried.
		if ( $user_id <= 0 || ! get_userdata( $user_id ) ) {
			return new WP_Error( 'vibresa_invalid_token', __( 'The access token is not valid.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
		}
		if ( ! function_exists( 'wc_get_orders' ) ) {
			return new WP_Error( 'vibresa_no_store', __( 'This site has no store.', 'vibresa-chat-apps' ), array( 'status' => 404 ) );
		}
		$input = is_array( $input ) ? $input : array();
		$limit = isset( $input['limit'] ) ? (int) $input['limit'] : 10;
		$limit = max( 1, min( self::MAX_ORDERS, $limit ) );
		$page  = isset( $input['page'] ) ? (int) $input['page'] : 1;
		$page  = max( 1, min( 50, $page ) );

		// One more than asked for, to know whether there is a next page.
		$found = wc_get_orders(
			array(
				'customer_id' => $user_id,
				'type'        => 'shop_order',
				'limit'       => $limit + 1,
				'offset'      => ( $page - 1 ) * $limit,
				'orderby'     => 'date',
				'order'       => 'DESC',
			)
		);
		$found = is_array( $found ) ? $found : array();

		$orders = array();
		foreach ( $found as $order ) {
			// Checked again, one by one: only an order that names this customer leaves the site.
			if ( ! is_object( $order ) || ! method_exists( $order, 'get_customer_id' ) || (int) $order->get_customer_id() !== $user_id ) {
				continue;
			}
			if ( count( $orders ) >= $limit ) {
				break;
			}
			$orders[] = self::order_to_array( $order );
		}

		return array(
			'orders'   => $orders,
			'page'     => $page,
			'has_more' => count( $found ) > $limit,
		);
	}

	/**
	 * One order as the app sees it. No addresses, no payment details.
	 *
	 * @param WC_Order $order Order.
	 * @return array
	 */
	private static function order_to_array( $order ) {
		$decimals = function_exists( 'wc_get_price_decimals' ) ? wc_get_price_decimals() : 2;
		$created  = $order->get_date_created();
		$items    = array();
		foreach ( $order->get_items() as $item ) {
			$items[] = array(
				'name'     => wp_strip_all_tags( (string) $item->get_name() ),
				'quantity' => (int) $item->get_quantity(),
				'total'    => number_format( (float) $item->get_total(), $decimals, '.', '' ),
			);
		}
		$status = (string) $order->get_status();
		return array(
			'id'           => (int) $order->get_id(),
			'number'       => (string) $order->get_order_number(),
			'date'         => $created ? $created->date( 'c' ) : '',
			'status'       => $status,
			'status_label' => function_exists( 'wc_get_order_status_name' ) ? wp_strip_all_tags( wc_get_order_status_name( $status ) ) : $status,
			'total'        => number_format( (float) $order->get_total(), $decimals, '.', '' ),
			'currency'     => (string) $order->get_currency(),
			'items'        => $items,
		);
	}
}
