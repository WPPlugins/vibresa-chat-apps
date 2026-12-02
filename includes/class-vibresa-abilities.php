<?php
/**
 * The site's abilities: what ChatGPT and Claude may do with this site.
 *
 * Registered with the WordPress Abilities API (WordPress 6.9+):
 * wp_register_ability_category() on "wp_abilities_api_categories_init" and
 * wp_register_ability() on "wp_abilities_api_init".
 * Docs: https://developer.wordpress.org/apis/abilities-api/
 *
 * Read abilities are flagged meta.public and meta.mcp.public so the WordPress
 * MCP Adapter (https://github.com/WordPress/mcp-adapter) and other agents on
 * the site, such as Angie, can find them too. Core's own REST door for
 * abilities (/wp-abilities/v1) requires a logged-in user
 * (https://developer.wordpress.org/apis/abilities-api/rest-api-endpoints/),
 * and the MCP Adapter's default server runs as a logged-in user as well, so
 * the anonymous door Vibresa calls is this plugin's own route
 * /wp-json/vibresa/v1 (see class-vibresa-rest.php). It runs the same ability
 * objects, so input validation and permission checks are the core ones.
 *
 * On WordPress older than 6.9 there is no Abilities API; the REST door then
 * runs the same callbacks with rest_validate_value_from_schema().
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * Ability definitions and registration.
 */
class Vibresa_Abilities {

	const CATEGORY = 'vibresa-site';
	const MAX_LIMIT = 20;

	/**
	 * Hooks.
	 */
	public static function init() {
		add_action( 'wp_abilities_api_categories_init', array( __CLASS__, 'register_category' ) );
		add_action( 'wp_abilities_api_init', array( __CLASS__, 'register_abilities' ) );
	}

	/**
	 * Whether WooCommerce is active and loaded.
	 *
	 * @return bool
	 */
	public static function has_woocommerce() {
		return class_exists( 'WooCommerce' ) && function_exists( 'wc_get_product' );
	}

	/**
	 * Whether the admin has turned the read door on.
	 *
	 * @return bool
	 */
	public static function door_enabled() {
		return '1' === get_option( 'vibresa_door_enabled', '0' );
	}

	/**
	 * Category registration.
	 */
	public static function register_category() {
		if ( ! function_exists( 'wp_register_ability_category' ) ) {
			return;
		}
		wp_register_ability_category(
			self::CATEGORY,
			array(
				'label'       => __( 'Site content for ChatGPT and Claude', 'vibresa-chat-apps' ),
				'description' => __( 'Public, read-only views of this site, plus a contact request form and the site\'s Elementor forms, offered through Vibresa.', 'vibresa-chat-apps' ),
			)
		);
	}

	/**
	 * Ability registration.
	 */
	public static function register_abilities() {
		if ( ! function_exists( 'wp_register_ability' ) ) {
			return;
		}
		foreach ( self::definitions() as $name => $def ) {
			$args = $def;
			// Our own keys, not WP_Ability arguments.
			unset( $args['public'], $args['test_callback'] );
			$args['category'] = self::CATEGORY;
			wp_register_ability( $name, $args );
		}
	}

	/**
	 * All definitions, keyed by ability name. "public" here is our own flag:
	 * true means anyone may call it through the Vibresa door (read only).
	 * "test_callback" is our own too: for a signed write, what test mode
	 * ("X-Vibresa-Test: 1") runs instead of execute_callback. It must check
	 * everything execute_callback checks and change nothing.
	 *
	 * @return array<string, array>
	 */
	public static function definitions() {
		$read_meta = array(
			'annotations'  => array(
				'readonly'    => true,
				'destructive' => false,
				'idempotent'  => true,
			),
			'public'       => true,
			'show_in_rest' => true,
			'mcp'          => array( 'public' => true ),
		);

		$defs = array();

		if ( self::has_woocommerce() ) {
			$defs['vibresa/search-products'] = array(
				'public'              => true,
				'label'               => __( 'Search products', 'vibresa-chat-apps' ),
				'description'         => __( 'Searches the store\'s published, visible products by words and an optional category. Returns name, price, stock, picture and link.', 'vibresa-chat-apps' ),
				'input_schema'        => array(
					'type'                 => 'object',
					'default'              => array(),
					'properties'           => array(
						'query'    => array(
							'type'        => 'string',
							'maxLength'   => 200,
							'description' => 'Words to search for. Empty lists the newest products.',
						),
						'category' => array(
							'type'        => 'string',
							'maxLength'   => 200,
							'description' => 'A product category slug from list-product-categories.',
						),
						'limit'    => array(
							'type'    => 'integer',
							'minimum' => 1,
							'maximum' => self::MAX_LIMIT,
							'default' => 10,
						),
						'page'     => array(
							'type'    => 'integer',
							'minimum' => 1,
							'maximum' => 50,
							'default' => 1,
						),
					),
					'additionalProperties' => false,
				),
				'output_schema'       => array(
					'type'       => 'object',
					'properties' => array(
						'products' => array(
							'type'  => 'array',
							'items' => self::product_schema(),
						),
						'currency' => array( 'type' => 'string' ),
					),
				),
				'execute_callback'    => array( __CLASS__, 'search_products' ),
				'permission_callback' => array( __CLASS__, 'can_read' ),
				'meta'                => $read_meta,
			);

			$defs['vibresa/get-product'] = array(
				'public'              => true,
				'label'               => __( 'Get product', 'vibresa-chat-apps' ),
				'description'         => __( 'Returns one published, visible product with its description, gallery, attributes and price.', 'vibresa-chat-apps' ),
				'input_schema'        => array(
					'type'                 => 'object',
					'properties'           => array(
						'id' => array(
							'type'    => 'integer',
							'minimum' => 1,
						),
					),
					'required'             => array( 'id' ),
					'additionalProperties' => false,
				),
				'output_schema'       => self::product_schema(),
				'execute_callback'    => array( __CLASS__, 'get_product' ),
				'permission_callback' => array( __CLASS__, 'can_read' ),
				'meta'                => $read_meta,
			);

			$defs['vibresa/list-product-categories'] = array(
				'public'              => true,
				'label'               => __( 'List product categories', 'vibresa-chat-apps' ),
				'description'         => __( 'Lists the store\'s product categories that have products.', 'vibresa-chat-apps' ),
				'input_schema'        => array(
					'type'                 => 'object',
					'default'              => array(),
					'properties'           => array(),
					'additionalProperties' => false,
				),
				'output_schema'       => array(
					'type'       => 'object',
					'properties' => array(
						'categories' => array(
							'type'  => 'array',
							'items' => array(
								'type'       => 'object',
								'properties' => array(
									'id'     => array( 'type' => 'integer' ),
									'name'   => array( 'type' => 'string' ),
									'slug'   => array( 'type' => 'string' ),
									'parent' => array( 'type' => 'integer' ),
									'count'  => array( 'type' => 'integer' ),
									'url'    => array( 'type' => 'string' ),
								),
							),
						),
					),
				),
				'execute_callback'    => array( __CLASS__, 'list_product_categories' ),
				'permission_callback' => array( __CLASS__, 'can_read' ),
				'meta'                => $read_meta,
			);
		}

		$defs['vibresa/search-content'] = array(
			'public'              => true,
			'label'               => __( 'Search pages and posts', 'vibresa-chat-apps' ),
			'description'         => __( 'Searches the site\'s published pages and posts. Password-protected content is never returned.', 'vibresa-chat-apps' ),
			'input_schema'        => array(
				'type'                 => 'object',
				'default'              => array(),
				'properties'           => array(
					'query' => array(
						'type'      => 'string',
						'maxLength' => 200,
					),
					'type'  => array(
						'type'    => 'string',
						'enum'    => array( 'any', 'page', 'post' ),
						'default' => 'any',
					),
					'limit' => array(
						'type'    => 'integer',
						'minimum' => 1,
						'maximum' => self::MAX_LIMIT,
						'default' => 10,
					),
				),
				'additionalProperties' => false,
			),
			'output_schema'       => array(
				'type'       => 'object',
				'properties' => array(
					'items' => array(
						'type'  => 'array',
						'items' => array(
							'type'       => 'object',
							'properties' => array(
								'id'      => array( 'type' => 'integer' ),
								'type'    => array( 'type' => 'string' ),
								'title'   => array( 'type' => 'string' ),
								'excerpt' => array( 'type' => 'string' ),
								'url'     => array( 'type' => 'string' ),
								'date'    => array( 'type' => 'string' ),
							),
						),
					),
				),
			),
			'execute_callback'    => array( __CLASS__, 'search_content' ),
			'permission_callback' => array( __CLASS__, 'can_read' ),
			'meta'                => $read_meta,
		);

		$defs['vibresa/submit-contact-request'] = array(
			'public'              => false,
			'label'               => __( 'Submit contact request', 'vibresa-chat-apps' ),
			'description'         => __( 'Sends the site owner a message with the visitor\'s name and email. Only accepted from the connected Vibresa app (signed request).', 'vibresa-chat-apps' ),
			'input_schema'        => array(
				'type'                 => 'object',
				'properties'           => array(
					'name'    => array(
						'type'      => 'string',
						'minLength' => 1,
						'maxLength' => 100,
					),
					'email'   => array(
						'type'      => 'string',
						'format'    => 'email',
						'maxLength' => 200,
					),
					'message' => array(
						'type'      => 'string',
						'minLength' => 1,
						'maxLength' => 5000,
					),
				),
				'required'             => array( 'name', 'email', 'message' ),
				'additionalProperties' => false,
			),
			'output_schema'       => array(
				'type'       => 'object',
				'properties' => array(
					'received' => array( 'type' => 'boolean' ),
					'emailed'  => array( 'type' => 'boolean' ),
					'message'  => array( 'type' => 'string' ),
				),
			),
			'execute_callback'    => array( 'Vibresa_Contact', 'submit' ),
			'test_callback'       => array( 'Vibresa_Contact', 'test' ),
			'permission_callback' => array( __CLASS__, 'can_submit_contact' ),
			'meta'                => array(
				'annotations'  => array(
					'readonly'    => false,
					'destructive' => false,
					'idempotent'  => false,
				),
				// Not offered through core REST or the MCP Adapter: the only way
				// in is a signed request on /wp-json/vibresa/v1.
				'public'       => false,
				'show_in_rest' => false,
				'mcp'          => array( 'public' => false ),
			),
		);

		if ( Vibresa_Elementor_Forms::pro_active() ) {
			$defs['vibresa/submit-elementor-form'] = array(
				'public'              => false,
				'label'               => __( 'Submit an Elementor form', 'vibresa-chat-apps' ),
				'description'         => __( 'Fills in one of the site\'s Elementor Pro forms (form ids come from /info "forms"). The form\'s own required fields and field types are checked; then the submission runs through Elementor Pro\'s own actions (email, Collect Submissions, ...) or, if that is not available, is saved under Chat requests and emailed to the admin. Only accepted from the connected Vibresa app (signed request).', 'vibresa-chat-apps' ),
				'input_schema'        => array(
					'type'                 => 'object',
					'properties'           => array(
						'form_id' => array(
							'type'        => 'string',
							'pattern'     => '^[0-9]{1,20}-[A-Za-z0-9]{1,40}$',
							'description' => '"<post id>-<Elementor element id>", as listed in /info.',
						),
						'fields'  => array(
							'type'                 => 'object',
							'maxProperties'        => 100,
							'description'          => 'custom_id => value. A list of strings for checkboxes and multi-selects; true for an acceptance box.',
							'additionalProperties' => array(
								'type'      => array( 'string', 'number', 'boolean', 'array' ),
								'maxLength' => 5000,
								'maxItems'  => 100,
								'items'     => array(
									'type'      => 'string',
									'maxLength' => 1000,
								),
							),
						),
					),
					'required'             => array( 'form_id', 'fields' ),
					'additionalProperties' => false,
				),
				'output_schema'       => array(
					'type'       => 'object',
					'properties' => array(
						'received'    => array( 'type' => 'boolean' ),
						'path'        => array(
							'type' => 'string',
							'enum' => array( 'elementor-pro', 'vibresa-store' ),
						),
						'complete'    => array( 'type' => 'boolean' ),
						'emailed'     => array( 'type' => array( 'boolean', 'null' ) ),
						'actions_run' => array(
							'type'  => 'array',
							'items' => array( 'type' => 'string' ),
						),
						'reason'      => array( 'type' => 'string' ),
						'message'     => array( 'type' => 'string' ),
					),
				),
				'execute_callback'    => array( 'Vibresa_Elementor_Forms', 'submit' ),
				'test_callback'       => array( 'Vibresa_Elementor_Forms', 'test' ),
				'permission_callback' => array( __CLASS__, 'can_submit_signed' ),
				'meta'                => array(
					'annotations'  => array(
						'readonly'    => false,
						'destructive' => false,
						'idempotent'  => false,
					),
					'public'       => false,
					'show_in_rest' => false,
					'mcp'          => array( 'public' => false ),
				),
			);
		}

		/**
		 * Filters the ability definitions before registration.
		 *
		 * @param array $defs Definitions keyed by ability name.
		 */
		return apply_filters( 'vibresa_ability_definitions', $defs );
	}

	/**
	 * Permission for read abilities: anyone, while the admin has the door on.
	 * The data is what the public site already shows.
	 *
	 * @return bool|WP_Error
	 */
	public static function can_read() {
		if ( ! self::door_enabled() ) {
			return new WP_Error( 'vibresa_door_off', __( 'The site owner has not turned on ChatGPT and Claude access.', 'vibresa-chat-apps' ), array( 'status' => 403 ) );
		}
		if ( self::site_hidden_from_public() ) {
			return new WP_Error( 'vibresa_site_hidden', __( 'This site is not open to the public right now.', 'vibresa-chat-apps' ), array( 'status' => 503 ) );
		}
		return true;
	}

	/**
	 * Whether the site owner has hidden the site from visitors, so the door
	 * must not show what the public site does not. Covers Elementor's
	 * Maintenance / Coming soon mode and WooCommerce's Coming soon mode.
	 * WooCommerce option names: developer.woocommerce.com advisory on Coming
	 * Soon mode. The Elementor option name is read from Elementor's
	 * own includes/maintenance-mode.php (4.3.6); the "vibresa_site_hidden"
	 * filter lets a site add its own private-site plugin.
	 *
	 * @return bool
	 */
	public static function site_hidden_from_public() {
		$hidden = false;
		// Elementor > Tools > Maintenance Mode: '' when off, else 'maintenance' or 'coming_soon'.
		if ( '' !== (string) get_option( 'elementor_maintenance_mode_mode', '' ) ) {
			$hidden = true;
		}
		// WooCommerce Site visibility: Coming soon for the whole site (not "store pages only").
		if ( 'yes' === get_option( 'woocommerce_coming_soon', 'no' ) && 'yes' !== get_option( 'woocommerce_store_pages_only', 'no' ) ) {
			$hidden = true;
		}
		/**
		 * Filters whether the site is hidden from the public.
		 *
		 * @param bool $hidden True to close the read door.
		 */
		return (bool) apply_filters( 'vibresa_site_hidden', $hidden );
	}

	/**
	 * Whether the store is hidden from visitors (WooCommerce Coming soon,
	 * whole site or "store pages only"). Product abilities refuse then.
	 *
	 * @return bool
	 */
	public static function store_hidden_from_public() {
		$hidden = 'yes' === get_option( 'woocommerce_coming_soon', 'no' );
		/**
		 * Filters whether the store is hidden from the public.
		 *
		 * @param bool $hidden True to close the product abilities.
		 */
		return (bool) apply_filters( 'vibresa_store_hidden', $hidden );
	}

	/**
	 * The refusal for a store that is not open to visitors.
	 *
	 * @return WP_Error
	 */
	private static function store_hidden_error() {
		return new WP_Error( 'vibresa_store_hidden', __( 'This store is not open to the public right now.', 'vibresa-chat-apps' ), array( 'status' => 503 ) );
	}

	/**
	 * Whether one post may be shown: published, no password, a viewable
	 * post type, and not vetoed by the "vibresa_post_is_public" filter
	 * (where a membership or paywall plugin can say no).
	 *
	 * @param WP_Post $post Post.
	 * @return bool
	 */
	public static function post_is_public( $post ) {
		if ( ! $post instanceof WP_Post || 'publish' !== $post->post_status || '' !== $post->post_password ) {
			return false;
		}
		$ok = function_exists( 'is_post_publicly_viewable' ) ? is_post_publicly_viewable( $post ) : is_post_type_viewable( $post->post_type );
		/**
		 * Filters whether a post may be shown in ChatGPT and Claude.
		 *
		 * @param bool    $ok   Whether the post is public.
		 * @param WP_Post $post The post.
		 */
		return (bool) apply_filters( 'vibresa_post_is_public', $ok, $post );
	}

	/**
	 * Permission for the contact ability: only a request verified by
	 * Vibresa_Signature during this PHP request.
	 *
	 * @return bool|WP_Error
	 */
	public static function can_submit_contact() {
		if ( ! Vibresa_Signature::current_request_verified() ) {
			return new WP_Error( 'vibresa_unsigned', __( 'Only the connected Vibresa app can send contact requests.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
		}
		return true;
	}

	/**
	 * Permission for the Elementor form ability: the same rule, a request
	 * verified by Vibresa_Signature during this PHP request.
	 *
	 * @return bool|WP_Error
	 */
	public static function can_submit_signed() {
		if ( ! Vibresa_Signature::current_request_verified() ) {
			return new WP_Error( 'vibresa_unsigned', __( 'Only the connected Vibresa app can send forms.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
		}
		return true;
	}

	/**
	 * Product output schema.
	 *
	 * @return array
	 */
	private static function product_schema() {
		return array(
			'type'       => 'object',
			'properties' => array(
				'id'                => array( 'type' => 'integer' ),
				'name'              => array( 'type' => 'string' ),
				'url'               => array( 'type' => 'string' ),
				'price'             => array( 'type' => 'string' ),
				'regular_price'     => array( 'type' => 'string' ),
				'sale_price'        => array( 'type' => 'string' ),
				'on_sale'           => array( 'type' => 'boolean' ),
				'in_stock'          => array( 'type' => 'boolean' ),
				'image'             => array( 'type' => array( 'string', 'null' ) ),
				'short_description' => array( 'type' => 'string' ),
				'categories'        => array(
					'type'  => 'array',
					'items' => array( 'type' => 'string' ),
				),
			),
		);
	}

	/**
	 * Execute: search products.
	 *
	 * @param array $input Validated input.
	 * @return array|WP_Error
	 */
	public static function search_products( $input = array() ) {
		if ( ! self::has_woocommerce() ) {
			return new WP_Error( 'vibresa_no_store', __( 'This site has no store.', 'vibresa-chat-apps' ), array( 'status' => 404 ) );
		}
		if ( self::store_hidden_from_public() ) {
			return self::store_hidden_error();
		}
		$input = is_array( $input ) ? $input : array();
		$limit = isset( $input['limit'] ) ? min( self::MAX_LIMIT, max( 1, (int) $input['limit'] ) ) : 10;
		$page  = isset( $input['page'] ) ? max( 1, (int) $input['page'] ) : 1;

		$args = array(
			'post_type'           => 'product',
			'post_status'         => 'publish',
			'has_password'        => false,
			'posts_per_page'      => $limit,
			'paged'               => $page,
			'fields'              => 'ids',
			'no_found_rows'       => true,
			'ignore_sticky_posts' => true,
		);
		if ( ! empty( $input['query'] ) ) {
			$args['s'] = sanitize_text_field( $input['query'] );
		}
		if ( ! empty( $input['category'] ) ) {
			$args['tax_query'] = array( // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_tax_query
				array(
					'taxonomy' => 'product_cat',
					'field'    => 'slug',
					'terms'    => sanitize_title( $input['category'] ),
				),
			);
		}

		$query    = new WP_Query( $args );
		$products = array();
		foreach ( $query->posts as $id ) {
			$product = wc_get_product( $id );
			// is_visible() applies catalog visibility and "hide out of stock".
			if ( $product && $product->is_visible() && self::post_is_public( get_post( $id ) ) ) {
				$products[] = self::product_to_array( $product, false );
			}
		}

		return array(
			'products' => $products,
			'currency' => function_exists( 'get_woocommerce_currency' ) ? get_woocommerce_currency() : '',
		);
	}

	/**
	 * Execute: get one product.
	 *
	 * @param array $input Validated input.
	 * @return array|WP_Error
	 */
	public static function get_product( $input = array() ) {
		if ( ! self::has_woocommerce() ) {
			return new WP_Error( 'vibresa_no_store', __( 'This site has no store.', 'vibresa-chat-apps' ), array( 'status' => 404 ) );
		}
		if ( self::store_hidden_from_public() ) {
			return self::store_hidden_error();
		}
		$id      = isset( $input['id'] ) ? absint( $input['id'] ) : 0;
		$product = $id ? wc_get_product( $id ) : null;
		$post    = $id ? get_post( $id ) : null;

		// post_type 'product' only: a variation id would otherwise return the
		// price of a variation whose parent is a draft or private product.
		if ( ! $product || ! $post || 'product' !== $post->post_type || ! self::post_is_public( $post ) || ! $product->is_visible() ) {
			return new WP_Error( 'vibresa_not_found', __( 'Product not found.', 'vibresa-chat-apps' ), array( 'status' => 404 ) );
		}
		return self::product_to_array( $product, true );
	}

	/**
	 * Execute: list product categories.
	 *
	 * @return array|WP_Error
	 */
	public static function list_product_categories() {
		if ( ! self::has_woocommerce() ) {
			return new WP_Error( 'vibresa_no_store', __( 'This site has no store.', 'vibresa-chat-apps' ), array( 'status' => 404 ) );
		}
		if ( self::store_hidden_from_public() ) {
			return self::store_hidden_error();
		}
		$terms = get_terms(
			array(
				'taxonomy'   => 'product_cat',
				'hide_empty' => true,
				'number'     => 200,
			)
		);
		if ( is_wp_error( $terms ) ) {
			return new WP_Error( 'vibresa_terms', __( 'Categories could not be read.', 'vibresa-chat-apps' ), array( 'status' => 500 ) );
		}
		$out = array();
		foreach ( $terms as $term ) {
			$link  = get_term_link( $term );
			$out[] = array(
				'id'     => (int) $term->term_id,
				'name'   => wp_strip_all_tags( $term->name ),
				'slug'   => $term->slug,
				'parent' => (int) $term->parent,
				'count'  => (int) $term->count,
				'url'    => is_wp_error( $link ) ? '' : esc_url_raw( $link ),
			);
		}
		return array( 'categories' => $out );
	}

	/**
	 * Execute: search pages and posts.
	 *
	 * @param array $input Validated input.
	 * @return array
	 */
	public static function search_content( $input = array() ) {
		$input = is_array( $input ) ? $input : array();
		$type  = isset( $input['type'] ) && in_array( $input['type'], array( 'page', 'post' ), true ) ? $input['type'] : array( 'page', 'post' );
		$limit = isset( $input['limit'] ) ? min( self::MAX_LIMIT, max( 1, (int) $input['limit'] ) ) : 10;

		$args = array(
			'post_type'           => $type,
			'post_status'         => 'publish',
			'has_password'        => false,
			'posts_per_page'      => $limit,
			'no_found_rows'       => true,
			'ignore_sticky_posts' => true,
		);
		if ( ! empty( $input['query'] ) ) {
			$args['s'] = sanitize_text_field( $input['query'] );
		}

		$query = new WP_Query( $args );
		$items = array();
		foreach ( $query->posts as $post ) {
			if ( ! self::post_is_public( $post ) ) {
				continue;
			}
			$text    = has_excerpt( $post ) ? $post->post_excerpt : strip_shortcodes( $post->post_content );
			$items[] = array(
				'id'      => (int) $post->ID,
				'type'    => $post->post_type,
				'title'   => wp_strip_all_tags( get_the_title( $post ) ),
				'excerpt' => wp_trim_words( wp_strip_all_tags( $text ), 40, '...' ),
				'url'     => esc_url_raw( get_permalink( $post ) ),
				'date'    => (string) get_post_time( 'c', true, $post ),
			);
		}
		return array( 'items' => $items );
	}

	/**
	 * Product to a plain array. Only what the public product page shows.
	 *
	 * @param WC_Product $product Product.
	 * @param bool       $full    Include long description, gallery, attributes.
	 * @return array
	 */
	private static function product_to_array( $product, $full ) {
		$image_id = $product->get_image_id();
		$cats     = array();
		foreach ( (array) $product->get_category_ids() as $cat_id ) {
			$term = get_term( $cat_id, 'product_cat' );
			if ( $term && ! is_wp_error( $term ) ) {
				$cats[] = wp_strip_all_tags( $term->name );
			}
		}

		$out = array(
			'id'                => (int) $product->get_id(),
			'name'              => wp_strip_all_tags( $product->get_name() ),
			'url'               => esc_url_raw( $product->get_permalink() ),
			'price'             => (string) $product->get_price(),
			'regular_price'     => (string) $product->get_regular_price(),
			'sale_price'        => (string) $product->get_sale_price(),
			'on_sale'           => (bool) $product->is_on_sale(),
			'in_stock'          => (bool) $product->is_in_stock(),
			'image'             => $image_id ? wp_get_attachment_image_url( $image_id, 'woocommerce_single' ) : null,
			'short_description' => wp_trim_words( wp_strip_all_tags( strip_shortcodes( $product->get_short_description() ) ), 60, '...' ),
			'categories'        => $cats,
		);

		if ( $full ) {
			$gallery = array();
			foreach ( (array) $product->get_gallery_image_ids() as $gid ) {
				$url = wp_get_attachment_image_url( $gid, 'woocommerce_single' );
				if ( $url ) {
					$gallery[] = $url;
				}
			}
			$attributes = array();
			foreach ( $product->get_attributes() as $attribute ) {
				if ( ! is_object( $attribute ) || ! $attribute->get_visible() ) {
					continue;
				}
				$values = $attribute->is_taxonomy()
					? wc_get_product_terms( $product->get_id(), $attribute->get_name(), array( 'fields' => 'names' ) )
					: $attribute->get_options();
				$attributes[] = array(
					'name'   => wc_attribute_label( $attribute->get_name(), $product ),
					'values' => array_values( array_map( 'wp_strip_all_tags', (array) $values ) ),
				);
			}
			$out['description'] = wp_trim_words( wp_strip_all_tags( strip_shortcodes( $product->get_description() ) ), 400, '...' );
			$out['gallery']     = $gallery;
			$out['attributes']  = $attributes;
			$out['type']        = $product->get_type();
		}

		/**
		 * Filters one product before it leaves the site. A site whose public
		 * pages hide prices (catalog mode, B2B or member pricing) should
		 * remove them here, because this reads the stored price directly.
		 *
		 * @param array      $out     Product data.
		 * @param WC_Product $product Product.
		 * @param bool       $full    Whether this is the full view.
		 */
		return (array) apply_filters( 'vibresa_product_data', $out, $product, $full );
	}
}
