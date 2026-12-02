<?php
/**
 * Contact requests sent from ChatGPT and Claude.
 *
 * Stored as a private custom post type the admin can read under
 * "Chat requests", and emailed to the site's admin address.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * Contact request storage.
 */
class Vibresa_Contact {

	const POST_TYPE = 'vibresa_contact';

	/**
	 * Hooks.
	 */
	public static function init() {
		add_action( 'init', array( __CLASS__, 'register_post_type' ) );
		add_action( 'admin_init', array( __CLASS__, 'privacy_policy_text' ) );
		add_filter( 'manage_' . self::POST_TYPE . '_posts_columns', array( __CLASS__, 'columns' ) );
		add_action( 'manage_' . self::POST_TYPE . '_posts_custom_column', array( __CLASS__, 'column_value' ), 10, 2 );
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'register_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'register_eraser' ) );
	}

	/**
	 * Chat request ids sent from one email address, 50 at a time.
	 *
	 * @param string $email Email address.
	 * @param int    $page  Page, from 1.
	 * @return int[]
	 */
	private static function ids_for_email( $email, $page ) {
		$email = sanitize_email( $email );
		if ( '' === $email ) {
			return array();
		}
		$query = new WP_Query(
			array(
				'post_type'      => self::POST_TYPE,
				'post_status'    => array( 'private', 'publish', 'draft', 'pending', 'trash' ),
				'posts_per_page' => 50,
				'paged'          => max( 1, (int) $page ),
				'fields'         => 'ids',
				'no_found_rows'  => true,
				'orderby'        => 'ID',
				'order'          => 'ASC',
				'meta_query'     => array( // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query
					array(
						'key'   => '_vibresa_email',
						'value' => $email,
					),
				),
			)
		);
		return array_map( 'intval', $query->posts );
	}

	/**
	 * Tools > Export Personal Data.
	 *
	 * @param array $exporters Exporters.
	 * @return array
	 */
	public static function register_exporter( $exporters ) {
		$exporters['vibresa-chat-apps'] = array(
			'exporter_friendly_name' => __( 'Chat requests from ChatGPT and Claude', 'vibresa-chat-apps' ),
			'callback'               => array( __CLASS__, 'export_personal_data' ),
		);
		return $exporters;
	}

	/**
	 * Tools > Erase Personal Data.
	 *
	 * @param array $erasers Erasers.
	 * @return array
	 */
	public static function register_eraser( $erasers ) {
		$erasers['vibresa-chat-apps'] = array(
			'eraser_friendly_name' => __( 'Chat requests from ChatGPT and Claude', 'vibresa-chat-apps' ),
			'callback'             => array( __CLASS__, 'erase_personal_data' ),
		);
		return $erasers;
	}

	/**
	 * Exports the chat requests sent from one email address.
	 *
	 * @param string $email Email address.
	 * @param int    $page  Page.
	 * @return array
	 */
	public static function export_personal_data( $email, $page = 1 ) {
		$ids  = self::ids_for_email( $email, $page );
		$data = array();
		foreach ( $ids as $id ) {
			$post   = get_post( $id );
			$data[] = array(
				'group_id'    => 'vibresa-chat-requests',
				'group_label' => __( 'Chat requests', 'vibresa-chat-apps' ),
				'item_id'     => 'vibresa-contact-' . $id,
				'data'        => array(
					array(
						'name'  => __( 'Name', 'vibresa-chat-apps' ),
						'value' => (string) get_post_meta( $id, '_vibresa_name', true ),
					),
					array(
						'name'  => __( 'Email', 'vibresa-chat-apps' ),
						'value' => (string) get_post_meta( $id, '_vibresa_email', true ),
					),
					array(
						'name'  => __( 'Message', 'vibresa-chat-apps' ),
						'value' => $post ? (string) $post->post_content : '',
					),
					array(
						'name'  => __( 'Date', 'vibresa-chat-apps' ),
						'value' => $post ? (string) $post->post_date_gmt : '',
					),
				),
			);
		}
		return array(
			'data' => $data,
			'done' => count( $ids ) < 50,
		);
	}

	/**
	 * Deletes the chat requests sent from one email address. Always page 1:
	 * each pass removes what it found.
	 *
	 * @param string $email Email address.
	 * @param int    $page  Page (ignored).
	 * @return array
	 */
	public static function erase_personal_data( $email, $page = 1 ) {
		$ids     = self::ids_for_email( $email, 1 );
		$removed = 0;
		foreach ( $ids as $id ) {
			if ( wp_delete_post( $id, true ) ) {
				++$removed;
			}
		}
		return array(
			'items_removed'  => $removed,
			'items_retained' => false,
			'messages'       => array(),
			'done'           => count( $ids ) < 50,
		);
	}

	/**
	 * A private post type. Not public, not queryable, not in REST, not
	 * searchable. Only users who can manage_options see it, and nobody can
	 * create one from the admin screen.
	 */
	public static function register_post_type() {
		register_post_type(
			self::POST_TYPE,
			array(
				'labels'              => array(
					'name'          => __( 'Chat requests', 'vibresa-chat-apps' ),
					'singular_name' => __( 'Chat request', 'vibresa-chat-apps' ),
					'menu_name'     => __( 'Chat requests', 'vibresa-chat-apps' ),
				),
				'public'              => false,
				'publicly_queryable'  => false,
				'exclude_from_search' => true,
				'show_ui'             => true,
				'show_in_menu'        => true,
				'show_in_rest'        => false,
				'show_in_nav_menus'   => false,
				'has_archive'         => false,
				'rewrite'             => false,
				'query_var'           => false,
				'menu_icon'           => 'dashicons-format-chat',
				'supports'            => array( 'title', 'editor' ),
				'map_meta_cap'        => true,
				'capability_type'     => 'post',
				'capabilities'        => array(
					'create_posts'           => 'do_not_allow',
					'edit_posts'             => 'manage_options',
					'edit_others_posts'      => 'manage_options',
					'publish_posts'          => 'manage_options',
					'read_private_posts'     => 'manage_options',
					'delete_posts'           => 'manage_options',
					'delete_others_posts'    => 'manage_options',
					'delete_private_posts'   => 'manage_options',
					'delete_published_posts' => 'manage_options',
					'edit_private_posts'     => 'manage_options',
					'edit_published_posts'   => 'manage_options',
				),
			)
		);
	}

	/**
	 * The contact ability's own rules, with no side effects. A real submit
	 * and test mode both call this, so they refuse exactly the same input.
	 *
	 * @param array $input name, email, message (already schema-validated).
	 * @return array|WP_Error Clean name, email, message; or 400 with "fields".
	 */
	public static function validate_contact( $input ) {
		if ( '1' !== get_option( 'vibresa_contact_enabled', '0' ) ) {
			return new WP_Error( 'vibresa_contact_off', __( 'This site does not take contact requests from chat.', 'vibresa-chat-apps' ), array( 'status' => 403 ) );
		}

		$input   = is_array( $input ) ? $input : array();
		$name    = isset( $input['name'] ) && is_string( $input['name'] ) ? sanitize_text_field( $input['name'] ) : '';
		$email   = isset( $input['email'] ) && is_string( $input['email'] ) ? sanitize_email( $input['email'] ) : '';
		$message = isset( $input['message'] ) && is_string( $input['message'] ) ? sanitize_textarea_field( $input['message'] ) : '';

		$fields = array();
		if ( '' === $name ) {
			$fields['name'] = __( 'A name is needed.', 'vibresa-chat-apps' );
		}
		if ( ! is_email( $email ) ) {
			$fields['email'] = __( 'A valid email is needed.', 'vibresa-chat-apps' );
		}
		if ( '' === trim( $message ) ) {
			$fields['message'] = __( 'A message is needed.', 'vibresa-chat-apps' );
		}
		if ( $fields ) {
			return new WP_Error(
				'vibresa_contact_invalid',
				__( 'A name, a valid email and a message are needed.', 'vibresa-chat-apps' ),
				array(
					'status' => 400,
					'fields' => $fields,
				)
			);
		}

		return array(
			'name'    => $name,
			'email'   => $email,
			'message' => $message,
		);
	}

	/**
	 * Test mode for the contact ability: the same checks, nothing stored,
	 * nothing emailed, no hooks, and the visitor's limits are not counted.
	 *
	 * @param array $input name, email, message.
	 * @return array|WP_Error
	 */
	public static function test( $input ) {
		$clean = self::validate_contact( $input );
		return is_wp_error( $clean ) ? $clean : array();
	}

	/**
	 * Counts one real submission against the write limits. The caller IP is
	 * usually the Vibresa server, so it gets a roomy limit; the signed visitor
	 * key is one person in the chat; the sender email stops one address being
	 * used to flood the owner.
	 *
	 * @param string $email Sender email, or '' when the form has none.
	 * @return true|WP_Error
	 */
	public static function consume_rate_limits( $email ) {
		if ( ! Vibresa_Rate_Limit::hit( 'contact-ip', Vibresa_Rate_Limit::client_ip(), 60, HOUR_IN_SECONDS ) ) {
			return self::too_many();
		}
		$visitor = Vibresa_Signature::current_visitor();
		if ( '' !== $visitor && ! Vibresa_Rate_Limit::hit( 'contact-visitor', $visitor, 5, HOUR_IN_SECONDS ) ) {
			return self::too_many();
		}
		if ( '' !== (string) $email && ! Vibresa_Rate_Limit::hit( 'contact-email', strtolower( (string) $email ), 5, HOUR_IN_SECONDS ) ) {
			return self::too_many();
		}
		return true;
	}

	/**
	 * Stores one request as a private Chat request and emails the admin.
	 * Every value must already be sanitized by the caller.
	 *
	 * @param array $args title, content, name, email, intro, meta (keys starting "_vibresa_").
	 * @return array|WP_Error post_id, emailed.
	 */
	public static function store_request( $args ) {
		$args = wp_parse_args(
			$args,
			array(
				'title'   => '',
				'content' => '',
				'name'    => '',
				'email'   => '',
				'intro'   => '',
				'meta'    => array(),
			)
		);

		$meta = array(
			'_vibresa_name'  => (string) $args['name'],
			'_vibresa_email' => (string) $args['email'],
		);
		foreach ( (array) $args['meta'] as $key => $value ) {
			if ( is_string( $key ) && 0 === strpos( $key, '_vibresa_' ) && is_scalar( $value ) ) {
				$meta[ $key ] = (string) $value;
			}
		}

		$post_id = wp_insert_post(
			array(
				'post_type'    => self::POST_TYPE,
				'post_status'  => 'private',
				'post_title'   => (string) $args['title'],
				'post_content' => (string) $args['content'],
				'meta_input'   => $meta,
			),
			true
		);
		if ( is_wp_error( $post_id ) ) {
			return new WP_Error( 'vibresa_contact_store', __( 'The request could not be saved.', 'vibresa-chat-apps' ), array( 'status' => 500 ) );
		}

		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: %s: site name. */
		$subject = sprintf( __( '[%s] New request from ChatGPT or Claude', 'vibresa-chat-apps' ), $site );
		$who     = array();
		if ( '' !== $args['name'] ) {
			$who[] = __( 'Name', 'vibresa-chat-apps' ) . ': ' . $args['name'];
		}
		if ( '' !== $args['email'] ) {
			$who[] = __( 'Email', 'vibresa-chat-apps' ) . ': ' . $args['email'];
		}
		$body = sprintf(
			"%s\n\n%s\n\n%s\n\n%s",
			$args['intro'],
			implode( "\n", $who ),
			$args['content'],
			admin_url( 'post.php?post=' . (int) $post_id . '&action=edit' )
		);
		// Reply-To only, and only a checked address; the From header stays the site's own.
		$headers = is_email( $args['email'] ) ? array( 'Reply-To: ' . sanitize_email( $args['email'] ) ) : array();
		$sent    = wp_mail( get_option( 'admin_email' ), $subject, $body, $headers );

		return array(
			'post_id' => (int) $post_id,
			'emailed' => (bool) $sent,
		);
	}

	/**
	 * Execute: stores and emails one contact request.
	 *
	 * @param array $input name, email, message.
	 * @return array|WP_Error
	 */
	public static function submit( $input ) {
		$clean = self::validate_contact( $input );
		if ( is_wp_error( $clean ) ) {
			return $clean;
		}

		$allowed = self::consume_rate_limits( $clean['email'] );
		if ( true !== $allowed ) {
			return $allowed;
		}

		$stored = self::store_request(
			array(
				/* translators: %s: the sender's name. */
				'title'   => sprintf( __( 'Request from %s', 'vibresa-chat-apps' ), $clean['name'] ),
				'content' => $clean['message'],
				'name'    => $clean['name'],
				'email'   => $clean['email'],
				'intro'   => __( 'Someone sent you a request from inside ChatGPT or Claude.', 'vibresa-chat-apps' ),
			)
		);
		if ( is_wp_error( $stored ) ) {
			return $stored;
		}

		return array(
			'received' => true,
			'emailed'  => $stored['emailed'],
			'message'  => __( 'Thanks. The site owner got your message and will reply by email.', 'vibresa-chat-apps' ),
		);
	}

	/**
	 * Rate limit answer.
	 *
	 * @return WP_Error
	 */
	private static function too_many() {
		return new WP_Error( 'vibresa_rate_limited', __( 'Too many requests. Please try again later.', 'vibresa-chat-apps' ), array( 'status' => 429 ) );
	}

	/**
	 * List table columns.
	 *
	 * @param array $columns Columns.
	 * @return array
	 */
	public static function columns( $columns ) {
		$columns['vibresa_email'] = __( 'Email', 'vibresa-chat-apps' );
		return $columns;
	}

	/**
	 * List table column value.
	 *
	 * @param string $column  Column key.
	 * @param int    $post_id Post ID.
	 */
	public static function column_value( $column, $post_id ) {
		if ( 'vibresa_email' === $column ) {
			echo esc_html( (string) get_post_meta( $post_id, '_vibresa_email', true ) );
		}
	}

	/**
	 * Suggested text for the site's privacy policy.
	 */
	public static function privacy_policy_text() {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		wp_add_privacy_policy_content(
			'Vibresa Chat Apps',
			wp_kses_post(
				'<p>' . __( 'If you send us a contact request or fill in one of our forms from inside ChatGPT or Claude, what you enter (such as your name, email address and message) is passed to this site through Vibresa and handled like a form sent from this website: stored here and emailed to us, so we can reply.', 'vibresa-chat-apps' ) . '</p>'
				// Only on a site that lets customers sign in: a shop that never turned it on does not publish it.
				. ( class_exists( 'Vibresa_Signin' ) && Vibresa_Signin::switch_on() ? '<p>' . __( 'If you sign in to our app in ChatGPT or Claude with your account on this site, this site keeps a record of which apps you allowed, what each may see and when, and a random ID that the app knows you by instead of your account number. The app, which Vibresa hosts for us, receives only what you allowed: your name, your email address and, if you allowed it, your own orders. You can see and withdraw the apps you allowed on your profile page (or your account page), and changing your password signs every app out. You can ask us to export or erase this record.', 'vibresa-chat-apps' ) . '</p>' : '' )
			)
		);
	}
}
