<?php
/**
 * Elementor Pro forms, offered to the chat.
 *
 * Only when Elementor Pro is active. Elementor saves a page's layout as JSON
 * in the post meta "_elementor_data": a tree of elements, where a form is an
 * element with elType "widget" and widgetType "form". Its settings hold
 * form_name, form_fields (a repeater: custom_id, field_label, field_type,
 * required, field_options, ...), submit_actions and success_message.
 *
 * Discovery reads that JSON on published pages and posts that are built with
 * Elementor (_elementor_edit_mode = "builder"), and lists each form with the
 * fields a person in the chat can fill in. The list is cached and forgotten
 * whenever a post or its Elementor data changes.
 *
 * Submitting ("vibresa/submit-elementor-form", signed requests only):
 * 1. The form is read again from its post (never from the cache), the input
 *    is checked against the form's own fields (required, email, url, phone,
 *    number range, date, time, choices).
 * 2. If Elementor Pro's form classes are there, the submission goes through
 *    Elementor Pro's own pipeline: Form_Record, validation hooks, then the
 *    actions the owner set on the form (email, Collect Submissions, webhook,
 *    ...), then "elementor_pro/forms/new_record". This mirrors Elementor
 *    Pro's Ajax_Handler::ajax_send_form(), which cannot be called directly
 *    because it ends the PHP request with wp_send_json().
 * 3. Otherwise the plugin's own store is used: a private "Chat request" and
 *    an email to the admin address.
 * The answer says which path was used ("elementor-pro" or "vibresa-store").
 *
 * Step 2 and the default form fields of a form whose fields were never edited
 * have not been tested with a real copy of Elementor Pro yet. Every call is
 * guarded (class_exists / method_exists), and a missing piece before any
 * action runs falls back to step 3.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * Elementor Pro forms bridge.
 */
class Vibresa_Elementor_Forms {

	const CACHE_KEY     = 'vibresa_el_forms';
	const CACHE_VERSION = 1;
	const CACHE_TTL     = 43200; // 12 hours; also forgotten on every change.
	const MAX_FORMS     = 50;
	const MAX_FIELDS    = 60;
	const MAX_OPTIONS   = 100;
	const MAX_DEPTH     = 40;

	/**
	 * Choice field types.
	 *
	 * @var string[]
	 */
	const CHOICE_TYPES = array( 'select', 'radio', 'checkbox' );

	/**
	 * Field types that carry nothing a person types: never listed, never sent.
	 *
	 * @var string[]
	 */
	const SKIPPED_TYPES = array( 'html', 'step', 'recaptcha', 'recaptcha_v3', 'honeypot' );

	/**
	 * Field types a chat must not or cannot carry. A form that requires one
	 * of these is listed as not submittable.
	 *
	 * @var string[]
	 */
	const UNSUPPORTED_TYPES = array( 'upload', 'password' );

	/**
	 * Hooks: forget the cached list whenever content changes.
	 */
	public static function init() {
		add_action( 'save_post', array( __CLASS__, 'forget' ) );
		add_action( 'deleted_post', array( __CLASS__, 'forget' ) );
		add_action( 'added_post_meta', array( __CLASS__, 'forget_on_meta' ), 10, 3 );
		add_action( 'updated_post_meta', array( __CLASS__, 'forget_on_meta' ), 10, 3 );
		add_action( 'deleted_post_meta', array( __CLASS__, 'forget_on_meta' ), 10, 3 );
	}

	/**
	 * Whether Elementor Pro is active. Filterable ("vibresa_elementor_pro_active")
	 * so a test site can exercise discovery and the fallback store without a
	 * Pro licence.
	 *
	 * @return bool
	 */
	public static function pro_active() {
		$active = did_action( 'elementor/loaded' ) > 0 && ( defined( 'ELEMENTOR_PRO_VERSION' ) || class_exists( '\ElementorPro\Plugin' ) );
		/**
		 * Filters whether Elementor Pro counts as active for the forms bridge.
		 *
		 * @param bool $active Detected value.
		 */
		return (bool) apply_filters( 'vibresa_elementor_pro_active', $active );
	}

	/**
	 * Whether the owner turned on Elementor form submissions from the chat.
	 *
	 * @return bool
	 */
	public static function enabled() {
		return '1' === get_option( 'vibresa_elementor_forms_enabled', '0' );
	}

	/**
	 * Drops the cached form list.
	 */
	public static function forget() {
		delete_transient( self::CACHE_KEY );
	}

	/**
	 * Drops the cached form list when Elementor data changes.
	 *
	 * @param int|int[] $meta_id   Meta id(s).
	 * @param int       $object_id Post id.
	 * @param string    $meta_key  Meta key.
	 */
	public static function forget_on_meta( $meta_id, $object_id, $meta_key ) {
		if ( in_array( $meta_key, array( '_elementor_data', '_elementor_edit_mode' ), true ) ) {
			self::forget();
		}
	}

	/**
	 * The post types searched for forms.
	 *
	 * @return string[]
	 */
	public static function post_types() {
		/**
		 * Filters the post types searched for Elementor forms. Popups, headers
		 * and footers live in "elementor_library"; they are not searched unless
		 * added here, and each post must still pass Vibresa_Abilities::post_is_public().
		 *
		 * @param string[] $types Post types.
		 */
		$types = (array) apply_filters( 'vibresa_elementor_form_post_types', array( 'page', 'post' ) );
		return array_values( array_filter( array_map( 'sanitize_key', $types ) ) );
	}

	/**
	 * Forms as /info shows them: no internal settings, no hidden values.
	 *
	 * @return array[]
	 */
	public static function public_forms() {
		// Elementor Maintenance / Coming soon, WooCommerce Coming soon: the
		// forms are not on the public site, so they are not listed either.
		if ( ! self::pro_active() || Vibresa_Abilities::site_hidden_from_public() ) {
			return array();
		}
		$out = array();
		foreach ( self::discover() as $form ) {
			$out[] = self::public_view( $form );
		}
		return $out;
	}

	/**
	 * One form as the outside sees it.
	 *
	 * @param array $form Parsed form.
	 * @return array
	 */
	private static function public_view( $form ) {
		$fields = array();
		foreach ( $form['fields'] as $field ) {
			if ( ! $field['exposed'] ) {
				continue;
			}
			$item = array(
				'name'     => $field['name'],
				'label'    => $field['label'],
				'type'     => $field['type'],
				'required' => $field['required'],
			);
			if ( null !== $field['options'] ) {
				$item['options']  = $field['options'];
				$item['multiple'] = $field['multiple'];
			}
			$fields[] = $item;
		}
		return array(
			'id'          => $form['id'],
			'label'       => $form['label'],
			'post_id'     => $form['post_id'],
			'element_id'  => $form['element_id'],
			'page_url'    => $form['page_url'],
			'submittable' => $form['submittable'],
			'fields'      => $fields,
		);
	}

	/**
	 * All forms on published, public Elementor pages and posts. Cached.
	 *
	 * @return array[] Parsed forms (without the raw element).
	 */
	public static function discover() {
		$cached = get_transient( self::CACHE_KEY );
		if ( is_array( $cached ) && isset( $cached['v'], $cached['forms'] ) && self::CACHE_VERSION === $cached['v'] && is_array( $cached['forms'] ) ) {
			return $cached['forms'];
		}

		$types = self::post_types();
		$forms = array();
		if ( $types ) {
			/**
			 * Filters how many Elementor posts are read when looking for forms.
			 *
			 * @param int $limit Posts, newest change first.
			 */
			$limit = (int) apply_filters( 'vibresa_elementor_form_scan_limit', 200 );
			$query = new WP_Query(
				array(
					'post_type'              => $types,
					'post_status'            => 'publish',
					'has_password'           => false,
					'posts_per_page'         => max( 1, min( 1000, $limit ) ),
					'orderby'                => 'modified',
					'order'                  => 'DESC',
					'no_found_rows'          => true,
					'ignore_sticky_posts'    => true,
					'update_post_term_cache' => false,
					'meta_query'             => array( // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query
						array(
							'key'   => '_elementor_edit_mode',
							'value' => 'builder',
						),
					),
				)
			);
			foreach ( $query->posts as $post ) {
				if ( ! Vibresa_Abilities::post_is_public( $post ) ) {
					continue;
				}
				foreach ( self::forms_in_post( $post, false ) as $form ) {
					$forms[] = $form;
					if ( count( $forms ) >= self::MAX_FORMS ) {
						break 2;
					}
				}
			}
		}

		set_transient(
			self::CACHE_KEY,
			array(
				'v'     => self::CACHE_VERSION,
				'forms' => $forms,
			),
			self::CACHE_TTL
		);
		return $forms;
	}

	/**
	 * The forms in one post.
	 *
	 * @param WP_Post $post         Post.
	 * @param bool    $with_element Keep the raw Elementor element (for submitting).
	 * @return array[]
	 */
	private static function forms_in_post( $post, $with_element ) {
		$found = array();
		self::collect( self::elementor_data( $post->ID ), $found, 0 );
		$forms = array();
		foreach ( $found as $element ) {
			$form = self::parse_form( $element, $post );
			if ( null === $form ) {
				continue;
			}
			if ( $with_element ) {
				$form['_element'] = $element;
			}
			$forms[] = $form;
		}
		return $forms;
	}

	/**
	 * A post's Elementor element tree.
	 *
	 * @param int $post_id Post id.
	 * @return array
	 */
	private static function elementor_data( $post_id ) {
		$raw = get_post_meta( $post_id, '_elementor_data', true );
		if ( is_array( $raw ) ) {
			return $raw;
		}
		if ( ! is_string( $raw ) || '' === $raw ) {
			return array();
		}
		$data = json_decode( $raw, true );
		return is_array( $data ) ? $data : array();
	}

	/**
	 * Collects form widgets from an element tree, depth first.
	 *
	 * @param mixed $elements Elements.
	 * @param array $found    Found form elements (by reference).
	 * @param int   $depth    Current depth.
	 */
	private static function collect( $elements, &$found, $depth ) {
		if ( $depth > self::MAX_DEPTH || ! is_array( $elements ) ) {
			return;
		}
		foreach ( $elements as $element ) {
			if ( count( $found ) >= self::MAX_FORMS ) {
				return;
			}
			if ( ! is_array( $element ) ) {
				continue;
			}
			if ( isset( $element['elType'], $element['widgetType'] ) && 'widget' === $element['elType'] && 'form' === $element['widgetType'] ) {
				$found[] = $element;
				continue;
			}
			if ( ! empty( $element['elements'] ) ) {
				self::collect( $element['elements'], $found, $depth + 1 );
			}
		}
	}

	/**
	 * One form element to a plain description.
	 *
	 * @param array   $element Elementor element.
	 * @param WP_Post $post    The post it is on.
	 * @return array|null
	 */
	private static function parse_form( $element, $post ) {
		$element_id = isset( $element['id'] ) && is_scalar( $element['id'] ) ? (string) $element['id'] : '';
		if ( ! preg_match( '/^[A-Za-z0-9]{1,40}$/', $element_id ) ) {
			return null;
		}
		$settings   = isset( $element['settings'] ) && is_array( $element['settings'] ) ? $element['settings'] : array();
		$raw_fields = isset( $settings['form_fields'] ) && is_array( $settings['form_fields'] ) ? $settings['form_fields'] : self::default_fields();

		$fields      = array();
		$submittable = true;
		foreach ( array_slice( $raw_fields, 0, self::MAX_FIELDS ) as $raw ) {
			$field = self::parse_field( $raw );
			if ( null === $field ) {
				continue;
			}
			if ( $field['required'] && in_array( $field['type'], self::UNSUPPORTED_TYPES, true ) ) {
				$submittable = false;
			}
			$fields[] = $field;
		}

		$label = isset( $settings['form_name'] ) && is_scalar( $settings['form_name'] ) ? trim( wp_strip_all_tags( (string) $settings['form_name'] ) ) : '';
		if ( '' === $label ) {
			/* translators: %s: page or post title. */
			$label = sprintf( __( 'Form on %s', 'vibresa-chat-apps' ), wp_strip_all_tags( get_the_title( $post ) ) );
		}
		$link    = get_permalink( $post );
		$success = isset( $settings['success_message'] ) && is_scalar( $settings['success_message'] ) ? trim( wp_strip_all_tags( (string) $settings['success_message'] ) ) : '';

		return array(
			'id'              => (int) $post->ID . '-' . $element_id,
			'post_id'         => (int) $post->ID,
			'element_id'      => $element_id,
			'label'           => $label,
			'page_url'        => $link ? esc_url_raw( $link ) : '',
			'submittable'     => $submittable,
			'success_message' => $success,
			'fields'          => $fields,
		);
	}

	/**
	 * One form_fields repeater item to a plain field.
	 *
	 * @param mixed $raw Repeater item.
	 * @return array|null
	 */
	private static function parse_field( $raw ) {
		if ( ! is_array( $raw ) ) {
			return null;
		}
		$type = isset( $raw['field_type'] ) && is_scalar( $raw['field_type'] ) && '' !== (string) $raw['field_type'] ? sanitize_key( (string) $raw['field_type'] ) : 'text';
		$name = isset( $raw['custom_id'] ) && is_scalar( $raw['custom_id'] ) ? (string) $raw['custom_id'] : '';
		if ( '' === $name && isset( $raw['_id'] ) && is_scalar( $raw['_id'] ) ) {
			$name = (string) $raw['_id'];
		}
		if ( ! preg_match( '/^[A-Za-z0-9_-]{1,64}$/', $name ) ) {
			return null;
		}

		$label = '';
		foreach ( array( 'field_label', 'acceptance_text', 'placeholder' ) as $key ) {
			if ( '' === $label && isset( $raw[ $key ] ) && is_scalar( $raw[ $key ] ) ) {
				$label = trim( wp_strip_all_tags( (string) $raw[ $key ] ) );
			}
		}
		if ( '' === $label ) {
			$label = $name;
		}

		$options = null;
		if ( in_array( $type, self::CHOICE_TYPES, true ) ) {
			$options = self::parse_options( isset( $raw['field_options'] ) ? $raw['field_options'] : '' );
		}

		return array(
			'name'     => $name,
			'label'    => $label,
			'type'     => $type,
			'required' => self::truthy( isset( $raw['required'] ) ? $raw['required'] : '' ),
			'options'  => $options,
			'multiple' => 'checkbox' === $type || ( 'select' === $type && self::truthy( isset( $raw['allow_multiple'] ) ? $raw['allow_multiple'] : '' ) ),
			'min'      => isset( $raw['field_min'] ) && is_numeric( $raw['field_min'] ) ? (float) $raw['field_min'] : null,
			'max'      => isset( $raw['field_max'] ) && is_numeric( $raw['field_max'] ) ? (float) $raw['field_max'] : null,
			// A hidden field's value is the owner's setting (it is in the page HTML too).
			'default'  => 'hidden' === $type && isset( $raw['field_value'] ) && is_scalar( $raw['field_value'] ) ? sanitize_text_field( (string) $raw['field_value'] ) : '',
			'exposed'  => 'hidden' !== $type && ! in_array( $type, self::SKIPPED_TYPES, true ) && ! in_array( $type, self::UNSUPPORTED_TYPES, true ),
		);
	}

	/**
	 * Elementor's choice options: one per line, "Label" or "Label|value".
	 *
	 * @param mixed $raw The field_options setting.
	 * @return array[] label, value.
	 */
	private static function parse_options( $raw ) {
		if ( ! is_string( $raw ) ) {
			return array();
		}
		$out = array();
		foreach ( preg_split( '/\r\n|\r|\n/', $raw ) as $line ) {
			$line = trim( $line );
			if ( '' === $line ) {
				continue;
			}
			$label = $line;
			$value = $line;
			if ( false !== strpos( $line, '|' ) ) {
				$parts = explode( '|', $line, 2 );
				$label = trim( $parts[0] );
				$value = trim( $parts[1] );
			}
			$out[] = array(
				'label' => wp_strip_all_tags( $label ),
				'value' => $value,
			);
			if ( count( $out ) >= self::MAX_OPTIONS ) {
				break;
			}
		}
		return $out;
	}

	/**
	 * The fields of a form whose field list was never edited. Elementor saves
	 * only settings that differ from the widget's defaults, so such a form
	 * has no form_fields in its JSON. Assumed defaults, not yet tested with
	 * Elementor Pro: name (text), email (email, required), message (textarea).
	 *
	 * @return array[]
	 */
	private static function default_fields() {
		return array(
			array(
				'custom_id'   => 'name',
				'field_type'  => 'text',
				'field_label' => __( 'Name', 'vibresa-chat-apps' ),
			),
			array(
				'custom_id'   => 'email',
				'field_type'  => 'email',
				'field_label' => __( 'Email', 'vibresa-chat-apps' ),
				'required'    => 'true',
			),
			array(
				'custom_id'   => 'message',
				'field_type'  => 'textarea',
				'field_label' => __( 'Message', 'vibresa-chat-apps' ),
			),
		);
	}

	/**
	 * Elementor switchers save "true" or "yes"; booleans and "on" too.
	 *
	 * @param mixed $value Value.
	 * @return bool
	 */
	private static function truthy( $value ) {
		return true === $value || in_array( $value, array( 'true', 'yes', 'on', '1', 1 ), true );
	}

	/**
	 * Reads one form fresh from its post, never from the cache.
	 *
	 * @param mixed $form_id "<post id>-<element id>".
	 * @return array|null Parsed form with "_element".
	 */
	private static function find_form( $form_id ) {
		if ( ! is_string( $form_id ) || ! preg_match( '/^([0-9]{1,20})-([A-Za-z0-9]{1,40})$/', $form_id, $m ) ) {
			return null;
		}
		$post = get_post( (int) $m[1] );
		if ( ! $post instanceof WP_Post
			|| ! in_array( $post->post_type, self::post_types(), true )
			|| ! Vibresa_Abilities::post_is_public( $post )
			|| 'builder' !== get_post_meta( $post->ID, '_elementor_edit_mode', true ) ) {
			return null;
		}
		foreach ( self::forms_in_post( $post, true ) as $form ) {
			if ( $form['element_id'] === $m[2] ) {
				return $form;
			}
		}
		return null;
	}

	/**
	 * Refusals that apply before any input is read.
	 *
	 * @return true|WP_Error
	 */
	private static function check_available() {
		if ( ! self::pro_active() ) {
			return new WP_Error( 'vibresa_no_elementor_pro', __( 'This site has no Elementor Pro forms.', 'vibresa-chat-apps' ), array( 'status' => 404 ) );
		}
		if ( ! self::enabled() ) {
			return new WP_Error( 'vibresa_forms_off', __( 'This site does not take Elementor form submissions from chat.', 'vibresa-chat-apps' ), array( 'status' => 403 ) );
		}
		if ( Vibresa_Abilities::site_hidden_from_public() ) {
			return new WP_Error( 'vibresa_site_hidden', __( 'This site is not open to the public right now.', 'vibresa-chat-apps' ), array( 'status' => 503 ) );
		}
		return true;
	}

	/**
	 * Everything a real submit checks before it does anything. Test mode
	 * stops here, so both refuse exactly the same input.
	 *
	 * @param mixed $input form_id, fields.
	 * @return array|WP_Error form, values.
	 */
	private static function prepare( $input ) {
		$available = self::check_available();
		if ( true !== $available ) {
			return $available;
		}
		$input = is_array( $input ) ? $input : array();
		$form  = self::find_form( isset( $input['form_id'] ) ? $input['form_id'] : '' );
		if ( null === $form ) {
			return new WP_Error( 'vibresa_form_not_found', __( 'Form not found on a published page.', 'vibresa-chat-apps' ), array( 'status' => 404 ) );
		}
		if ( ! $form['submittable'] ) {
			return new WP_Error( 'vibresa_form_not_supported', __( 'This form needs a file or a password, which cannot be sent from a chat.', 'vibresa-chat-apps' ), array( 'status' => 400 ) );
		}
		$values = self::validate_values( $form, isset( $input['fields'] ) ? $input['fields'] : array() );
		if ( is_wp_error( $values ) ) {
			return $values;
		}
		return array(
			'form'   => $form,
			'values' => $values,
		);
	}

	/**
	 * Checks every field against the form's own rules.
	 *
	 * @param array $form Parsed form.
	 * @param mixed $sent custom_id => value.
	 * @return array|WP_Error Clean values, or 400 with "fields" errors.
	 */
	private static function validate_values( $form, $sent ) {
		$sent   = is_array( $sent ) ? $sent : array();
		$errors = array();
		$clean  = array();
		$known  = array();
		foreach ( $form['fields'] as $field ) {
			if ( $field['exposed'] ) {
				$known[] = $field['name'];
			}
		}
		foreach ( array_keys( $sent ) as $key ) {
			if ( ! in_array( (string) $key, $known, true ) ) {
				$errors[ self::safe_key( $key ) ] = __( 'This form has no such field.', 'vibresa-chat-apps' );
			}
		}
		foreach ( $form['fields'] as $field ) {
			if ( ! $field['exposed'] ) {
				continue;
			}
			$value  = array_key_exists( $field['name'], $sent ) ? $sent[ $field['name'] ] : null;
			$result = self::clean_value( $field, $value );
			if ( is_wp_error( $result ) ) {
				$errors[ $field['name'] ] = $result->get_error_message();
				continue;
			}
			$clean[ $field['name'] ] = $result;
		}
		if ( $errors ) {
			return new WP_Error(
				'vibresa_invalid_input',
				__( 'Some fields are not valid.', 'vibresa-chat-apps' ),
				array(
					'status' => 400,
					'fields' => $errors,
				)
			);
		}
		return $clean;
	}

	/**
	 * A field name safe to echo back in an error.
	 *
	 * @param mixed $key Key from the input.
	 * @return string
	 */
	private static function safe_key( $key ) {
		$key = substr( preg_replace( '/[^A-Za-z0-9_-]/', '', (string) $key ), 0, 64 );
		return '' === $key ? '_' : $key;
	}

	/**
	 * Characters in a string.
	 *
	 * @param string $text Text.
	 * @return int
	 */
	private static function length( $text ) {
		return function_exists( 'mb_strlen' ) ? mb_strlen( $text, 'UTF-8' ) : strlen( $text );
	}

	/**
	 * Whether a value is one of a choice field's options.
	 *
	 * @param array  $field Field.
	 * @param string $value Value.
	 * @return bool
	 */
	private static function is_option( $field, $value ) {
		if ( empty( $field['options'] ) ) {
			return true;
		}
		foreach ( $field['options'] as $option ) {
			if ( (string) $option['value'] === $value ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * One field's value, checked and cleaned.
	 *
	 * @param array $field Field.
	 * @param mixed $value Sent value (null when absent).
	 * @return string|string[]|WP_Error
	 */
	private static function clean_value( $field, $value ) {
		$type  = $field['type'];
		$empty = null === $value || '' === $value || false === $value || ( is_array( $value ) && array() === $value );
		if ( $empty ) {
			if ( $field['required'] ) {
				return new WP_Error( 'required', __( 'This field is required.', 'vibresa-chat-apps' ) );
			}
			return $field['multiple'] ? array() : '';
		}

		if ( $field['multiple'] ) {
			$list = is_array( $value ) ? $value : array( $value );
			$out  = array();
			foreach ( $list as $item ) {
				if ( ! is_string( $item ) && ! is_int( $item ) && ! is_float( $item ) ) {
					return new WP_Error( 'choice', __( 'Each choice must be text.', 'vibresa-chat-apps' ) );
				}
				$item = (string) $item;
				if ( ! self::is_option( $field, $item ) ) {
					return new WP_Error( 'choice', __( 'Not one of the choices.', 'vibresa-chat-apps' ) );
				}
				$out[] = sanitize_text_field( $item );
			}
			return array_values( array_unique( $out ) );
		}

		if ( is_array( $value ) || ! is_scalar( $value ) ) {
			return new WP_Error( 'single', __( 'Expected one value.', 'vibresa-chat-apps' ) );
		}

		if ( 'acceptance' === $type ) {
			if ( self::truthy( $value ) ) {
				return 'on';
			}
			return $field['required'] ? new WP_Error( 'acceptance', __( 'This must be accepted.', 'vibresa-chat-apps' ) ) : '';
		}

		if ( is_bool( $value ) ) {
			return new WP_Error( 'text', __( 'Expected text.', 'vibresa-chat-apps' ) );
		}
		$value = trim( (string) $value );

		switch ( $type ) {
			case 'email':
				$email = sanitize_email( $value );
				if ( self::length( $value ) > 200 || ! is_email( $email ) ) {
					return new WP_Error( 'email', __( 'Not a valid email address.', 'vibresa-chat-apps' ) );
				}
				return $email;

			case 'url':
				$url = esc_url_raw( $value, array( 'http', 'https' ) );
				if ( '' === $url || self::length( $url ) > 2000 || false === filter_var( $url, FILTER_VALIDATE_URL ) ) {
					return new WP_Error( 'url', __( 'Not a valid web address.', 'vibresa-chat-apps' ) );
				}
				return $url;

			case 'tel':
				if ( ! preg_match( '/^[0-9()#&+*=. -]{1,50}$/', $value ) ) {
					return new WP_Error( 'tel', __( 'Not a valid phone number.', 'vibresa-chat-apps' ) );
				}
				return $value;

			case 'number':
				if ( ! is_numeric( $value ) || self::length( $value ) > 50 ) {
					return new WP_Error( 'number', __( 'Not a number.', 'vibresa-chat-apps' ) );
				}
				if ( null !== $field['min'] && (float) $value < $field['min'] ) {
					return new WP_Error( 'number', __( 'Too small.', 'vibresa-chat-apps' ) );
				}
				if ( null !== $field['max'] && (float) $value > $field['max'] ) {
					return new WP_Error( 'number', __( 'Too large.', 'vibresa-chat-apps' ) );
				}
				return $value;

			case 'date':
				if ( ! preg_match( '/^([0-9]{4})-([0-9]{2})-([0-9]{2})$/', $value, $d ) || ! checkdate( (int) $d[2], (int) $d[3], (int) $d[1] ) ) {
					return new WP_Error( 'date', __( 'Use the form YYYY-MM-DD.', 'vibresa-chat-apps' ) );
				}
				return $value;

			case 'time':
				if ( ! preg_match( '/^([01][0-9]|2[0-3]):[0-5][0-9]$/', $value ) ) {
					return new WP_Error( 'time', __( 'Use the form HH:MM.', 'vibresa-chat-apps' ) );
				}
				return $value;

			case 'select':
			case 'radio':
				if ( ! self::is_option( $field, $value ) ) {
					return new WP_Error( 'choice', __( 'Not one of the choices.', 'vibresa-chat-apps' ) );
				}
				return sanitize_text_field( $value );

			case 'textarea':
				$text = sanitize_textarea_field( $value );
				if ( self::length( $text ) > 5000 ) {
					return new WP_Error( 'length', __( 'Too long (5000 characters at most).', 'vibresa-chat-apps' ) );
				}
				if ( $field['required'] && '' === trim( $text ) ) {
					return new WP_Error( 'required', __( 'This field is required.', 'vibresa-chat-apps' ) );
				}
				return $text;

			default:
				// text and any field type added by another plugin: plain text.
				$text = sanitize_text_field( $value );
				if ( self::length( $text ) > 1000 ) {
					return new WP_Error( 'length', __( 'Too long (1000 characters at most).', 'vibresa-chat-apps' ) );
				}
				if ( $field['required'] && '' === $text ) {
					return new WP_Error( 'required', __( 'This field is required.', 'vibresa-chat-apps' ) );
				}
				return $text;
		}
	}

	/**
	 * The first email the person gave, for Reply-To and the rate limit.
	 *
	 * @param array $form   Form.
	 * @param array $values Clean values.
	 * @return string
	 */
	private static function first_email( $form, $values ) {
		foreach ( $form['fields'] as $field ) {
			if ( 'email' === $field['type'] && ! empty( $values[ $field['name'] ] ) && is_string( $values[ $field['name'] ] ) ) {
				return $values[ $field['name'] ];
			}
		}
		return '';
	}

	/**
	 * Whether Elementor Pro's form classes are loaded.
	 *
	 * @return bool
	 */
	private static function pipeline_available() {
		return class_exists( '\Elementor\Plugin' )
			&& class_exists( '\ElementorPro\Modules\Forms\Module' )
			&& class_exists( '\ElementorPro\Modules\Forms\Classes\Form_Record' )
			&& class_exists( '\ElementorPro\Modules\Forms\Classes\Ajax_Handler' );
	}

	/**
	 * Whether this form would go through Elementor Pro's pipeline.
	 *
	 * @param array $form Form.
	 * @return bool
	 */
	private static function pipeline_wanted( $form ) {
		if ( ! self::pipeline_available() ) {
			return false;
		}
		/**
		 * Filters whether a chat submission runs through Elementor Pro's own
		 * form pipeline (its actions: email, Collect Submissions, webhooks).
		 * False sends it to the plugin's own Chat requests store instead.
		 *
		 * @param bool  $use  Default true.
		 * @param array $form The form (public view).
		 */
		return (bool) apply_filters( 'vibresa_elementor_use_pro_pipeline', true, self::public_view( $form ) );
	}

	/**
	 * Test mode: the same checks as submit(), no rate limit, no side effects.
	 *
	 * @param array $input form_id, fields.
	 * @return array|WP_Error
	 */
	public static function test( $input ) {
		$prepared = self::prepare( $input );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		return array(
			'form_id'   => $prepared['form']['id'],
			'would_use' => self::pipeline_wanted( $prepared['form'] ) ? 'elementor-pro' : 'vibresa-store',
		);
	}

	/**
	 * Execute: submit one Elementor form.
	 *
	 * @param array $input form_id, fields.
	 * @return array|WP_Error
	 */
	public static function submit( $input ) {
		$prepared = self::prepare( $input );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		$form   = $prepared['form'];
		$values = $prepared['values'];

		$allowed = Vibresa_Contact::consume_rate_limits( self::first_email( $form, $values ) );
		if ( true !== $allowed ) {
			return $allowed;
		}

		$reason = self::pipeline_available() ? 'filter' : 'elementor_pro_classes_missing';
		if ( self::pipeline_wanted( $form ) ) {
			$result = self::submit_through_elementor_pro( $form, $values );
			if ( ! is_wp_error( $result ) || 'vibresa_pipeline_unavailable' !== $result->get_error_code() ) {
				return $result;
			}
			// Nothing has run yet (no action, no email): safe to use the store.
			$reason = 'elementor_pro_pipeline_unavailable';
		}
		return self::submit_to_store( $form, $values, $reason );
	}

	/**
	 * The fallback: a private Chat request plus an email to the admin.
	 *
	 * @param array  $form   Form.
	 * @param array  $values Clean values.
	 * @param string $reason Why Elementor Pro's pipeline was not used.
	 * @return array|WP_Error
	 */
	private static function submit_to_store( $form, $values, $reason ) {
		$lines = array();
		$name  = '';
		foreach ( $form['fields'] as $field ) {
			if ( ! $field['exposed'] ) {
				continue;
			}
			$value = isset( $values[ $field['name'] ] ) ? $values[ $field['name'] ] : '';
			if ( is_array( $value ) ) {
				$value = implode( ', ', $value );
			}
			if ( '' === $value ) {
				continue;
			}
			$lines[] = $field['label'] . ': ' . $value;
			if ( '' === $name && 'text' === $field['type'] && preg_match( '/name/i', $field['name'] . ' ' . $field['label'] ) ) {
				$name = $value;
			}
		}
		$email = self::first_email( $form, $values );
		$who   = '' !== $name ? $name : ( '' !== $email ? $email : __( 'a visitor', 'vibresa-chat-apps' ) );

		$stored = Vibresa_Contact::store_request(
			array(
				/* translators: 1: form name, 2: the sender's name or email. */
				'title'   => sprintf( __( '%1$s from %2$s', 'vibresa-chat-apps' ), $form['label'], $who ),
				'content' => implode( "\n", $lines ),
				'name'    => $name,
				'email'   => $email,
				/* translators: %s: form name. */
				'intro'   => sprintf( __( 'Someone filled in your form "%s" from inside ChatGPT or Claude.', 'vibresa-chat-apps' ), $form['label'] ),
				'meta'    => array( '_vibresa_form' => $form['id'] ),
			)
		);
		if ( is_wp_error( $stored ) ) {
			return $stored;
		}

		return array(
			'received'    => true,
			'path'        => 'vibresa-store',
			'complete'    => true,
			'emailed'     => $stored['emailed'],
			'actions_run' => array(),
			'reason'      => $reason,
			'message'     => '' !== $form['success_message'] ? $form['success_message'] : __( 'Thanks. The site owner got your form and will get back to you.', 'vibresa-chat-apps' ),
		);
	}

	/**
	 * "Elementor Pro's pipeline could not start; nothing ran."
	 *
	 * @param string $why Short reason for the debug log.
	 * @return WP_Error
	 */
	private static function pipeline_unavailable( $why ) {
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
			error_log( '[vibresa] Elementor Pro form pipeline not used: ' . $why ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		}
		return new WP_Error( 'vibresa_pipeline_unavailable', 'unavailable' );
	}

	/**
	 * An Elementor Pro form action by name (email, save-to-database,
	 * webhook, ...), from either registry Elementor Pro has used.
	 *
	 * @param object $module Elementor Pro forms module.
	 * @param string $name   Action name.
	 * @return object|null
	 */
	private static function form_action( $module, $name ) {
		$action = null;
		$public = get_object_vars( $module );
		if ( isset( $public['actions_registrar'] ) && is_object( $public['actions_registrar'] ) && method_exists( $public['actions_registrar'], 'get' ) ) {
			$action = $public['actions_registrar']->get( $name );
		} elseif ( method_exists( $module, 'get_form_actions' ) ) {
			$action = $module->get_form_actions( $name );
		}
		return ( is_object( $action ) && method_exists( $action, 'run' ) ) ? $action : null;
	}

	/**
	 * Field errors Elementor Pro collected, as field => message.
	 *
	 * @param object $handler Ajax_Handler.
	 * @param object $record  Form_Record.
	 * @return array
	 */
	private static function pipeline_errors( $handler, $record ) {
		$out  = array();
		$sets = array();
		$vars = get_object_vars( $handler );
		if ( isset( $vars['errors'] ) && is_array( $vars['errors'] ) ) {
			$sets[] = $vars['errors'];
		}
		if ( method_exists( $record, 'get' ) ) {
			$errors = $record->get( 'errors' );
			if ( is_array( $errors ) ) {
				$sets[] = $errors;
			}
		}
		foreach ( $sets as $set ) {
			foreach ( $set as $key => $message ) {
				$out[ self::safe_key( $key ) ] = is_scalar( $message ) ? wp_strip_all_tags( (string) $message ) : __( 'Not accepted.', 'vibresa-chat-apps' );
			}
		}
		return $out;
	}

	/**
	 * Runs Elementor Pro's own form pipeline, as Ajax_Handler::ajax_send_form()
	 * does for a browser, without its final wp_send_json().
	 *
	 * Stage "build" and "validate" have no side effects: a failure there
	 * returns vibresa_pipeline_unavailable and the caller uses the store.
	 * Once actions start, a failure is reported as such and never retried
	 * through the store (the owner may already have had the email).
	 *
	 * Captcha and honeypot fields are taken out of the form for this call:
	 * a chat cannot solve a captcha, and the signed request plus the rate
	 * limits stand in for it.
	 *
	 * @param array $form   Form with "_element".
	 * @param array $values Clean values.
	 * @return array|WP_Error
	 */
	private static function submit_through_elementor_pro( $form, $values ) {
		$sent = array();
		foreach ( $form['fields'] as $field ) {
			if ( 'hidden' === $field['type'] ) {
				$sent[ $field['name'] ] = $field['default'];
			} elseif ( $field['exposed'] && isset( $values[ $field['name'] ] ) ) {
				$sent[ $field['name'] ] = $values[ $field['name'] ];
			}
		}

		// Stage: build.
		try {
			$element   = $form['_element'];
			$elementor = \Elementor\Plugin::instance();
			if ( ! isset( $elementor->elements_manager ) || ! method_exists( $elementor->elements_manager, 'create_element_instance' ) ) {
				return self::pipeline_unavailable( 'no elements_manager' );
			}
			$widget = $elementor->elements_manager->create_element_instance( $element );
			if ( ! is_object( $widget ) || ! method_exists( $widget, 'get_settings_for_display' ) ) {
				return self::pipeline_unavailable( 'no form widget' );
			}
			$settings = $widget->get_settings_for_display();
			if ( ! is_array( $settings ) || empty( $settings['form_fields'] ) || ! is_array( $settings['form_fields'] ) ) {
				return self::pipeline_unavailable( 'no form_fields' );
			}
			$kept = array();
			foreach ( $settings['form_fields'] as $item ) {
				$type = is_array( $item ) && isset( $item['field_type'] ) ? (string) $item['field_type'] : 'text';
				if ( in_array( $type, array( 'recaptcha', 'recaptcha_v3', 'honeypot', 'upload', 'password' ), true ) ) {
					continue;
				}
				$kept[] = $item;
			}
			$settings['form_fields']  = $kept;
			$settings['id']           = $form['element_id'];
			$settings['form_post_id'] = $form['post_id'];
			$element['settings']      = $settings;

			$module = \ElementorPro\Modules\Forms\Module::instance();
			if ( ! is_object( $module ) ) {
				return self::pipeline_unavailable( 'no forms module' );
			}
			$handler = new \ElementorPro\Modules\Forms\Classes\Ajax_Handler();
		} catch ( \Throwable $e ) {
			return self::pipeline_unavailable( 'build: ' . get_class( $e ) );
		}

		// Elementor Pro's record and actions read the browser's POST fields
		// (referrer, queried_id, ...). Give them the same fields for this call
		// only. This request is HMAC-signed (no nonce applies), and the original
		// $_POST is put back in "finally".
		$saved_post = $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$_POST      = array( // phpcs:ignore WordPress.Security.NonceVerification.Missing
			'post_id'       => (string) $form['post_id'],
			'form_id'       => $form['element_id'],
			'queried_id'    => (string) $form['post_id'],
			'referrer'      => $form['page_url'],
			'referer_title' => wp_strip_all_tags( get_the_title( $form['post_id'] ) ),
			'form_fields'   => $sent,
		);

		$stage  = 'validate';
		$ran    = array();
		$failed = array();
		try {
			$record = new \ElementorPro\Modules\Forms\Classes\Form_Record( $sent, $element );
			if ( ! method_exists( $record, 'validate' ) ) {
				return self::pipeline_unavailable( 'no Form_Record::validate' );
			}
			$valid = (bool) $record->validate( $handler );
			if ( $valid && method_exists( $record, 'process_fields' ) ) {
				$record->process_fields( $handler );
			}
			if ( $valid ) {
				// Elementor Pro's own hook name.
				do_action( 'elementor_pro/forms/validation', $record, $handler ); // phpcs:ignore WordPress.NamingConventions.ValidHookName.UseUnderscores, WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Elementor Pro's own hook, fired as Elementor fires it.
			}
			$errors = self::pipeline_errors( $handler, $record );
			if ( ! $valid || $errors ) {
				return new WP_Error(
					'vibresa_invalid_input',
					__( 'The form did not accept some fields.', 'vibresa-chat-apps' ),
					array(
						'status' => 400,
						'fields' => $errors,
						'path'   => 'elementor-pro',
					)
				);
			}

			$stage = 'actions';
			do_action( 'elementor_pro/forms/process', $record, $handler ); // phpcs:ignore WordPress.NamingConventions.ValidHookName.UseUnderscores, WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Elementor Pro's own hook, fired as Elementor fires it.
			$actions = isset( $settings['submit_actions'] ) ? (array) $settings['submit_actions'] : array();
			foreach ( $actions as $action_name ) {
				if ( ! is_string( $action_name ) ) {
					continue;
				}
				$action = self::form_action( $module, $action_name );
				if ( null === $action ) {
					continue;
				}
				try {
					$action->run( $record, $handler );
					$ran[] = $action_name;
				} catch ( \Throwable $e ) {
					$failed[] = $action_name;
				}
			}
			do_action( 'elementor_pro/forms/new_record', $record, $handler ); // phpcs:ignore WordPress.NamingConventions.ValidHookName.UseUnderscores, WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Elementor Pro's own hook, fired as Elementor fires it.
		} catch ( \Throwable $e ) {
			if ( 'validate' === $stage ) {
				return self::pipeline_unavailable( 'validate: ' . get_class( $e ) );
			}
			if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
				error_log( '[vibresa] Elementor Pro form pipeline failed during actions: ' . get_class( $e ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			}
			return new WP_Error(
				'vibresa_elementor_failed',
				__( 'The form was handed to Elementor but did not finish. The site owner may have received part of it.', 'vibresa-chat-apps' ),
				array(
					'status' => 502,
					'path'   => 'elementor-pro',
				)
			);
		} finally {
			$_POST = $saved_post; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		}

		$vars     = get_object_vars( $handler );
		$ok_flag  = ! isset( $vars['is_success'] ) || false !== $vars['is_success'];
		$no_error = ! isset( $vars['messages']['error'] ) || empty( $vars['messages']['error'] );
		$complete = $ok_flag && $no_error && empty( $failed );

		$emailed = null;
		if ( in_array( 'email', $ran, true ) && $complete ) {
			$emailed = true;
		} elseif ( in_array( 'email', $failed, true ) ) {
			$emailed = false;
		}

		if ( $complete ) {
			$message = '' !== $form['success_message'] ? $form['success_message'] : __( 'Thanks. The site owner got your form and will get back to you.', 'vibresa-chat-apps' );
		} else {
			$message = __( 'The form was sent, but one of the steps the site runs after a form did not finish.', 'vibresa-chat-apps' );
		}

		return array(
			'received'    => true,
			'path'        => 'elementor-pro',
			'complete'    => $complete,
			'emailed'     => $emailed,
			'actions_run' => $ran,
			'message'     => $message,
		);
	}
}
