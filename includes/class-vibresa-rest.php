<?php
/**
 * The Vibresa door: /wp-json/vibresa/v1
 *
 *   GET  /vibresa/v1/info                      Version, connected, site, abilities, forms (public).
 *   GET  /vibresa/v1/abilities                 What this site offers (public).
 *   GET  /vibresa/v1/run/<ability>?input=<json> Run a read ability (public, rate limited).
 *   POST /vibresa/v1/run/<ability>             Same, JSON body is the input. The write
 *                                              ability needs a signed request
 *                                              (class-vibresa-signature.php).
 *                                              With "X-Vibresa-Test: 1" a signed
 *                                              write is checked and not run.
 *                                              The "my-" abilities need a customer's
 *                                              access token (class-vibresa-signin.php,
 *                                              class-vibresa-customer.php).
 *
 * Why not core's /wp-abilities/v1: that door requires a logged-in user
 * (https://developer.wordpress.org/apis/abilities-api/rest-api-endpoints/),
 * and Vibresa calls on behalf of anonymous visitors in ChatGPT and Claude.
 * This door runs the same registered WP_Ability objects, so validation and
 * permission checks are core's.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * REST routes.
 */
class Vibresa_Rest {

	const NS = 'vibresa/v1';

	/**
	 * Read calls allowed per IP per minute. The Vibresa server is one IP for
	 * many visitors, so this is roomy; filter "vibresa_read_rate_limit" to change.
	 */
	const READ_LIMIT = 120;

	/**
	 * Signed test-mode calls allowed per site per hour (all callers together).
	 * Filter "vibresa_test_rate_limit" to change.
	 */
	const TEST_LIMIT = 30;

	/**
	 * Hooks.
	 */
	public static function init() {
		add_action( 'rest_api_init', array( __CLASS__, 'register_routes' ) );
	}

	/**
	 * Routes.
	 */
	public static function register_routes() {
		register_rest_route(
			self::NS,
			'/info',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( __CLASS__, 'info' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			self::NS,
			'/abilities',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( __CLASS__, 'list_abilities' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			self::NS,
			'/run/(?P<ability>[a-z0-9-]+)',
			array(
				'methods'             => array( 'GET', 'POST' ),
				'callback'            => array( __CLASS__, 'run' ),
				'permission_callback' => array( __CLASS__, 'run_permission' ),
				'args'                => array(
					'ability' => array(
						'type'     => 'string',
						'pattern'  => '^[a-z0-9-]+$',
						'required' => true,
					),
				),
			)
		);
	}

	/**
	 * The public description of every ability (no secrets): what /abilities
	 * and /info list while the door is on.
	 *
	 * @return array[]
	 */
	private static function ability_list() {
		$out = array();
		foreach ( Vibresa_Abilities::definitions() as $name => $def ) {
			$out[] = array(
				'name'               => $name,
				'label'              => $def['label'],
				'description'        => $def['description'],
				'readonly'           => ! empty( $def['meta']['annotations']['readonly'] ),
				'requires_signature' => empty( $def['public'] ),
				'test_mode'          => empty( $def['public'] ) && ! empty( $def['test_callback'] ),
				'input_schema'       => isset( $def['input_schema'] ) ? $def['input_schema'] : null,
				'output_schema'      => isset( $def['output_schema'] ) ? $def['output_schema'] : null,
				'run'                => rest_url( self::NS . '/run/' . substr( $name, strlen( 'vibresa/' ) ) ),
			);
		}
		return $out;
	}

	/**
	 * What a signed-in customer can ask for: listed (under its own key,
	 * "customer_abilities") only while customer sign-in is on. Kept apart
	 * from the abilities above because neither "anyone" nor "the app's
	 * signature" opens these: only that customer's access token does.
	 *
	 * @return array[]
	 */
	private static function customer_list() {
		$out = array();
		foreach ( Vibresa_Customer::definitions() as $name => $def ) {
			$out[] = array(
				'name'               => $name,
				'label'              => $def['label'],
				'description'        => $def['description'],
				'readonly'           => true,
				'requires_signature' => false,
				'requires_sign_in'   => true,
				'scope'              => $def['scope'],
				'test_mode'          => false,
				'input_schema'       => $def['input_schema'],
				'output_schema'      => $def['output_schema'],
				'run'                => rest_url( self::NS . '/run/' . substr( $name, strlen( 'vibresa/' ) ) ),
			);
		}
		return $out;
	}

	/**
	 * GET /info: what the platform needs to wire this site, no secrets.
	 *
	 * Always: connected, site, door_enabled. Abilities only
	 * while the read door is on (as /abilities). Forms while the door or the
	 * Elementor forms switch is on, and only with Elementor Pro; they are the
	 * forms already on the site's published pages.
	 *
	 * No plugin version (0.7.1): an unsigned answer does not tell anyone
	 * which version to look up flaws for. Vibresa learns it from the one
	 * answer only the claim holder gets (Vibresa_Claim::rest_exchange).
	 *
	 * @return WP_REST_Response
	 */
	public static function info() {
		$door     = Vibresa_Abilities::door_enabled();
		$pro      = Vibresa_Elementor_Forms::pro_active();
		$forms_on = $pro && Vibresa_Elementor_Forms::enabled();

		$signin   = Vibresa_Signin::enabled();
		$body     = array(
			'connected'               => '' !== Vibresa_Signature::secret(),
			'site'                    => esc_url_raw( home_url( '/' ) ),
			'door_enabled'            => $door,
			'contact_enabled'         => '1' === get_option( 'vibresa_contact_enabled', '0' ),
			'elementor_forms_enabled' => $forms_on,
			'signin_enabled'          => $signin,
			'abilities'               => $door ? self::ability_list() : array(),
			'customer_abilities'      => self::customer_list(),
			'forms'                   => ( $door || $forms_on ) ? Vibresa_Elementor_Forms::public_forms() : array(),
		);
		if ( $signin ) {
			// Where an app finds this site's sign-in (public addresses, no secrets).
			$body['signin'] = array(
				'issuer'                 => Vibresa_Signin::issuer(),
				'resource'               => Vibresa_Signin::resource(),
				'authorization_endpoint' => Vibresa_Signin::authorization_endpoint(),
				'scopes'                 => Vibresa_Signin::scopes(),
			);
		}
		$response = new WP_REST_Response( $body, 200 );
		$response->header( 'Cache-Control', 'no-store' );
		$response->header( 'X-Robots-Tag', 'noindex' );
		return $response;
	}

	/**
	 * GET /abilities.
	 *
	 * @return WP_REST_Response
	 */
	public static function list_abilities() {
		$door = Vibresa_Abilities::door_enabled();
		$out  = $door ? self::ability_list() : array();
		$mine = self::customer_list();

		// Door off: say only that the plugin is here and closed. The rest
		// (connected, store, Elementor) is shown once the owner opts in.
		if ( ! $door ) {
			$response = new WP_REST_Response(
				array(
					'door_enabled'       => false,
					'abilities'          => array(),
					'customer_abilities' => $mine,
				),
				200
			);
			$response->header( 'X-Robots-Tag', 'noindex' );
			return $response;
		}

		$response = new WP_REST_Response(
			array(
				'site'                    => array(
					'name' => wp_strip_all_tags( get_bloginfo( 'name' ) ),
					'url'  => esc_url_raw( home_url( '/' ) ),
				),
				'door_enabled'            => $door,
				'contact_enabled'         => '1' === get_option( 'vibresa_contact_enabled', '0' ),
				'connected'               => '' !== Vibresa_Signature::secret(),
				'has_store'               => Vibresa_Abilities::has_woocommerce(),
				'has_elementor'           => did_action( 'elementor/loaded' ) > 0,
				'has_elementor_pro_forms' => Vibresa_Elementor_Forms::pro_active(),
				'abilities_api'           => function_exists( 'wp_get_ability' ),
				'abilities'               => $out,
				'customer_abilities'      => $mine,
			),
			200
		);
		$response->header( 'X-Robots-Tag', 'noindex' );
		return $response;
	}

	/**
	 * Route-level permission. Unknown names are 404. The write ability needs
	 * a valid signature; read abilities are open here and their own
	 * permission_callback checks that the door is on.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return true|WP_Error
	 */
	public static function run_permission( WP_REST_Request $request ) {
		$def = self::definition( $request );
		if ( null === $def ) {
			return new WP_Error( 'vibresa_unknown_ability', __( 'Unknown ability.', 'vibresa-chat-apps' ), array( 'status' => 404 ) );
		}
		if ( ! empty( $def['customer'] ) ) {
			// A customer's own data: only that customer's access token opens it.
			// The app's signature is not looked at here, so it cannot stand in for one.
			return Vibresa_Signin::check_bearer( $request, (string) $def['scope'] );
		}
		if ( empty( $def['public'] ) ) {
			if ( 'POST' !== $request->get_method() ) {
				return new WP_Error( 'vibresa_method', __( 'Use POST.', 'vibresa-chat-apps' ), array( 'status' => 405 ) );
			}
			return Vibresa_Signature::verify( $request );
		}
		return true;
	}

	/**
	 * GET|POST /run/<ability>.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function run( WP_REST_Request $request ) {
		$name = 'vibresa/' . $request['ability'];
		$def  = self::definition( $request );
		if ( null === $def ) {
			return new WP_Error( 'vibresa_unknown_ability', __( 'Unknown ability.', 'vibresa-chat-apps' ), array( 'status' => 404 ) );
		}

		try {
			return self::run_ability( $request, $name, $def );
		} finally {
			// The signed-request flag, and the verified customer, are good for this one call only.
			Vibresa_Signature::reset();
			Vibresa_Signin::reset_bearer();
		}
	}

	/**
	 * The body of run(), so run() can always reset the signature flag.
	 *
	 * @param WP_REST_Request $request Request.
	 * @param string          $name    Ability name.
	 * @param array           $def     Definition.
	 * @return WP_REST_Response|WP_Error
	 */
	private static function run_ability( WP_REST_Request $request, $name, $def ) {
		if ( ! empty( $def['customer'] ) ) {
			return self::run_customer( $request, $def );
		}

		// A verified signed write that asked for test mode never reaches execute.
		if ( empty( $def['public'] ) && Vibresa_Signature::current_request_is_test() ) {
			return self::run_test( $request, $name, $def );
		}

		if ( ! empty( $def['public'] ) ) {
			// Door off: refuse before the rate limiter writes anything, so an
			// unconnected site stores nothing for anonymous callers.
			$readable = Vibresa_Abilities::can_read();
			if ( true !== $readable ) {
				return $readable;
			}
			$limit = (int) apply_filters( 'vibresa_read_rate_limit', self::READ_LIMIT );
			if ( ! Vibresa_Rate_Limit::hit( 'read', Vibresa_Rate_Limit::client_ip(), max( 1, $limit ), MINUTE_IN_SECONDS ) ) {
				return new WP_Error( 'vibresa_rate_limited', __( 'Too many requests. Please try again later.', 'vibresa-chat-apps' ), array( 'status' => 429 ) );
			}
		}

		$input = self::input_from( $request );
		if ( is_wp_error( $input ) ) {
			return $input;
		}

		if ( function_exists( 'wp_get_ability' ) && wp_get_ability( $name ) ) {
			$result = wp_get_ability( $name )->execute( $input );
		} else {
			$result = self::run_without_abilities_api( $def, $input );
		}

		if ( is_wp_error( $result ) ) {
			return self::with_status( $result );
		}

		$response = new WP_REST_Response( array( 'result' => $result ), 200 );
		$response->header( 'Cache-Control', 'no-store' );
		$response->header( 'X-Robots-Tag', 'noindex' );
		return $response;
	}

	/**
	 * A customer ability: runs for the person the access token belongs to
	 * (checked in run_permission during this same PHP request), and for
	 * nobody else. Never through the Abilities API, never in test mode.
	 *
	 * @param WP_REST_Request $request Request.
	 * @param array           $def     Definition.
	 * @return WP_REST_Response|WP_Error
	 */
	private static function run_customer( WP_REST_Request $request, $def ) {
		$who = Vibresa_Signin::bearer();
		if ( null === $who || empty( $who['user_id'] ) ) {
			return new WP_Error( 'vibresa_sign_in_required', __( 'Sign in with your account on this site first.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
		}

		$input = self::input_from( $request );
		if ( is_wp_error( $input ) ) {
			return $input;
		}
		$schema = $def['input_schema'];
		if ( null === $input ) {
			$input = $schema['default'];
		}
		$valid = rest_validate_value_from_schema( $input, $schema, 'input' );
		if ( is_wp_error( $valid ) ) {
			return new WP_Error( 'vibresa_invalid_input', $valid->get_error_message(), array( 'status' => 400 ) );
		}
		$input = rest_sanitize_value_from_schema( $input, $schema, 'input' );

		$result = call_user_func( $def['execute_callback'], (int) $who['user_id'], (array) $who['scopes'], $input );
		if ( is_wp_error( $result ) ) {
			return self::with_status( $result );
		}
		$response = new WP_REST_Response( array( 'result' => $result ), 200 );
		$response->header( 'Cache-Control', 'no-store' );
		$response->header( 'X-Robots-Tag', 'noindex' );
		return $response;
	}

	/**
	 * Test mode for a signed write: the same input checks as a real submit
	 * (schema, permission, then the ability's own rules through its
	 * test_callback), then stop. Nothing is stored, emailed or hooked, and
	 * the visitor's write limits are not counted. Test calls have their own
	 * limit, TEST_LIMIT per hour for the whole site.
	 *
	 * @param WP_REST_Request $request Request.
	 * @param string          $name    Ability name.
	 * @param array           $def     Definition.
	 * @return WP_REST_Response|WP_Error
	 */
	private static function run_test( WP_REST_Request $request, $name, $def ) {
		if ( empty( $def['test_callback'] ) || ! is_callable( $def['test_callback'] ) ) {
			return new WP_Error( 'vibresa_no_test_mode', __( 'This ability has no test mode.', 'vibresa-chat-apps' ), array( 'status' => 400 ) );
		}

		$limit = (int) apply_filters( 'vibresa_test_rate_limit', self::TEST_LIMIT );
		if ( ! Vibresa_Rate_Limit::hit( 'test', 'site', max( 1, $limit ), HOUR_IN_SECONDS ) ) {
			return new WP_Error( 'vibresa_rate_limited', __( 'Too many test requests. Please try again later.', 'vibresa-chat-apps' ), array( 'status' => 429 ) );
		}

		$input = self::input_from( $request );
		if ( is_wp_error( $input ) ) {
			return $input;
		}
		$input = self::checked_input( $def, $input );
		if ( is_wp_error( $input ) ) {
			return self::with_status( $input );
		}

		$result = call_user_func( $def['test_callback'], $input );
		if ( is_wp_error( $result ) ) {
			return self::with_status( $result );
		}

		$body = array(
			'ok'      => true,
			'test'    => true,
			'ability' => $name,
		);
		if ( is_array( $result ) ) {
			// The ability may add what a real submit would do (never overriding ok/test).
			$body = array_merge( $result, $body );
		}
		$response = new WP_REST_Response( $body, 200 );
		$response->header( 'Cache-Control', 'no-store' );
		$response->header( 'X-Robots-Tag', 'noindex' );
		return $response;
	}

	/**
	 * The definition for the requested ability, or null.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return array|null
	 */
	private static function definition( WP_REST_Request $request ) {
		$defs = Vibresa_Abilities::definitions();
		$name = 'vibresa/' . (string) $request['ability'];
		if ( isset( $defs[ $name ] ) ) {
			return $defs[ $name ];
		}
		$mine = Vibresa_Customer::definitions();
		return isset( $mine[ $name ] ) ? $mine[ $name ] : null;
	}

	/**
	 * Input: GET uses ?input=<url-encoded JSON> (the same shape as core's
	 * abilities door); POST uses the JSON body.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return mixed|WP_Error
	 */
	private static function input_from( WP_REST_Request $request ) {
		if ( 'POST' === $request->get_method() ) {
			$body = $request->get_body();
			if ( '' === trim( (string) $body ) ) {
				return null;
			}
			$json = json_decode( $body, true );
			if ( ! is_array( $json ) ) {
				return new WP_Error( 'vibresa_bad_json', __( 'The body must be a JSON object.', 'vibresa-chat-apps' ), array( 'status' => 400 ) );
			}
			return $json;
		}

		$raw = $request->get_param( 'input' );
		if ( null === $raw || '' === $raw ) {
			return null;
		}
		if ( is_array( $raw ) ) {
			return $raw;
		}
		$json = json_decode( (string) $raw, true );
		if ( ! is_array( $json ) ) {
			return new WP_Error( 'vibresa_bad_json', __( 'input must be a JSON object.', 'vibresa-chat-apps' ), array( 'status' => 400 ) );
		}
		return $json;
	}

	/**
	 * Fallback for WordPress before 6.9: validate against the same schema,
	 * check the same permission, run the same callback.
	 *
	 * @param array $def   Definition.
	 * @param mixed $input Input.
	 * @return mixed|WP_Error
	 */
	private static function run_without_abilities_api( $def, $input ) {
		$input = self::checked_input( $def, $input );
		if ( is_wp_error( $input ) ) {
			return $input;
		}
		return call_user_func( $def['execute_callback'], $input );
	}

	/**
	 * The input checks a run makes before execute: schema validation and
	 * sanitizing (rest_validate_value_from_schema, which core's WP_Ability
	 * also uses), then the permission callback. Used by the pre-6.9 fallback
	 * and by test mode.
	 *
	 * @param array $def   Definition.
	 * @param mixed $input Input.
	 * @return mixed|WP_Error Checked input.
	 */
	private static function checked_input( $def, $input ) {
		$schema = isset( $def['input_schema'] ) ? $def['input_schema'] : array();
		if ( null === $input && isset( $schema['default'] ) ) {
			$input = $schema['default'];
		}
		if ( $schema ) {
			$valid = rest_validate_value_from_schema( $input, $schema, 'input' );
			if ( is_wp_error( $valid ) ) {
				return new WP_Error( 'vibresa_invalid_input', $valid->get_error_message(), array( 'status' => 400 ) );
			}
			$input = rest_sanitize_value_from_schema( $input, $schema, 'input' );
		}
		$allowed = call_user_func( $def['permission_callback'], $input );
		if ( true !== $allowed ) {
			return is_wp_error( $allowed ) ? $allowed : new WP_Error( 'vibresa_forbidden', __( 'Not allowed.', 'vibresa-chat-apps' ), array( 'status' => 403 ) );
		}
		return $input;
	}

	/**
	 * Gives an error from core a sensible HTTP status if it has none.
	 *
	 * @param WP_Error $error Error.
	 * @return WP_Error
	 */
	private static function with_status( WP_Error $error ) {
		$data = $error->get_error_data();
		if ( is_array( $data ) && isset( $data['status'] ) ) {
			return $error;
		}
		$code   = (string) $error->get_error_code();
		$status = 500;
		if ( 'ability_invalid_permissions' === $code ) {
			$status = 403;
		} elseif ( 0 === strpos( $code, 'ability_invalid' ) ) {
			$status = 400;
		}
		$error->add_data( array( 'status' => $status ) );
		return $error;
	}
}
