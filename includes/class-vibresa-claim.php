<?php
/**
 * Proof of ownership and the shared secret.
 *
 * 1. The admin presses Connect (Settings > ChatGPT & Claude). The plugin makes
 *    a private claim CODE (32 random bytes, hex) and a new shared secret,
 *    and opens
 *    https://standard.vibresa.com/standard/web?site=<home_url>#claim=<code>
 *    in a new tab. That page is where the person signs in to Vibresa. The
 *    code is in the FRAGMENT (0.7.1; it was in the query): a browser never
 *    sends a fragment to a server, so it is in no server's log and in no
 *    Referer. The page reads it, takes it out of its own address, and sends
 *    it to Vibresa in the body of a POST. The code itself is never stored:
 *    the plugin keeps only its PROOF, sha256("vibresa-claim-v1|" + code),
 *    for ten minutes.
 * 2. Vibresa fetches <home_url>/.well-known/vibresa-claim.txt and checks it
 *    holds sha256("vibresa-claim-v1|" + code). Only someone who can install
 *    plugins on the site can make it say that, so the Vibresa account now
 *    controls this site. For a WordPress in a subfolder, where /.well-known
 *    at the domain root may not reach WordPress, the same proof is also at
 *    /wp-json/vibresa/v1/claim.
 * 3. Vibresa calls POST /wp-json/vibresa/v1/connect/exchange {"claim": code}
 *    once. The plugin hashes it, compares to the proof, answers with the
 *    shared secret, marks the claim used, and from then on accepts requests
 *    signed with that secret.
 *
 * Security review 2026-11-02: the first version served the SAME token
 * publicly and accepted it at the exchange, so anyone who fetched the
 * .well-known file during the hour could take the secret. The public file
 * now holds only a hash of the code; the code travels only in the admin's
 * browser to Vibresa.
 *
 * Connecting makes no outbound HTTP call. Connect opens a page in the admin's
 * browser; Vibresa calls in. (The plugin's one outbound call is the client
 * document fetch of customer sign-in, class-vibresa-signin-clients.php.)
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * Claim flow.
 */
class Vibresa_Claim {

	const TTL = 10 * MINUTE_IN_SECONDS;

	/**
	 * The public proof for a claim code.
	 *
	 * @param string $code The private claim code.
	 * @return string Lower-case hex SHA-256.
	 */
	public static function proof_for( $code ) {
		return hash( 'sha256', 'vibresa-claim-v1|' . (string) $code );
	}

	/**
	 * Hooks.
	 */
	public static function init() {
		add_action( 'init', array( __CLASS__, 'maybe_serve_well_known' ), 0 );
		add_action( 'rest_api_init', array( __CLASS__, 'register_routes' ) );
		add_action( 'admin_post_vibresa_connect', array( __CLASS__, 'handle_connect' ) );
		add_action( 'admin_post_vibresa_disconnect', array( __CLASS__, 'handle_disconnect' ) );
	}

	/**
	 * The current claim if it is unused and not expired.
	 *
	 * @return array|null proof, secret, expires.
	 */
	public static function active_claim() {
		$claim = get_option( 'vibresa_claim', array() );
		if ( ! is_array( $claim ) || empty( $claim['proof'] ) || empty( $claim['secret'] ) || empty( $claim['expires'] ) || ! empty( $claim['used'] ) ) {
			return null;
		}
		if ( (int) $claim['expires'] < time() ) {
			return null;
		}
		return $claim;
	}

	/**
	 * The URL the Connect button opens.
	 *
	 * @param string $token Claim code (private; goes only to Vibresa).
	 * @return string
	 */
	public static function connect_url( $token ) {
		$base = (string) apply_filters( 'vibresa_connect_base_url', VIBRESA_CHAT_APPS_CONNECT_URL );
		$base = explode( '#', $base, 2 )[0];
		// The site in the query; the code in the fragment, which the browser keeps to itself.
		return add_query_arg( 'site', rawurlencode( home_url( '/' ) ), $base ) . '#claim=' . rawurlencode( $token );
	}

	/**
	 * Serves /.well-known/vibresa-claim.txt. Matched on the request path so it
	 * works with any permalink setting, as long as the web server hands
	 * unknown paths to WordPress (the default .htaccess and the usual nginx
	 * try_files both do; a server with its own /.well-known block may not).
	 */
	public static function maybe_serve_well_known() {
		if ( empty( $_SERVER['REQUEST_URI'] ) ) {
			return;
		}
		$path = wp_parse_url( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ), PHP_URL_PATH );
		$home_path = (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$wanted    = array(
			'/.well-known/vibresa-claim.txt',
			trailingslashit( '' === $home_path ? '/' : $home_path ) . '.well-known/vibresa-claim.txt',
		);
		if ( ! in_array( $path, $wanted, true ) ) {
			return;
		}
		self::send_claim_text();
	}

	/**
	 * Sends the proof as text/plain, or 404 when there is no active claim.
	 */
	private static function send_claim_text() {
		$claim = self::active_claim();
		nocache_headers();
		header( 'Content-Type: text/plain; charset=utf-8' );
		header( 'X-Robots-Tag: noindex' );
		if ( null === $claim ) {
			status_header( 404 );
			exit;
		}
		status_header( 200 );
		// The proof is [a-f0-9] only; escaping keeps it that way.
		echo esc_html( $claim['proof'] );
		exit;
	}

	/**
	 * REST routes for the claim.
	 */
	public static function register_routes() {
		register_rest_route(
			Vibresa_Rest::NS,
			'/claim',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( __CLASS__, 'rest_claim' ),
				'permission_callback' => '__return_true',
			)
		);
		register_rest_route(
			Vibresa_Rest::NS,
			'/connect/exchange',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( __CLASS__, 'rest_exchange' ),
				'permission_callback' => '__return_true',
				'args'                => array(
					'claim' => array(
						'type'     => 'string',
						'pattern'  => '^[a-f0-9]{64}$',
						'required' => true,
					),
				),
			)
		);
	}

	/**
	 * GET /claim: same proof as the .well-known file (never the code).
	 *
	 * @return WP_REST_Response
	 */
	public static function rest_claim() {
		$claim = self::active_claim();
		if ( null === $claim ) {
			return new WP_REST_Response( array( 'claim' => null ), 404 );
		}
		$response = new WP_REST_Response( array( 'claim' => $claim['proof'] ), 200 );
		$response->header( 'Cache-Control', 'no-store' );
		return $response;
	}

	/**
	 * POST /connect/exchange: hands the shared secret over once.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function rest_exchange( WP_REST_Request $request ) {
		if ( ! Vibresa_Rate_Limit::hit( 'exchange', Vibresa_Rate_Limit::client_ip(), 10, HOUR_IN_SECONDS ) ) {
			return new WP_Error( 'vibresa_rate_limited', __( 'Too many requests. Please try again later.', 'vibresa-chat-apps' ), array( 'status' => 429 ) );
		}

		// The secret is answered in this response body; never over plain HTTP.
		// home_url() is the site's configured address, so this holds behind a
		// TLS-terminating proxy too.
		if ( 'https' !== wp_parse_url( home_url( '/' ), PHP_URL_SCHEME ) && ! apply_filters( 'vibresa_allow_insecure_exchange', false ) ) {
			return new WP_Error( 'vibresa_needs_https', __( 'Connect needs the site to use https.', 'vibresa-chat-apps' ), array( 'status' => 403 ) );
		}

		$claim = self::active_claim();
		$given = (string) $request['claim'];
		if ( null === $claim || ! hash_equals( (string) $claim['proof'], self::proof_for( $given ) ) ) {
			return new WP_Error( 'vibresa_bad_claim', __( 'Claim not valid. Press Connect again in WordPress.', 'vibresa-chat-apps' ), array( 'status' => 403 ) );
		}

		// Single use: mark it used before answering.
		$claim['used']   = time();
		$secret          = (string) $claim['secret'];
		$claim['secret'] = '';
		update_option( 'vibresa_claim', $claim, false );
		update_option( 'vibresa_shared_secret', $secret, false );
		update_option( 'vibresa_connected_at', time(), false );

		$response = new WP_REST_Response(
			array(
				'secret'            => $secret,
				'signature_version' => 'v2',
				'site'              => esc_url_raw( home_url( '/' ) ),
				'abilities_url'     => rest_url( Vibresa_Rest::NS . '/abilities' ),
				'plugin_version'    => VIBRESA_CHAT_APPS_VERSION,
			),
			200
		);
		$response->header( 'Cache-Control', 'no-store' );
		return $response;
	}

	/**
	 * Connect button (admin-post.php?action=vibresa_connect).
	 */
	public static function handle_connect() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'vibresa-chat-apps' ), 403 );
		}
		check_admin_referer( 'vibresa_connect' );

		// A new Connect replaces (rotates) any earlier pending claim.
		$code  = bin2hex( random_bytes( 32 ) );
		$claim = array(
			'proof'   => self::proof_for( $code ),
			// The new secret waits here until Vibresa presents the code; an
			// existing connection keeps working until then.
			'secret'  => bin2hex( random_bytes( 32 ) ),
			'expires' => time() + self::TTL,
			'by'      => get_current_user_id(),
		);
		update_option( 'vibresa_claim', $claim, false );

		// Connecting means the owner wants ChatGPT and Claude to read the site.
		update_option( 'vibresa_door_enabled', '1' );

		// Send no Referer to Vibresa. The Vibresa page must also send
		// Referrer-Policy: no-referrer and drop the code from its own URL.
		header( 'Referrer-Policy: no-referrer' );

		$url  = self::connect_url( $code );
		$host = wp_parse_url( $url, PHP_URL_HOST );
		add_filter(
			'allowed_redirect_hosts',
			static function ( $hosts ) use ( $host ) {
				$hosts[] = $host;
				return $hosts;
			}
		);
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Disconnect button: forget the secret and any pending claim.
	 */
	public static function handle_disconnect() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'vibresa-chat-apps' ), 403 );
		}
		check_admin_referer( 'vibresa_disconnect' );

		update_option( 'vibresa_shared_secret', '', false );
		update_option( 'vibresa_claim', array(), false );
		delete_option( 'vibresa_connected_at' );

		wp_safe_redirect( add_query_arg( 'vibresa', 'disconnected', admin_url( 'options-general.php?page=vibresa-chat-apps' ) ) );
		exit;
	}
}
