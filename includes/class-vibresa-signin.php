<?php
/**
 * Customer sign-in: this site is the authorization server (OAuth 2.1) for
 * its connected Vibresa app, so a customer signs in to the app with the
 * account they already have here. The password is typed on this site's own
 * login page and never passes through the app or Vibresa.
 *
 * Contract: plugins/wordpress/CONTRACT.md ("Customer sign-in").
 *
 *   issuer    I = <rest>/vibresa/v1/oauth
 *   resource  R = <rest>/vibresa/v1/run
 *
 *   GET  /.well-known/oauth-authorization-server<path of I>   RFC 8414 metadata
 *   GET  /.well-known/oauth-protected-resource<path of R>     RFC 9728 metadata
 *   GET  I/.well-known/openid-configuration                   the RFC 8414 document again, for a web
 *   GET  I/protected-resource                                 server that does not route /.well-known/
 *   GET  <home>/?vibresa_signin=authorize                     the consent page (a logged-in user, any role)
 *   GET  <home>/?vibresa_signin=logout  (POST: the answer)    RP-Initiated Logout 1.0: asks, then ends this browser's login
 *   POST I/token                                              code + PKCE, refresh (rotating)
 *   POST I/revoke                                             RFC 7009
 *   GET  I/userinfo                                           who the token belongs to
 *   GET  R                                                    401 + the RFC 9728 challenge without a token
 *   POST /vibresa/v1/signin/clients                           Vibresa enrols the app (signed request)
 *
 * Rules, each one enforced here:
 *   - OFF by default. With the switch off, or without https, pretty
 *     permalinks, openssl or a connection, none of the above exists.
 *   - Clients: only the enrolled ones (class-vibresa-signin-clients.php).
 *     They authenticate with a signed assertion (private_key_jwt, ES256).
 *     There is no client secret and no public client.
 *   - PKCE S256 is required. "resource" is required and must be R.
 *     redirect_uri must be exactly one the client's document lists.
 *   - A code works once, for 60 seconds, only for the client, redirect URI,
 *     PKCE challenge and resource it was issued for. A used code is
 *     remembered for a day: presented again, it ends what it was given.
 *   - A refresh token works once: it is replaced on every use. A used one
 *     presented again ends the whole grant.
 *   - A token is never a WordPress login. It opens the two "my-" abilities
 *     and the userinfo endpoint, nothing else.
 *   - Consent is remembered per person, app and resource (see
 *     remembered()): the next sign-in of the same person to the same app,
 *     for nothing more than they already allowed, does not show the page
 *     again. It still needs the person's live login on this site and a
 *     whole, valid request, and the answer still goes only to the app's own
 *     registered address. It ends on Withdraw (the person's, or an
 *     administrator's), when the password changes, when a code or a refresh
 *     token is presented twice, when the app's keys or address change, and
 *     by its own expiry. It does NOT end when the app revokes its tokens
 *     (the app signed the person out): what stops a silent sign-in after a
 *     sign-out is the app asking for a new login (prompt=login, max_age)
 *     and checking auth_time, not a second consent page.
 *   - "prompt" and "max_age" are the OpenID Connect Core 1.0 parameters
 *     (section 3.1.2.1), implemented on purpose although this is not an
 *     OpenID Provider (no "openid" scope, no ID Token); the metadata lists
 *     them as prompt_values_supported. none = never a page (login_required /
 *     consent_required). login = the person types their password again on
 *     this site's login page even when logged in (section 3.1.2.3).
 *     consent = the page is always shown. select_account = "Continue as ...
 *     / Use another account". max_age = seconds since the login this
 *     browser session rests on; older than that, the person logs in again.
 *   - "auth_time", the moment of that login, is a member of the token
 *     endpoint's answer to the authorization_code grant and of userinfo.
 *     The app reads it over the authenticated back channel.
 *   - The answer to the consent form's POST is a 200 page on this site that
 *     sends the browser on (a fresh GET), never a redirect: the consent
 *     page's form-action 'self' would stop a redirect chain in Chrome.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * The sign-in door.
 */
class Vibresa_Signin {

	const OPTION         = 'vibresa_signin_enabled';
	const QUERY_VAR      = 'vibresa_signin';
	const SUBJECT_META   = '_vibresa_signin_sub';
	const GC_HOOK        = 'vibresa_signin_gc';
	const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

	const CODE_TTL       = 60;
	const CODE_KEEP      = 86400;   // A used code is remembered for a day, so a replay is recognised.
	const MARK_TTL       = 900;     // A "log in again" / "this account" mark in the page's own URL lasts 15 minutes.
	const REAUTH_TRIES   = 2;       // Trips to the login page for one request before it is refused (login_required).
	const ACCESS_TTL     = 600;
	const REFRESH_TTL    = 2592000; // 30 days.
	const USED_KEEP      = 86400;   // A used refresh token is remembered for a day.
	const ASSERTION_LIFE = 300;     // A client assertion may expire at most this far ahead.
	const CONSENT_TTL    = 2592000;  // A remembered consent lasts 30 days from its last use (the refresh token's own window).
	const CONSENT_MAX    = 15552000; // ...and never more than 180 days from the day Allow was pressed.

	const AUTHORIZE_LIMIT = 30;
	const LOGOUT_LIMIT    = 60; // Requests to the logout door per address and minute (GET and POST alike).
	const TOKEN_FAIL_LIMIT = 60; // FAILED grant attempts (invalid_grant) per client and minute; a request that succeeds is never counted or refused.
	const CLIENT_FAIL_LIMIT = 60; // Requests that FAIL client authentication (invalid_client) per address and minute, at the token and revocation endpoints.
	const RESOURCE_LIMIT  = 240;

	/**
	 * The fields of an authorization request.
	 *
	 * @var string[]
	 */
	private static $request_fields = array( 'response_type', 'client_id', 'redirect_uri', 'state', 'code_challenge', 'code_challenge_method', 'resource', 'scope', 'prompt', 'max_age' );

	/**
	 * The fields of a logout request (OpenID Connect RP-Initiated Logout 1.0,
	 * section 2). Only the first three are used; id_token_hint is read to know
	 * that one was sent (this site issues no ID Token, so it can never be ours).
	 *
	 * @var string[]
	 */
	private static $logout_fields = array( 'client_id', 'post_logout_redirect_uri', 'state', 'id_token_hint', 'logout_hint', 'ui_locales' );

	/**
	 * Whether the authorization request in hand is the consent form's POST.
	 * Its answer is a page, never a redirect (see back()).
	 *
	 * @var bool
	 */
	private static $posted = false;

	/**
	 * For an authorization request from a browser nobody is logged in on:
	 * [ the address, the limit ], so a refusal can be counted against that
	 * address (and limited there). Null for a logged-in person (counted
	 * already) and elsewhere.
	 *
	 * @var array|null
	 */
	private static $anonymous = null;

	/**
	 * The access token verified for this PHP request: user_id, scopes, auth_time. Null when none.
	 *
	 * @var array|null
	 */
	private static $bearer = null;

	/**
	 * The WWW-Authenticate value to add to this REST answer, or ''.
	 *
	 * @var string
	 */
	private static $challenge = '';

	/**
	 * Hooks.
	 */
	public static function init() {
		add_action( 'init', array( __CLASS__, 'maybe_serve_well_known' ), 0 );
		add_action( 'init', array( __CLASS__, 'maybe_authorize' ), 20 );
		add_action( 'init', array( __CLASS__, 'maybe_logout' ), 20 );
		add_action( 'init', array( __CLASS__, 'schedule' ), 30 );
		add_action( 'rest_api_init', array( __CLASS__, 'register_routes' ) );
		add_action( 'init', array( __CLASS__, 'register_subject_meta' ), 5 );
		add_filter( 'rest_post_dispatch', array( __CLASS__, 'add_challenge' ), 10, 1 );
		add_action( self::GC_HOOK, array( 'Vibresa_Signin_Store', 'gc' ) );
		add_action( 'update_option_' . self::OPTION, array( __CLASS__, 'on_switch' ), 10, 2 );
		add_action( 'update_option_vibresa_shared_secret', array( __CLASS__, 'on_secret' ), 10, 2 );
		add_action( 'deleted_user', array( 'Vibresa_Signin_Store', 'delete_user' ), 10, 1 );
		// Multisite: a person removed from this site (or deleted from the network, which removes them from every site)
		// is signed out of its app. Each site keeps its own table.
		add_action( 'remove_user_from_blog', array( __CLASS__, 'on_removed_from_site' ), 10, 2 );
		// A password change, whichever door it came through. "wp_set_password" (WordPress 6.2) is fired by
		// wp_set_password() itself (the lost-password form, WooCommerce's reset, WP-CLI, any plugin) AND by
		// wp_update_user() when the password differs (the profile screen, WooCommerce's account page). The two
		// older hooks stay for a site that replaced the pluggable wp_set_password() with one that fires nothing.
		add_action( 'wp_set_password', array( __CLASS__, 'on_set_password' ), 10, 2 );
		add_action( 'after_password_reset', array( __CLASS__, 'on_password_reset' ), 10, 1 );
		add_action( 'profile_update', array( __CLASS__, 'on_profile_update' ), 10, 2 );
		add_filter( 'site_status_tests', array( __CLASS__, 'site_health' ) );
		// Where a person sees, and withdraws, what they allowed: their profile, and WooCommerce's My account.
		add_action( 'show_user_profile', array( __CLASS__, 'profile_section' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'profile_section' ) );
		add_action( 'woocommerce_account_dashboard', array( __CLASS__, 'account_section' ) );
		add_action( 'admin_post_vibresa_signin_withdraw', array( __CLASS__, 'handle_withdraw' ) );
		// Tools > Export / Erase Personal Data. Registered whether or not the switch is on: the records outlive a switch-off
		// only until it is turned off (that deletes them), but the id in the user record stays until the account goes.
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'register_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'register_eraser' ) );
	}

	// ── state ─────────────────────────────────────────────────────────────

	/**
	 * Whether the owner ticked the switch.
	 *
	 * @return bool
	 */
	public static function switch_on() {
		return '1' === get_option( self::OPTION, '0' );
	}

	/**
	 * Why sign-in cannot work on this site, as short codes. Empty when it can.
	 *
	 * @return string[]
	 */
	public static function problems() {
		$problems = array();
		if ( '' === Vibresa_Signature::secret() ) {
			$problems[] = 'not_connected';
		}
		// The filter is for a test site on plain http (the CI WordPress); a real site never sets it.
		if ( 'https' !== wp_parse_url( home_url( '/' ), PHP_URL_SCHEME ) && true !== apply_filters( 'vibresa_signin_allow_insecure_site', false ) ) {
			$problems[] = 'not_https';
		}
		if ( '' === (string) get_option( 'permalink_structure', '' ) ) {
			$problems[] = 'plain_permalinks';
		}
		if ( ! function_exists( 'openssl_verify' ) || ! function_exists( 'openssl_pkey_get_public' ) ) {
			$problems[] = 'no_openssl';
		}
		// The app's document is fetched only over a connection pinned to a checked address; that needs curl.
		if ( ! Vibresa_Signin_Clients::insecure() && ! Vibresa_Signin_Clients::can_pin() ) {
			$problems[] = 'no_curl';
		}
		return $problems;
	}

	/**
	 * Whether the door is open: the switch is on, nothing is missing, and the
	 * table is there.
	 *
	 * @return bool
	 */
	public static function enabled() {
		return self::switch_on() && ! self::problems() && Vibresa_Signin_Store::ready();
	}

	/**
	 * The issuer.
	 *
	 * @return string
	 */
	public static function issuer() {
		return untrailingslashit( rest_url( Vibresa_Rest::NS . '/oauth' ) );
	}

	/**
	 * The protected resource the tokens are for.
	 *
	 * @return string
	 */
	public static function resource() {
		return untrailingslashit( rest_url( Vibresa_Rest::NS . '/run' ) );
	}

	/**
	 * The authorization endpoint (a front-end URL: it needs the login cookie).
	 *
	 * @return string
	 */
	public static function authorization_endpoint() {
		return add_query_arg( self::QUERY_VAR, 'authorize', home_url( '/' ) );
	}

	/**
	 * The logout endpoint, OpenID Connect RP-Initiated Logout 1.0 section 2.1
	 * end_session_endpoint (a front-end URL like the authorization endpoint:
	 * it needs the login cookie).
	 *
	 * @return string
	 */
	public static function end_session_endpoint() {
		return add_query_arg( self::QUERY_VAR, 'logout', home_url( '/' ) );
	}

	/**
	 * The scopes this site can grant.
	 *
	 * @return string[]
	 */
	public static function scopes() {
		$scopes = array( 'email', 'profile' );
		if ( Vibresa_Abilities::has_woocommerce() && function_exists( 'wc_get_orders' ) ) {
			$scopes[] = 'orders';
		}
		return $scopes;
	}

	/**
	 * RFC 9728 metadata.
	 *
	 * @return array
	 */
	public static function resource_metadata() {
		return array(
			'resource'                 => self::resource(),
			'authorization_servers'    => array( self::issuer() ),
			'scopes_supported'         => self::scopes(),
			'bearer_methods_supported' => array( 'header' ),
			'resource_name'            => wp_strip_all_tags( get_bloginfo( 'name' ) ),
		);
	}

	/**
	 * RFC 8414 metadata.
	 *
	 * @return array
	 */
	public static function server_metadata() {
		$issuer = self::issuer();
		return array(
			'issuer'                                => $issuer,
			'authorization_endpoint'                => self::authorization_endpoint(),
			'token_endpoint'                        => $issuer . '/token',
			'revocation_endpoint'                   => $issuer . '/revoke',
			'userinfo_endpoint'                     => $issuer . '/userinfo',
			// OpenID Connect RP-Initiated Logout 1.0 section 2.1: where an app sends the browser to end this site's login.
			'end_session_endpoint'                  => self::end_session_endpoint(),
			'response_types_supported'              => array( 'code' ),
			'response_modes_supported'              => array( 'query' ),
			'grant_types_supported'                 => array( 'authorization_code', 'refresh_token' ),
			'code_challenge_methods_supported'      => array( 'S256' ),
			'token_endpoint_auth_methods_supported' => array( 'private_key_jwt' ),
			'token_endpoint_auth_signing_alg_values_supported' => array( 'ES256' ),
			'revocation_endpoint_auth_methods_supported' => array( 'private_key_jwt' ),
			'revocation_endpoint_auth_signing_alg_values_supported' => array( 'ES256' ),
			'scopes_supported'                      => self::scopes(),
			'authorization_response_iss_parameter_supported' => true,
			// OpenID Connect Core 1.0 section 3.1.2.1 "prompt" (and "max_age"), implemented without being an OpenID Provider.
			'prompt_values_supported'               => array( 'none', 'login', 'consent', 'select_account' ),
			'client_id_metadata_document_supported' => true,
			'protected_resources'                   => array( self::resource() ),
		);
	}

	// ── lifecycle ─────────────────────────────────────────────────────────

	/**
	 * Hourly clean-up of expired rows, only while the switch is on.
	 */
	public static function schedule() {
		$next = wp_next_scheduled( self::GC_HOOK );
		if ( self::switch_on() ) {
			if ( ! $next ) {
				wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', self::GC_HOOK );
			}
		} elseif ( $next ) {
			wp_clear_scheduled_hook( self::GC_HOOK );
		}
	}

	/**
	 * The switch changed: turning it off ends every grant.
	 *
	 * @param mixed $old Old value.
	 * @param mixed $new New value.
	 */
	public static function on_switch( $old, $new ) {
		if ( '1' !== $new ) {
			Vibresa_Signin_Store::delete_all();
		}
	}

	/**
	 * The shared secret changed: Disconnect (an empty secret) ends every
	 * grant and forgets the enrolled clients. So does a NEW secret in place
	 * of another (0.7.1): the site was connected again, perhaps to another
	 * Vibresa account, and the apps the old connection enrolled, with every
	 * sign-in they hold, are not that connection's to keep. The new one
	 * enrols its apps again.
	 *
	 * @param mixed $old Old value.
	 * @param mixed $new New value.
	 */
	public static function on_secret( $old, $new ) {
		$old = is_string( $old ) ? $old : '';
		$new = is_string( $new ) ? $new : '';
		if ( '' === $new || ( '' !== $old && $old !== $new ) ) {
			Vibresa_Signin_Store::delete_all();
			Vibresa_Signin_Clients::clear();
		}
	}

	/**
	 * Multisite: a person was removed from a site. Their sign-ins at that
	 * site's app end, and what they allowed there is forgotten.
	 *
	 * @param int $user_id User id.
	 * @param int $blog_id The site they were removed from.
	 */
	public static function on_removed_from_site( $user_id, $blog_id ) {
		$blog_id  = (int) $blog_id;
		$switched = is_multisite() && $blog_id > 0 && get_current_blog_id() !== $blog_id;
		if ( $switched ) {
			switch_to_blog( $blog_id );
		}
		try {
			Vibresa_Signin_Store::delete_user( (int) $user_id );
		} finally {
			if ( $switched ) {
				restore_current_blog();
			}
		}
	}

	/**
	 * Whether a person may sign in to this site's app: their account exists
	 * and, on a multisite network, they are a member of THIS site.
	 *
	 * @param int $user_id User id.
	 * @return bool
	 */
	private static function member( $user_id ) {
		$user_id = (int) $user_id;
		if ( $user_id <= 0 || ! get_userdata( $user_id ) ) {
			return false;
		}
		return ! is_multisite() || is_user_member_of_blog( $user_id, get_current_blog_id() );
	}

	/**
	 * A password was set: every grant of that person ends, and everything
	 * they allowed is forgotten (RFC 9700 section 4.14.2: a server MAY
	 * revoke refresh tokens on a password change; this one does).
	 *
	 * @param string $password The new password (not used, not kept).
	 * @param int    $user_id  User id.
	 */
	public static function on_set_password( $password, $user_id ) {
		unset( $password );
		Vibresa_Signin_Store::delete_user( (int) $user_id );
	}

	/**
	 * A password was reset: that person's grants end.
	 *
	 * @param WP_User $user User.
	 */
	public static function on_password_reset( $user ) {
		if ( $user instanceof WP_User ) {
			Vibresa_Signin_Store::delete_user( $user->ID );
		}
	}

	/**
	 * A profile was saved: when the password changed, that person's grants end.
	 *
	 * @param int     $user_id  User id.
	 * @param WP_User $old_data The user before the change.
	 */
	public static function on_profile_update( $user_id, $old_data ) {
		$user = get_userdata( (int) $user_id );
		if ( $user && $old_data instanceof WP_User && $user->user_pass !== $old_data->user_pass ) {
			Vibresa_Signin_Store::delete_user( (int) $user_id );
		}
	}

	// ── discovery ─────────────────────────────────────────────────────────

	/**
	 * Serves the two documents at their /.well-known/ addresses. Matched on
	 * the request path, so no rewrite rule is needed; the web server must
	 * hand unknown paths to WordPress (the REST copies exist for when it
	 * does not).
	 */
	public static function maybe_serve_well_known() {
		if ( empty( $_SERVER['REQUEST_URI'] ) ) {
			return;
		}
		$uri = esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) );
		if ( false === strpos( $uri, '/.well-known/oauth-' ) ) {
			return;
		}
		$path = wp_parse_url( $uri, PHP_URL_PATH );
		if ( ! is_string( $path ) || ! self::enabled() ) {
			return;
		}
		$path = untrailingslashit( $path );
		if ( '/.well-known/oauth-authorization-server' . (string) wp_parse_url( self::issuer(), PHP_URL_PATH ) === $path ) {
			self::send_document( self::server_metadata() );
		}
		if ( '/.well-known/oauth-protected-resource' . (string) wp_parse_url( self::resource(), PHP_URL_PATH ) === $path ) {
			self::send_document( self::resource_metadata() );
		}
	}

	/**
	 * Sends a discovery document and stops.
	 *
	 * @param array $doc Document.
	 */
	private static function send_document( $doc ) {
		status_header( 200 );
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Cache-Control: no-store' );
		header( 'X-Robots-Tag: noindex' );
		header( 'Access-Control-Allow-Origin: *' );
		echo wp_json_encode( $doc, JSON_UNESCAPED_SLASHES );
		exit;
	}

	/**
	 * A discovery document as a REST answer.
	 *
	 * @param array $doc Document.
	 * @return WP_REST_Response
	 */
	private static function document_response( $doc ) {
		$response = new WP_REST_Response( $doc, 200 );
		$response->header( 'Cache-Control', 'no-store' );
		$response->header( 'X-Robots-Tag', 'noindex' );
		return $response;
	}

	/**
	 * REST routes. Registered only while the door is open: with the switch
	 * off these addresses are unknown routes (404), like on a site without
	 * the plugin.
	 */
	public static function register_routes() {
		if ( ! self::enabled() ) {
			return;
		}
		$ns     = Vibresa_Rest::NS;
		$public = '__return_true';

		register_rest_route(
			$ns,
			'/oauth/\.well-known/openid-configuration',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( __CLASS__, 'rest_server_metadata' ),
				'permission_callback' => $public,
			)
		);
		register_rest_route(
			$ns,
			'/oauth/protected-resource',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( __CLASS__, 'rest_resource_metadata' ),
				'permission_callback' => $public,
			)
		);
		// The three below are public addresses by design: the caller proves
		// itself inside the request (a signed client assertion, or a bearer).
		register_rest_route(
			$ns,
			'/oauth/token',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( __CLASS__, 'rest_token' ),
				'permission_callback' => $public,
			)
		);
		register_rest_route(
			$ns,
			'/oauth/revoke',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( __CLASS__, 'rest_revoke' ),
				'permission_callback' => $public,
			)
		);
		register_rest_route(
			$ns,
			'/oauth/userinfo',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( __CLASS__, 'rest_userinfo' ),
				'permission_callback' => array( __CLASS__, 'require_bearer' ),
			)
		);
		register_rest_route(
			$ns,
			'/run',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( __CLASS__, 'rest_resource' ),
				'permission_callback' => array( __CLASS__, 'require_bearer' ),
			)
		);
		register_rest_route(
			$ns,
			'/signin/clients',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( __CLASS__, 'rest_enrol' ),
				'permission_callback' => array( 'Vibresa_Signature', 'verify' ),
			)
		);
	}

	/**
	 * GET I/.well-known/openid-configuration.
	 *
	 * @return WP_REST_Response
	 */
	public static function rest_server_metadata() {
		return self::document_response( self::server_metadata() );
	}

	/**
	 * GET I/protected-resource.
	 *
	 * @return WP_REST_Response
	 */
	public static function rest_resource_metadata() {
		return self::document_response( self::resource_metadata() );
	}

	// ── the bearer (resource server side) ─────────────────────────────────

	/**
	 * The access token on a request, or ''.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return string
	 */
	private static function bearer_from( WP_REST_Request $request ) {
		$header = (string) $request->get_header( 'authorization' );
		if ( '' === $header && isset( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ) {
			// Some Apache + CGI setups hand the header over under this name only.
			$header = sanitize_text_field( wp_unslash( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) );
		}
		if ( ! preg_match( '/^Bearer\s+(vsa_[a-f0-9]{64})$/i', trim( $header ), $match ) ) {
			return '';
		}
		return $match[1];
	}

	/**
	 * Sets the challenge the answer will carry (RFC 6750 section 3, RFC 9728 section 5.1).
	 *
	 * @param string $error invalid_token, insufficient_scope or ''.
	 * @param string $scope The scope that was missing.
	 */
	private static function challenge( $error, $scope = '' ) {
		$value = 'Bearer resource_metadata="' . self::issuer() . '/protected-resource"';
		if ( '' !== $error ) {
			$value .= ', error="' . $error . '"';
		}
		if ( '' !== $scope ) {
			$value .= ', scope="' . $scope . '"';
		}
		self::$challenge = $value;
	}

	/**
	 * Adds the challenge to the REST answer that refused the bearer.
	 *
	 * @param WP_HTTP_Response $response Response.
	 * @return WP_HTTP_Response
	 */
	public static function add_challenge( $response ) {
		if ( '' !== self::$challenge ) {
			if ( $response instanceof WP_HTTP_Response && in_array( (int) $response->get_status(), array( 401, 403 ), true ) ) {
				$response->header( 'WWW-Authenticate', self::$challenge );
				$response->header( 'Cache-Control', 'no-store' );
			}
			self::$challenge = '';
		}
		return $response;
	}

	/**
	 * Checks the access token on a request. On success the person is
	 * available from bearer() for the rest of this PHP request.
	 *
	 * @param WP_REST_Request $request Request.
	 * @param string          $scope   A scope the token must carry, or ''.
	 * @return true|WP_Error
	 */
	public static function check_bearer( WP_REST_Request $request, $scope = '' ) {
		self::$bearer = null;
		if ( ! self::enabled() ) {
			return new WP_Error( 'vibresa_signin_off', __( 'Sign-in with this site is not available.', 'vibresa-chat-apps' ), array( 'status' => 404 ) );
		}
		$token = self::bearer_from( $request );
		if ( '' === $token ) {
			$sent = '' !== (string) $request->get_header( 'authorization' );
			self::challenge( $sent ? 'invalid_token' : '' );
			if ( $sent ) {
				return new WP_Error( 'vibresa_invalid_token', __( 'The access token is not valid.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
			}
			return new WP_Error( 'vibresa_sign_in_required', __( 'Sign in with your account on this site first.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
		}

		$row  = Vibresa_Signin_Store::live( 'access', hash( 'sha256', $token ) );
		$data = null !== $row ? json_decode( (string) $row['data'], true ) : null;
		$user = null !== $row ? get_userdata( (int) $row['user_id'] ) : false;
		$ok   = null !== $row
			&& is_array( $data ) && isset( $data['resource'] ) && self::resource() === $data['resource']
			&& $user instanceof WP_User && $user->ID > 0 && self::member( $user->ID )
			&& in_array( $row['client'], array_map( array( 'Vibresa_Signin_Clients', 'id_hash' ), Vibresa_Signin_Clients::enrolled() ), true );
		if ( ! $ok ) {
			self::challenge( 'invalid_token' );
			return new WP_Error( 'vibresa_invalid_token', __( 'The access token is not valid.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
		}

		// Counted per person and app, once the token is known. Never per address: every customer's call arrives
		// from the app's server, so an address would be one count for all of them. (A token that is not valid
		// costs one indexed lookup and is not counted: there is nothing to guess in 256 random bits.)
		$limit = (int) apply_filters( 'vibresa_signin_resource_rate_limit', self::RESOURCE_LIMIT );
		if ( ! Vibresa_Rate_Limit::hit( 'signin-res', (int) $user->ID . '|' . $row['client'], max( 1, $limit ), MINUTE_IN_SECONDS ) ) {
			return new WP_Error( 'vibresa_rate_limited', __( 'Too many requests. Please try again later.', 'vibresa-chat-apps' ), array( 'status' => 429 ) );
		}

		$scopes = array_values( array_filter( explode( ' ', (string) $row['scope'] ) ) );
		if ( '' !== $scope && ! in_array( $scope, $scopes, true ) ) {
			self::challenge( 'insufficient_scope', $scope );
			return new WP_Error( 'vibresa_insufficient_scope', __( 'The person did not allow this.', 'vibresa-chat-apps' ), array( 'status' => 403 ) );
		}

		self::$bearer = array(
			'user_id'   => (int) $user->ID,
			'scopes'    => $scopes,
			'auth_time' => isset( $data['auth_time'] ) ? (int) $data['auth_time'] : 0,
		);
		return true;
	}

	/**
	 * Permission callback for routes that need any valid access token.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return true|WP_Error
	 */
	public static function require_bearer( WP_REST_Request $request ) {
		return self::check_bearer( $request, '' );
	}

	/**
	 * The person the verified access token belongs to, or null.
	 *
	 * @return array|null user_id, scopes, auth_time.
	 */
	public static function bearer() {
		return self::$bearer;
	}

	/**
	 * Forgets the verified token (the REST door calls this when a run ends).
	 */
	public static function reset_bearer() {
		self::$bearer = null;
	}

	/**
	 * The subject id's user meta: one string per user, never in the REST
	 * API, and nobody may edit it through the meta API's permission checks.
	 * (Its name starts with an underscore, which WordPress already treats
	 * as protected: no custom-fields screen, no "edit_user_meta" for it.)
	 */
	public static function register_subject_meta() {
		register_meta(
			'user',
			self::SUBJECT_META,
			array(
				'type'          => 'string',
				'single'        => true,
				'show_in_rest'  => false,
				'auth_callback' => '__return_false',
			)
		);
	}

	/**
	 * The rows that hold a user's subject id, oldest first, read from the
	 * table itself (not the meta cache: two requests may be writing).
	 *
	 * @param int $user_id WordPress user id.
	 * @return array[] umeta_id, meta_value.
	 */
	private static function subject_rows( $user_id ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT umeta_id, meta_value FROM %i WHERE user_id = %d AND meta_key = %s ORDER BY umeta_id ASC', $wpdb->usermeta, (int) $user_id, self::SUBJECT_META ), ARRAY_A );
		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Who a person is TO THE APP ("sub"): 32 random hex characters, made
	 * the first time they sign in and kept in their user meta. Never the
	 * WordPress user id or login: an id can come back for another person
	 * (a deleted account's number given out again after a restore or an
	 * import), and the app would hand the newcomer what it had linked to
	 * the id. This value goes when the account goes (WordPress deletes a
	 * deleted user's meta), so a new account is always a new subject.
	 * This site's own rows keep naming people by user id.
	 *
	 * Three things are made sure of on every read:
	 *   - ONE row per user. The oldest row (lowest umeta_id) is the value;
	 *     any other is deleted. Two first sign-ins at the same moment may
	 *     each insert a row: both then keep the oldest and answer with it.
	 *   - ONE user per value. A value that is also on another user's row (a
	 *     clone or import tool copied the meta) belongs to the oldest row;
	 *     every other user loses the copy and gets a new id of their own.
	 *   - The shape. Anything that is not 32 hex characters is no id.
	 *
	 * @param int $user_id WordPress user id.
	 * @return string 32 hex characters, or '' when there is no such user.
	 */
	public static function subject( $user_id ) {
		global $wpdb;
		$user_id = (int) $user_id;
		if ( $user_id <= 0 || ! get_userdata( $user_id ) ) {
			return '';
		}
		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			$kept = null;
			foreach ( self::subject_rows( $user_id ) as $row ) {
				if ( null === $kept && is_string( $row['meta_value'] ) && preg_match( '/^[a-f0-9]{32}$/', $row['meta_value'] ) ) {
					$kept = $row;
					continue;
				}
				// A second row, or a value that is no id.
				delete_metadata_by_mid( 'user', (int) $row['umeta_id'] );
			}
			if ( null !== $kept ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$first = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MIN(umeta_id) FROM %i WHERE meta_key = %s AND meta_value = %s', $wpdb->usermeta, self::SUBJECT_META, $kept['meta_value'] ) );
				if ( $first === (int) $kept['umeta_id'] ) {
					return $kept['meta_value'];
				}
				// The same value is on an older row of ANOTHER user: it is theirs. This user gets their own.
				delete_metadata_by_mid( 'user', (int) $kept['umeta_id'] );
			}
			// Not "unique": that is a count and then an insert, and two requests can both pass the count.
			// The insert always happens; the next pass keeps the oldest row, so both requests answer the same.
			add_user_meta( $user_id, self::SUBJECT_META, bin2hex( random_bytes( 16 ) ), false );
		}
		$rows = self::subject_rows( $user_id );
		return ( $rows && is_string( $rows[0]['meta_value'] ) && preg_match( '/^[a-f0-9]{32}$/', $rows[0]['meta_value'] ) ) ? $rows[0]['meta_value'] : '';
	}

	/**
	 * GET I/userinfo.
	 *
	 * @return WP_REST_Response|WP_Error
	 */
	public static function rest_userinfo() {
		$who = self::$bearer;
		self::$bearer = null;
		$user = null !== $who ? get_userdata( $who['user_id'] ) : false;
		$sub  = $user instanceof WP_User ? self::subject( (int) $user->ID ) : '';
		if ( ! $user instanceof WP_User || '' === $sub ) {
			return new WP_Error( 'vibresa_invalid_token', __( 'The access token is not valid.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
		}
		$out = array( 'sub' => $sub );
		if ( in_array( 'profile', $who['scopes'], true ) ) {
			$out['name'] = wp_strip_all_tags( $user->display_name );
		}
		if ( in_array( 'email', $who['scopes'], true ) ) {
			$out['email'] = $user->user_email;
			/**
			 * Whether this site has PROVEN the user's email address belongs to them.
			 * WordPress itself does not, so the default is false; a site whose
			 * registration confirms addresses can return true.
			 *
			 * @param bool    $verified False.
			 * @param WP_User $user     The user.
			 */
			$out['email_verified'] = true === apply_filters( 'vibresa_signin_email_verified', false, $user );
		}
		// When the person logged in on this site for the sign-in this token comes from (seconds since the epoch).
		if ( $who['auth_time'] > 0 ) {
			$out['auth_time'] = (int) $who['auth_time'];
		}
		$response = new WP_REST_Response( $out, 200 );
		$response->header( 'Cache-Control', 'no-store' );
		return $response;
	}

	/**
	 * GET R: what a signed-in customer can ask for.
	 *
	 * @return WP_REST_Response
	 */
	public static function rest_resource() {
		self::$bearer = null;
		$response     = new WP_REST_Response(
			array(
				'resource'  => self::resource(),
				'abilities' => array_keys( Vibresa_Customer::definitions() ),
			),
			200
		);
		$response->header( 'Cache-Control', 'no-store' );
		return $response;
	}

	// ── enrolment (Vibresa -> this site, signed) ──────────────────────────

	/**
	 * POST /signin/clients: replaces the list of client documents that may
	 * sign people in. The request is signed with the shared secret
	 * (Vibresa_Signature::verify is the permission callback).
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function rest_enrol( WP_REST_Request $request ) {
		try {
			return self::enrol( $request );
		} finally {
			Vibresa_Signature::reset();
		}
	}

	/**
	 * The body of rest_enrol().
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	private static function enrol( WP_REST_Request $request ) {
		if ( ! Vibresa_Signature::current_request_verified() ) {
			return new WP_Error( 'vibresa_bad_signature', __( 'Request signature not accepted.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
		}
		$body = json_decode( (string) $request->get_body(), true );
		$ids  = ( is_array( $body ) && isset( $body['client_ids'] ) && is_array( $body['client_ids'] ) ) ? array_values( $body['client_ids'] ) : null;
		if ( null === $ids || count( $ids ) > Vibresa_Signin_Clients::MAX || count( $ids ) !== count( array_unique( array_filter( $ids, 'is_string' ) ) ) ) {
			return new WP_Error( 'vibresa_invalid_input', __( 'client_ids must be a list of up to 5 different client document addresses.', 'vibresa-chat-apps' ), array( 'status' => 400 ) );
		}

		$reasons = array();
		$clients = array();
		foreach ( $ids as $id ) {
			$client = Vibresa_Signin_Clients::read( $id );
			if ( is_array( $client ) ) {
				$clients[] = $client;
			} else {
				$reasons[ $id ] = (string) $client;
			}
		}
		if ( $reasons ) {
			return new WP_Error(
				'vibresa_client_refused',
				__( 'A client document was refused. Nothing was changed.', 'vibresa-chat-apps' ),
				array(
					'status'  => 400,
					'reasons' => $reasons,
				)
			);
		}

		$test = Vibresa_Signature::current_request_is_test();
		if ( ! $test ) {
			Vibresa_Signin_Clients::replace( $ids );
			foreach ( $clients as $client ) {
				Vibresa_Signin_Clients::remember( $client );
			}
		}
		$out = array(
			'ok'         => true,
			'client_ids' => $ids,
		);
		if ( $test ) {
			$out['test'] = true;
		}
		$response = new WP_REST_Response( $out, 200 );
		$response->header( 'Cache-Control', 'no-store' );
		return $response;
	}

	// ── the token endpoint ────────────────────────────────────────────────

	/**
	 * An OAuth error answer (RFC 6749 section 5.2).
	 *
	 * @param string $error  Error code.
	 * @param int    $status HTTP status.
	 * @param string $why    A short description for the client's developer. Never a secret.
	 * @return WP_REST_Response
	 */
	private static function oauth_error( $error, $status = 400, $why = '' ) {
		$body = array( 'error' => $error );
		if ( '' !== $why ) {
			$body['error_description'] = $why;
		}
		$response = new WP_REST_Response( $body, $status );
		$response->header( 'Cache-Control', 'no-store' );
		$response->header( 'Pragma', 'no-cache' );
		return $response;
	}

	/**
	 * The form fields of a token or revocation request. Null when the body
	 * is not a form, is too large, or repeats a field (RFC 6749 section 3.2).
	 *
	 * @param WP_REST_Request $request Request.
	 * @return array|null
	 */
	private static function form( WP_REST_Request $request ) {
		if ( false === stripos( (string) $request->get_header( 'content-type' ), 'application/x-www-form-urlencoded' ) ) {
			return null;
		}
		$body = (string) $request->get_body();
		if ( strlen( $body ) > 16384 ) {
			return null;
		}
		$out = array();
		foreach ( explode( '&', $body ) as $pair ) {
			if ( '' === $pair ) {
				continue;
			}
			$parts = explode( '=', $pair, 2 );
			$name  = urldecode( $parts[0] );
			if ( isset( $out[ $name ] ) ) {
				return null;
			}
			$out[ $name ] = isset( $parts[1] ) ? urldecode( $parts[1] ) : '';
		}
		return $out;
	}

	/**
	 * Whether a parsed assertion is signed by one of the client's keys.
	 *
	 * @param array       $jwt  From Vibresa_Signin_Jose::parse().
	 * @param array       $keys The client's keys.
	 * @param string|null $kid  The key the assertion names.
	 * @return bool
	 */
	private static function signed_by( $jwt, $keys, $kid ) {
		foreach ( (array) $keys as $key ) {
			if ( null !== $kid && isset( $key['kid'] ) && '' !== $key['kid'] && $key['kid'] !== $kid ) {
				continue;
			}
			if ( Vibresa_Signin_Jose::verify_es256( $jwt['input'], $jwt['signature'], $key ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Client authentication: private_key_jwt (RFC 7523 section 3).
	 *
	 * @param array $params       The form fields.
	 * @param bool  $may_refetch Whether an unknown key may make the client's document be read again.
	 * @return array|null The client, or null when it did not authenticate.
	 */
	private static function authenticate_client( $params, $may_refetch = true ) {
		if ( ! isset( $params['client_assertion_type'], $params['client_assertion'] ) || self::ASSERTION_TYPE !== $params['client_assertion_type'] ) {
			return null;
		}
		$jwt = Vibresa_Signin_Jose::parse( $params['client_assertion'] );
		if ( null === $jwt ) {
			return null;
		}
		$header = $jwt['header'];
		$claims = $jwt['claims'];
		if ( ! isset( $header['alg'] ) || 'ES256' !== $header['alg'] || isset( $header['crit'] ) ) {
			return null;
		}
		if ( isset( $header['typ'] ) && ! in_array( $header['typ'], array( 'client-authentication+jwt', 'JWT' ), true ) ) {
			return null;
		}
		$client_id = ( isset( $claims['iss'] ) && is_string( $claims['iss'] ) ) ? $claims['iss'] : '';
		if ( '' === $client_id || ! isset( $claims['sub'] ) || $claims['sub'] !== $client_id ) {
			return null;
		}
		if ( isset( $params['client_id'] ) && $params['client_id'] !== $client_id ) {
			return null;
		}
		if ( ! Vibresa_Signin_Clients::is_enrolled( $client_id ) ) {
			return null;
		}

		$kid    = ( isset( $header['kid'] ) && is_string( $header['kid'] ) ) ? $header['kid'] : null;
		$client = Vibresa_Signin_Clients::load( $client_id );
		$signed = is_array( $client ) && self::signed_by( $jwt, $client['keys'], $kid );
		if ( ! $signed && $may_refetch && null !== $kid && ( ! is_array( $client ) || ! in_array( $kid, wp_list_pluck( $client['keys'], 'kid' ), true ) )
			// A key we have not seen: the client may have changed its key. Read its document once more, at most
			// once a minute per client (an assertion naming a made-up key costs nothing to send).
			&& Vibresa_Rate_Limit::hit( 'cimd-kid', md5( $client_id ), 1, MINUTE_IN_SECONDS ) ) {
			$client = Vibresa_Signin_Clients::load( $client_id, true );
			$signed = is_array( $client ) && self::signed_by( $jwt, $client['keys'], $kid );
		}
		if ( ! $signed ) {
			return null;
		}

		// The claims count only now that the signature holds.
		$now = time();
		$aud = isset( $claims['aud'] ) ? $claims['aud'] : null;
		if ( is_array( $aud ) ) {
			$aud = 1 === count( $aud ) ? reset( $aud ) : null;
		}
		if ( ! is_string( $aud ) || ! hash_equals( self::issuer(), $aud ) ) {
			return null;
		}
		$number = static function ( $value ) {
			return is_int( $value ) || is_float( $value );
		};
		if ( ! isset( $claims['exp'] ) || ! $number( $claims['exp'] ) || $claims['exp'] <= $now || $claims['exp'] > $now + self::ASSERTION_LIFE ) {
			return null;
		}
		foreach ( array( 'iat', 'nbf' ) as $name ) {
			if ( isset( $claims[ $name ] ) && ( ! $number( $claims[ $name ] ) || $claims[ $name ] > $now + 60 ) ) {
				return null;
			}
		}
		if ( ! isset( $claims['jti'] ) || ! is_string( $claims['jti'] ) || ! preg_match( '/^[\x21-\x7e]{8,128}$/', $claims['jti'] ) ) {
			return null;
		}
		// Single use: the insert succeeds once.
		$fresh = Vibresa_Signin_Store::put(
			'jti',
			hash( 'sha256', 'jti|' . $client_id . '|' . $claims['jti'] ),
			array(
				'client'  => Vibresa_Signin_Clients::id_hash( $client_id ),
				'expires' => (int) $claims['exp'] + 60,
			)
		);
		return $fresh ? $client : null;
	}

	/**
	 * What every token and revocation request starts with: the form, the
	 * client. (The grant limit comes after the grant, and only for a failed
	 * one: see rest_token().)
	 *
	 * Requests that FAIL client authentication are counted per address
	 * (CLIENT_FAIL_LIMIT a minute, filter vibresa_signin_client_fail_rate_limit).
	 * Past the limit, a failing request from that address is answered 429
	 * instead of invalid_client, and no assertion from it can make the site
	 * read a client's document again. A request that authenticates is never
	 * refused by this count: behind a proxy every caller may share one
	 * address, and a stranger must not be able to stop an app's sign-ins.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return array|WP_REST_Response [ params, client ], or the refusal.
	 */
	private static function client_request( WP_REST_Request $request ) {
		$params = self::form( $request );
		if ( null === $params ) {
			return self::oauth_error( 'invalid_request', 400, 'the body must be a form, and no field may repeat' );
		}
		$limit   = max( 1, (int) apply_filters( 'vibresa_signin_client_fail_rate_limit', self::CLIENT_FAIL_LIMIT ) );
		$address = Vibresa_Rate_Limit::client_ip();
		$client  = self::authenticate_client( $params, Vibresa_Rate_Limit::used( 'signin-client-fail', $address ) < $limit );
		if ( null === $client ) {
			if ( ! Vibresa_Rate_Limit::hit( 'signin-client-fail', $address, $limit, MINUTE_IN_SECONDS ) ) {
				return self::oauth_error( 'temporarily_unavailable', 429, 'too many failed client authentications' );
			}
			return self::oauth_error( 'invalid_client', 401, 'client authentication failed' );
		}
		return array( $params, $client );
	}

	/**
	 * POST I/token.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	public static function rest_token( WP_REST_Request $request ) {
		if ( 1 === wp_rand( 1, 50 ) ) {
			Vibresa_Signin_Store::gc();
		}
		$start = self::client_request( $request );
		if ( $start instanceof WP_REST_Response ) {
			return $start;
		}
		list( $params, $client ) = $start;
		$grant                   = isset( $params['grant_type'] ) ? $params['grant_type'] : '';
		if ( 'authorization_code' === $grant ) {
			return self::count_failed_grant( self::grant_code( $params, $client ), $client );
		}
		if ( 'refresh_token' === $grant ) {
			return self::count_failed_grant( self::grant_refresh( $params, $client ), $client );
		}
		return self::oauth_error( 'unsupported_grant_type' );
	}

	/**
	 * The token endpoint's limit. It counts FAILED grant attempts only (a
	 * code or refresh token that is unknown, used, expired or not matched by
	 * its verifier / redirect URI: invalid_grant), per authenticated client,
	 * and it is applied AFTER the grant was processed: a request that
	 * succeeds is never counted and never refused. Past the limit a failing
	 * request is answered 429 instead of invalid_grant, so the app sees that
	 * it is being fed junk.
	 *
	 * Why not a count of every request: an app exchanges whatever code
	 * arrives at its callback, signed with its real key. Somebody sending
	 * junk codes there would use up a shared allowance, and every
	 * customer's exchange, refresh and sign-out would be refused with it.
	 * An address is no key either: every app's calls come from the same
	 * servers. Revocation is not limited at all (rest_revoke()).
	 *
	 * @param WP_REST_Response $response The grant's answer.
	 * @param array            $client   The authenticated client.
	 * @return WP_REST_Response
	 */
	private static function count_failed_grant( $response, $client ) {
		$body = $response->get_data();
		if ( 400 !== (int) $response->get_status() || ! is_array( $body ) || ! isset( $body['error'] ) || 'invalid_grant' !== $body['error'] ) {
			return $response;
		}
		$limit = (int) apply_filters( 'vibresa_signin_token_rate_limit', self::TOKEN_FAIL_LIMIT );
		if ( ! Vibresa_Rate_Limit::hit( 'signin-token-fail', Vibresa_Signin_Clients::id_hash( $client['client_id'] ), max( 1, $limit ), MINUTE_IN_SECONDS ) ) {
			return self::oauth_error( 'temporarily_unavailable', 429, 'too many failed attempts' );
		}
		return $response;
	}

	/**
	 * Whether a "resource" parameter names this site's resource.
	 *
	 * @param array $params Form fields.
	 * @return bool
	 */
	private static function resource_matches( $params ) {
		return isset( $params['resource'] ) && is_string( $params['resource'] ) && '' !== $params['resource'] && hash_equals( self::resource(), untrailingslashit( $params['resource'] ) );
	}

	/**
	 * The authorization code grant.
	 *
	 * @param array $params Form fields.
	 * @param array $client The authenticated client.
	 * @return WP_REST_Response
	 */
	private static function grant_code( $params, $client ) {
		foreach ( array( 'code', 'redirect_uri', 'code_verifier', 'resource' ) as $name ) {
			if ( ! isset( $params[ $name ] ) || '' === $params[ $name ] ) {
				return self::oauth_error( 'invalid_request', 400, $name . ' is required' );
			}
		}
		if ( ! preg_match( '/^[A-Za-z0-9._~-]{43,128}$/', $params['code_verifier'] ) ) {
			return self::oauth_error( 'invalid_request', 400, 'code_verifier is not a PKCE verifier' );
		}

		$hash      = hash( 'sha256', $params['code'] );
		$challenge = Vibresa_Signin_Jose::b64url_encode( hash( 'sha256', $params['code_verifier'], true ) );
		$holder    = Vibresa_Signin_Clients::id_hash( $client['client_id'] );
		// Spent only by the client it was issued to: another client's attempt changes nothing (and is a replay only
		// for the right client, below).
		$row = Vibresa_Signin_Store::take_code( $hash, $holder, self::CODE_KEEP );
		if ( null === $row ) {
			// Presented twice. The request is ALWAYS denied (RFC 6749 section 4.1.2: "the authorization server
			// MUST deny the request and SHOULD revoke (when possible) all tokens previously issued based on that
			// authorization code"; the used row is kept for CODE_KEEP so this is still seen later).
			// What the first use was given ends ONLY when this request is otherwise the valid one: the same
			// client, the code's redirect URI, and the verifier of its PKCE challenge. OAuth 2.1 draft-17 section
			// 7.5.3: "The authorization server SHOULD NOT revoke any issued tokens when receiving a replayed
			// authorization code that contains invalid parameters. If it were to do so, this would create a
			// denial-of-service opportunity". A used code sits in the browser's history and in logs for a day;
			// whoever reads it there has no verifier, and must not be able to sign its owner out with it.
			$seen = Vibresa_Signin_Store::find( 'code', $hash );
			$was  = null !== $seen ? json_decode( (string) $seen['data'], true ) : null;
			if ( null !== $seen && (int) $seen['used'] > 0
				&& is_array( $was ) && isset( $was['redirect_uri'], $was['challenge'] )
				&& Vibresa_Signin_Clients::id_hash( $client['client_id'] ) === $seen['client']
				&& hash_equals( (string) $was['redirect_uri'], $params['redirect_uri'] )
				&& hash_equals( (string) $was['challenge'], $challenge ) ) {
				Vibresa_Signin_Store::delete_family( $seen['family'] );
				// ...and the person is asked again next time: two parties held this grant.
				Vibresa_Signin_Store::delete_user_client( (int) $seen['user_id'], (string) $seen['client'], 'consent' );
			}
			return self::oauth_error( 'invalid_grant' );
		}

		$data = json_decode( (string) $row['data'], true );
		if ( ! is_array( $data ) || ! isset( $data['redirect_uri'], $data['challenge'], $data['resource'] )
			|| Vibresa_Signin_Clients::id_hash( $client['client_id'] ) !== $row['client']
			|| ! hash_equals( (string) $data['redirect_uri'], $params['redirect_uri'] )
			|| ! hash_equals( (string) $data['challenge'], $challenge ) ) {
			return self::oauth_error( 'invalid_grant' );
		}
		if ( ! self::resource_matches( $params ) || self::resource() !== $data['resource'] ) {
			return self::oauth_error( 'invalid_target', 400, 'resource is not the one this code was issued for' );
		}
		if ( ! self::member( (int) $row['user_id'] ) ) {
			return self::oauth_error( 'invalid_grant' );
		}
		$auth_time = isset( $data['auth_time'] ) ? (int) $data['auth_time'] : 0;
		// The grant is born now: its refresh tokens end at the latest CONSENT_MAX from here.
		return self::issue( $row['family'], (int) $row['user_id'], $row['client'], (string) $row['scope'], (string) $row['scope'], $auth_time, true, time() );
	}

	/**
	 * The refresh token grant: the token is replaced on every use.
	 *
	 * @param array $params Form fields.
	 * @param array $client The authenticated client.
	 * @return WP_REST_Response
	 */
	private static function grant_refresh( $params, $client ) {
		if ( ! isset( $params['refresh_token'] ) || '' === $params['refresh_token'] ) {
			return self::oauth_error( 'invalid_request', 400, 'refresh_token is required' );
		}
		if ( ! self::resource_matches( $params ) ) {
			return self::oauth_error( 'invalid_target', 400, 'resource is required and must be this site\'s resource' );
		}
		$hash   = hash( 'sha256', $params['refresh_token'] );
		$holder = Vibresa_Signin_Clients::id_hash( $client['client_id'] );

		// A narrower scope may be asked for; a wider one never (checked before the token is spent).
		$seen = Vibresa_Signin_Store::find( 'refresh', $hash );
		if ( null === $seen || $seen['client'] !== $holder ) {
			return self::oauth_error( 'invalid_grant' );
		}
		$granted = array_values( array_filter( explode( ' ', (string) $seen['scope'] ) ) );
		$scope   = (string) $seen['scope'];
		if ( isset( $params['scope'] ) && '' !== trim( $params['scope'] ) ) {
			$asked = preg_split( '/\s+/', trim( $params['scope'] ), -1, PREG_SPLIT_NO_EMPTY );
			if ( array_diff( $asked, $granted ) ) {
				return self::oauth_error( 'invalid_scope' );
			}
			$scope = implode( ' ', array_values( array_intersect( $granted, $asked ) ) );
		}

		$row = Vibresa_Signin_Store::rotate( $hash, $holder, self::USED_KEEP );
		if ( null === $row ) {
			// Used before (or expired). A used token presented again means two
			// parties hold it: the grant ends for both (RFC 9700 section 2.2.2).
			if ( (int) $seen['used'] > 0 ) {
				Vibresa_Signin_Store::delete_family( $seen['family'] );
				Vibresa_Signin_Store::delete_user_client( (int) $seen['user_id'], (string) $seen['client'], 'consent' );
			}
			return self::oauth_error( 'invalid_grant' );
		}
		$data = json_decode( (string) $row['data'], true );
		if ( ! is_array( $data ) || ! isset( $data['resource'] ) || self::resource() !== $data['resource'] || ! self::member( (int) $row['user_id'] ) ) {
			Vibresa_Signin_Store::delete_family( $row['family'] );
			return self::oauth_error( 'invalid_grant' );
		}
		$auth_time = isset( $data['auth_time'] ) ? (int) $data['auth_time'] : 0;
		// When the grant was born (the code's exchange). A token issued before 0.7.1 has no birth: the login it
		// rests on is older still, so that is its birth (the end comes sooner, never later).
		$born = isset( $data['born'] ) ? (int) $data['born'] : $auth_time;
		if ( $born <= 0 ) {
			$born = time();
		}
		if ( $born + self::CONSENT_MAX <= time() ) {
			// However often it was refreshed, a grant ends CONSENT_MAX after it was born.
			Vibresa_Signin_Store::delete_family( $row['family'] );
			return self::oauth_error( 'invalid_grant' );
		}
		return self::issue( $row['family'], (int) $row['user_id'], $row['client'], (string) $row['scope'], $scope, $auth_time, false, $born );
	}

	/**
	 * Issues an access token and a refresh token in a family.
	 *
	 * @param string $family        Family id.
	 * @param int    $user_id       User id.
	 * @param string $client        Hash of the client id.
	 * @param string $scope         The grant's scope (the refresh token keeps it).
	 * @param string $access_scope  The access token's scope (the same, or narrower).
	 * @param int    $auth_time     When the person logged in on this site for this grant (it stays with the grant).
	 * @param bool   $say_auth_time Whether the answer carries auth_time (the authorization_code grant does).
	 * @param int    $born          When the grant was born (the code's exchange; it stays with the grant).
	 * @return WP_REST_Response
	 */
	private static function issue( $family, $user_id, $client, $scope, $access_scope, $auth_time, $say_auth_time, $born ) {
		$now     = time();
		$access  = 'vsa_' . bin2hex( random_bytes( 32 ) );
		$refresh = 'vsr_' . bin2hex( random_bytes( 32 ) );
		// The grant's absolute end (0.7.1): rotation renews the 30 days, never past CONSENT_MAX from its birth.
		$end     = (int) $born + self::CONSENT_MAX;
		$a_end   = min( $now + self::ACCESS_TTL, $end );
		$data    = wp_json_encode(
			array(
				'resource'  => self::resource(),
				'auth_time' => (int) $auth_time,
				'born'      => (int) $born,
			)
		);
		$base    = array(
			'family'  => $family,
			'user_id' => $user_id,
			'client'  => $client,
			'data'    => $data,
		);
		$stored  = Vibresa_Signin_Store::put(
			'access',
			hash( 'sha256', $access ),
			array_merge(
				$base,
				array(
					'scope'   => $access_scope,
					'expires' => $a_end,
				)
			)
		) && Vibresa_Signin_Store::put(
			'refresh',
			hash( 'sha256', $refresh ),
			array_merge(
				$base,
				array(
					'scope'   => $scope,
					'expires' => min( $now + self::REFRESH_TTL, $end ),
				)
			)
		);
		if ( ! $stored ) {
			Vibresa_Signin_Store::delete_family( $family );
			return self::oauth_error( 'server_error', 500 );
		}
		$body = array(
			'access_token'  => $access,
			'token_type'    => 'Bearer',
			'expires_in'    => max( 1, $a_end - $now ),
			'refresh_token' => $refresh,
			'scope'         => $access_scope,
		);
		if ( $say_auth_time && $auth_time > 0 ) {
			// Not an ID Token (there is no "openid" scope): a plain member of this answer, which the app receives
			// straight from this endpoint over TLS. It is how the app checks a "prompt=login" / "max_age" it sent.
			$body['auth_time'] = (int) $auth_time;
		}
		$response = new WP_REST_Response( $body, 200 );
		$response->header( 'Cache-Control', 'no-store' );
		$response->header( 'Pragma', 'no-cache' );
		return $response;
	}

	/**
	 * POST I/revoke (RFC 7009): ends every token of the family a token of
	 * this client belongs to. The remembered consent stays.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	public static function rest_revoke( WP_REST_Request $request ) {
		// No limit here, on purpose: a refused revocation leaves a signed-out person's tokens alive, which is
		// worse than what it costs (two indexed lookups, for a client that has already proved itself).
		$start = self::client_request( $request );
		if ( $start instanceof WP_REST_Response ) {
			return $start;
		}
		list( $params, $client ) = $start;
		if ( ! isset( $params['token'] ) || '' === $params['token'] ) {
			return self::oauth_error( 'invalid_request', 400, 'token is required' );
		}
		$hash   = hash( 'sha256', $params['token'] );
		$holder = Vibresa_Signin_Clients::id_hash( $client['client_id'] );
		foreach ( array( 'refresh', 'access' ) as $kind ) {
			$row = Vibresa_Signin_Store::find( $kind, $hash );
			if ( null !== $row && $row['client'] === $holder ) {
				// This site's revocation policy (RFC 7009 section 2.1 leaves "related tokens and the underlying
				// authorization grant" to the server): whichever token is presented, every access and refresh
				// token of its family ends at once. What the person ALLOWED this app is not a token and stays:
				// it ends by the person's Withdraw, a password change, a replayed code or refresh token, a change
				// of the app's keys or address, or its own expiry. An app that signed the person out and wants
				// them present next time asks for it (prompt=login / max_age) and checks auth_time.
				Vibresa_Signin_Store::delete_family( $row['family'] );
				break;
			}
		}
		// The same answer whether or not the token was known (RFC 7009 section 2.2).
		$response = new WP_REST_Response( new stdClass(), 200 );
		$response->header( 'Cache-Control', 'no-store' );
		return $response;
	}

	// ── the authorization endpoint and the consent page ───────────────────

	/**
	 * Handles <home>/?vibresa_signin=authorize.
	 */
	public static function maybe_authorize() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing only; the decision (POST) is nonce-checked below.
		if ( ! isset( $_GET[ self::QUERY_VAR ] ) || ! is_string( $_GET[ self::QUERY_VAR ] ) || 'authorize' !== sanitize_key( wp_unslash( $_GET[ self::QUERY_VAR ] ) ) ) {
			return;
		}

		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- the constant page-caching plugins read; it is theirs, not ours.
			define( 'DONOTCACHEPAGE', true );
		}
		// Every page and every redirect of this door: not cached, not framed, no Referer sent onwards.
		self::no_store();
		header( 'X-Frame-Options: DENY' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Robots-Tag: noindex, nofollow' );

		if ( ! self::enabled() ) {
			self::error_page( 404, __( 'Sign-in with this site is not available.', 'vibresa-chat-apps' ) );
		}
		// A logged-in person has their own count: every request of theirs is counted.
		// A browser nobody is logged in on is counted per address, and one address is often many people (a
		// proxy, a CDN, an office, a mobile network). So for it the limit lives ONLY where a request is refused
		// anyway (refused(): an error page, or an error that would go back to the app): refusals are what is
		// counted, and a used-up address turns further refusals into the 429 page. A whole, valid request is
		// never counted and never stopped: it goes on to the login page whatever the others at that address did.
		$limit = max( 1, (int) apply_filters( 'vibresa_signin_authorize_rate_limit', self::AUTHORIZE_LIMIT ) );
		if ( ! is_user_logged_in() ) {
			self::$anonymous = array( Vibresa_Rate_Limit::client_ip(), $limit );
		} elseif ( ! Vibresa_Rate_Limit::hit( 'signin-authorize', 'user|' . get_current_user_id(), $limit, MINUTE_IN_SECONDS ) ) {
			self::error_page( 429, __( 'Too many requests. Please try again in a minute.', 'vibresa-chat-apps' ) );
		}

		$method       = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		self::$posted = 'POST' === $method;
		if ( self::$posted ) {
			// The request travels through the consent form as one base64url field, so no
			// character of it can change on the way. The nonce is checked below, after the
			// request is known (its action is bound to the request).
			// phpcs:ignore WordPress.Security.NonceVerification.Missing
			$packed  = isset( $_POST['request'] ) && is_string( $_POST['request'] ) ? sanitize_text_field( wp_unslash( $_POST['request'] ) ) : '';
			$decoded = Vibresa_Signin_Jose::b64url_decode( $packed );
			$request = self::read_request( false !== $decoded ? json_decode( $decoded, true ) : null, false );
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- each mark carries its own keyed check (read_reauth(), account_chosen()).
			$marks = self::read_marks( $_POST );
		} elseif ( 'GET' === $method ) {
			if ( self::query_repeats() ) {
				self::error_page( 400, __( 'This sign-in link is not valid.', 'vibresa-chat-apps' ) );
			}
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- an OAuth authorization request; every field is validated below.
			$request = self::read_request( $_GET, true );
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- each mark carries its own keyed check (read_reauth(), account_chosen()).
			$marks = self::read_marks( $_GET );
		} else {
			self::error_page( 405, __( 'This sign-in link is not valid.', 'vibresa-chat-apps' ) );
		}
		if ( null === $request ) {
			self::error_page( 400, __( 'This sign-in link is not valid.', 'vibresa-chat-apps' ) );
		}

		// 1. Who is asking, and where may the answer go. Until both are known,
		// a refusal is a page here and never a redirect (RFC 6749 section 4.1.2.1).
		$client = Vibresa_Signin_Clients::load( $request['client_id'] );
		if ( ! is_array( $client ) ) {
			self::error_page( 400, __( 'This app is not allowed to sign people in on this site.', 'vibresa-chat-apps' ) );
		}
		if ( '' === $request['redirect_uri'] || ! in_array( $request['redirect_uri'], $client['redirect_uris'], true ) ) {
			self::error_page( 400, __( 'This app is not allowed to sign people in on this site.', 'vibresa-chat-apps' ) );
		}

		// 2. The request itself. Refusals go back to the app, with state and iss (RFC 9207 section 2).
		if ( 'code' !== $request['response_type'] ) {
			self::back( $request, array( 'error' => 'unsupported_response_type' ) );
		}
		if ( 'S256' !== $request['code_challenge_method'] || ! preg_match( '/^[A-Za-z0-9_-]{43}$/', $request['code_challenge'] ) ) {
			self::back( $request, array( 'error' => 'invalid_request' ) );
		}
		if ( '' === $request['resource'] || untrailingslashit( $request['resource'] ) !== self::resource() ) {
			self::back( $request, array( 'error' => 'invalid_target' ) );
		}
		$scopes = array_values( array_intersect( self::scopes(), preg_split( '/\s+/', trim( $request['scope'] ), -1, PREG_SPLIT_NO_EMPTY ) ) );
		if ( ! $scopes ) {
			$scopes = array( 'email', 'profile' );
		}

		// prompt and max_age, with the meaning OpenID Connect Core 1.0 section 3.1.2.1 gives them.
		// "none" with any other value is an error; so is a value this site does not know.
		$prompt = preg_split( '/\s+/', trim( $request['prompt'] ), -1, PREG_SPLIT_NO_EMPTY );
		if ( array_diff( $prompt, array( 'none', 'consent', 'login', 'select_account' ) ) || ( in_array( 'none', $prompt, true ) && count( $prompt ) > 1 ) ) {
			self::back( $request, array( 'error' => 'invalid_request' ) );
		}
		$max_age = null;
		if ( '' !== $request['max_age'] ) {
			if ( ! preg_match( '/^[0-9]{1,9}$/', $request['max_age'] ) ) {
				self::back( $request, array( 'error' => 'invalid_request' ) );
			}
			$max_age = (int) $request['max_age'];
		}
		$silent_only = in_array( 'none', $prompt, true );
		// "max_age=0 is equivalent to prompt=login" (section 3.1.2.1).
		$force_login = in_array( 'login', $prompt, true ) || 0 === $max_age;
		$must_ask    = in_array( 'consent', $prompt, true );
		$pick        = in_array( 'select_account', $prompt, true );

		// 3. The person. Their password is typed on this site's own login page.
		if ( ! is_user_logged_in() ) {
			if ( self::$posted ) {
				self::error_page( 403, __( 'You are no longer logged in. Go back to the app and try again.', 'vibresa-chat-apps' ) );
			}
			if ( $silent_only ) {
				self::back( $request, array( 'error' => 'login_required' ) );
			}
			// The login they are about to do IS the fresh login and the choice of account. The way back says
			// when it was asked for, so the same request does not send them to the login page a second time.
			$extra = array();
			if ( $force_login || null !== $max_age ) {
				$extra['vibresa_reauth'] = self::reauth_mark( $request, 1, '' );
			}
			if ( $pick ) {
				$extra['vibresa_account'] = self::account_mark( $request, 'o', 0, '' );
			}
			wp_safe_redirect( wp_login_url( self::request_url( $request, $extra ) ) );
			exit;
		}
		$user                        = wp_get_current_user();
		list( $session, $auth_time ) = self::session();
		// Multisite: logged in on the network, but not a member of THIS site. Nothing to sign in with here.
		if ( ! self::member( (int) $user->ID ) ) {
			self::back( $request, array( 'error' => 'access_denied' ) );
		}

		// Logging in again (prompt=login, max_age). "Fresh" is decided by THIS site's record of the login the
		// browser's session rests on: it must be another session than the one that was sent to log in, created
		// no earlier than the moment this site asked. The mark in the URL is keyed with a secret of this site
		// and bound to this request, so an app cannot write one.
		$asked = self::read_reauth( $marks['reauth'], $request );
		$fresh = null !== $asked && $auth_time > 0 && $auth_time >= $asked['t'] && ! hash_equals( $asked['left'], self::session_print( $session ) );
		$stale = null !== $max_age && $max_age > 0 && time() - $auth_time > $max_age;
		if ( 0 === $auth_time || $stale || ( $force_login && ! $fresh ) ) {
			// No page can be shown (prompt=none), or this is the consent form coming back without a login that is
			// fresh enough (its mark was removed, or the page stayed open past MARK_TTL): the app is told.
			if ( $silent_only || self::$posted ) {
				self::back( $request, array( 'error' => 'login_required' ) );
			}
			// They were sent to log in and came back without a new login: once more, then the app is told
			// (section 3.1.2.1: "If it cannot reauthenticate the End-User, it MUST return an error").
			$round = null !== $asked ? $asked['n'] + 1 : 1;
			if ( $round > self::REAUTH_TRIES ) {
				self::back( $request, array( 'error' => 'login_required' ) );
			}
			// reauth=1: the login page asks for the password although the browser is logged in.
			wp_safe_redirect( wp_login_url( self::request_url( $request, array( 'vibresa_reauth' => self::reauth_mark( $request, $round, $session ) ) ), true ) );
			exit;
		}

		// Which account (prompt=select_account). Having just logged in for this request is a choice already.
		if ( $pick && ! $fresh && ! self::account_chosen( $marks['account'], $request, (int) $user->ID, $session ) ) {
			// The consent form coming back without the choice it was shown after: there is no choice in hand and a
			// form's answer cannot ask for one ("If it cannot obtain an account selection choice made by the
			// End-User, it MUST return an error, typically account_selection_required", section 3.1.2.1).
			if ( self::$posted ) {
				self::back( $request, array( 'error' => 'account_selection_required' ) );
			}
			self::account_page( $request, $client, $user, $session );
		}

		$action = 'vibresa_signin_consent_' . hash( 'sha256', (string) wp_json_encode( array( $request, $scopes ) ) );

		if ( ! self::$posted ) {
			// The same person, the same app, nothing more than they already allowed: no page.
			// Everything above was checked for THIS request, the person is logged in on this
			// site now, and the answer goes to the app's own registered address only.
			if ( ! $must_ask ) {
				if ( self::remembered( (int) $user->ID, $client, $request, $scopes ) ) {
					self::send_code( $request, $client, (int) $user->ID, $scopes, $auth_time );
				}
				if ( $silent_only ) {
					self::back( $request, array( 'error' => 'consent_required' ) );
				}
			}
			self::consent_page( $request, $client, $user, $scopes, $action, $marks, $session );
		}

		// 4. The decision.
		$nonce = isset( $_POST['_vibresa_nonce'] ) && is_string( $_POST['_vibresa_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_vibresa_nonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, $action ) ) {
			self::error_page( 403, __( 'This page expired. Go back to the app and try again.', 'vibresa-chat-apps' ) );
		}
		$decision = isset( $_POST['decision'] ) && is_string( $_POST['decision'] ) ? sanitize_key( wp_unslash( $_POST['decision'] ) ) : '';
		if ( 'allow' !== $decision ) {
			self::back( $request, array( 'error' => 'access_denied' ) );
		}
		self::remember( (int) $user->ID, $client, $request, $scopes );
		self::send_code( $request, $client, (int) $user->ID, $scopes, $auth_time );
	}

	/**
	 * The login this browser's session rests on: its session token, and when
	 * WordPress created it (the moment the person logged in). 0 when the
	 * login in hand has no session WordPress knows.
	 *
	 * @return array [ string token, int login time ].
	 */
	private static function session() {
		$token = function_exists( 'wp_get_session_token' ) ? (string) wp_get_session_token() : '';
		if ( '' === $token || ! class_exists( 'WP_Session_Tokens' ) ) {
			return array( '', 0 );
		}
		$row   = WP_Session_Tokens::get_instance( get_current_user_id() )->get( $token );
		$login = ( is_array( $row ) && isset( $row['login'] ) ) ? (int) $row['login'] : 0;
		return array( $token, $login > 0 ? $login : 0 );
	}

	/**
	 * A keyed hash only this site can make.
	 *
	 * @param string $data What is bound.
	 * @return string 64 hex characters.
	 */
	private static function mac( $data ) {
		return hash_hmac( 'sha256', $data, wp_salt( 'auth' ) );
	}

	/**
	 * A fingerprint of an authorization request (state and client id among its fields).
	 *
	 * @param array $request Request.
	 * @return string SHA-256 hex.
	 */
	private static function request_print( $request ) {
		return hash( 'sha256', (string) wp_json_encode( $request ) );
	}

	/**
	 * The two marks this door adds to its OWN address while a request is on
	 * its way through the login page. Shape only; each is verified where it
	 * is used.
	 *
	 * @param mixed $raw The query or the form fields.
	 * @return array reauth, account.
	 */
	private static function read_marks( $raw ) {
		$marks = array(
			'reauth'  => '',
			'account' => '',
		);
		foreach ( array_keys( $marks ) as $name ) {
			$value = ( is_array( $raw ) && isset( $raw[ 'vibresa_' . $name ] ) ) ? $raw[ 'vibresa_' . $name ] : '';
			if ( is_string( $value ) && preg_match( '/^[a-z0-9.]{1,200}$/', $value ) ) {
				$marks[ $name ] = $value;
			}
		}
		return $marks;
	}

	/**
	 * "A new login was asked for at this moment, for this request, of the
	 * browser that held THIS session": time, which trip to the login page
	 * this is, a print of the session in hand ('' when nobody was logged
	 * in), and the keyed hash of all three with the request.
	 *
	 * The session is in it because a time alone is one second wide: a login
	 * made in the same second as the mark, but BEFORE it, would pass as the
	 * new one. A new login always makes a new session, so the login that
	 * answers this mark must be in another session than the one named here.
	 *
	 * @param array  $request Request.
	 * @param int    $round   1 or 2.
	 * @param string $session The session token in hand ('' when nobody is logged in).
	 * @return string
	 */
	private static function reauth_mark( $request, $round, $session ) {
		$t     = time();
		$round = (int) $round;
		$left  = self::session_print( $session );
		return $t . '.' . $round . '.' . $left . '.' . self::mac( 'reauth|' . $t . '|' . $round . '|' . $left . '|' . self::request_print( $request ) );
	}

	/**
	 * Reads a reauth mark: made by this site, for this request, not older than MARK_TTL.
	 *
	 * @param string $mark    The mark.
	 * @param array  $request Request.
	 * @return array|null t (when the login was asked for), n (the trip), left (the print of the session that was asked). Null when it is not one.
	 */
	private static function read_reauth( $mark, $request ) {
		if ( ! preg_match( '/^([1-9][0-9]{0,11})\.([1-9])\.([a-f0-9]{32})\.([a-f0-9]{64})$/', (string) $mark, $m ) ) {
			return null;
		}
		$t = (int) $m[1];
		$n = (int) $m[2];
		if ( ! hash_equals( self::mac( 'reauth|' . $t . '|' . $n . '|' . $m[3] . '|' . self::request_print( $request ) ), $m[4] ) ) {
			return null;
		}
		if ( $t > time() + 60 || $t + self::MARK_TTL < time() ) {
			return null;
		}
		return array(
			't'    => $t,
			'n'    => $n,
			'left' => $m[3],
		);
	}

	/**
	 * A short keyed print of a session token (never the token).
	 *
	 * @param string $session Session token, or ''.
	 * @return string 32 hex characters.
	 */
	private static function session_print( $session ) {
		return substr( self::mac( 'session|' . $session ), 0, 32 );
	}

	/**
	 * "The person chose the account for this request". Two kinds:
	 *   c  they pressed "Continue as ..." in this session (bound to the user and the session);
	 *   o  they pressed "Use another account" (bound to the session they LEFT: it counts
	 *      only in another session, so not logging out after all does not count as a choice).
	 *
	 * @param array  $request Request.
	 * @param string $kind    c or o.
	 * @param int    $user_id The person (kind c).
	 * @param string $session The session token in hand ('' when nobody is logged in).
	 * @return string
	 */
	private static function account_mark( $request, $kind, $user_id, $session ) {
		$t     = time();
		$print = self::request_print( $request );
		if ( 'c' === $kind ) {
			return 'c.' . $t . '.' . self::mac( 'account|c|' . $t . '|' . $print . '|' . (int) $user_id . '|' . $session );
		}
		$left = self::session_print( $session );
		return 'o.' . $t . '.' . $left . '.' . self::mac( 'account|o|' . $t . '|' . $left . '|' . $print );
	}

	/**
	 * Whether an account mark stands for this request, person and session.
	 *
	 * @param string $mark    The mark.
	 * @param array  $request Request.
	 * @param int    $user_id The logged-in person.
	 * @param string $session Their session token.
	 * @return bool
	 */
	private static function account_chosen( $mark, $request, $user_id, $session ) {
		$parts = explode( '.', (string) $mark );
		if ( count( $parts ) < 3 || ! preg_match( '/^[1-9][0-9]{0,11}$/', $parts[1] ) ) {
			return false;
		}
		$t = (int) $parts[1];
		if ( $t > time() + 60 || $t + self::MARK_TTL < time() ) {
			return false;
		}
		$print = self::request_print( $request );
		if ( 'c' === $parts[0] && 3 === count( $parts ) ) {
			return hash_equals( self::mac( 'account|c|' . $t . '|' . $print . '|' . (int) $user_id . '|' . $session ), $parts[2] );
		}
		if ( 'o' === $parts[0] && 4 === count( $parts ) ) {
			return hash_equals( self::mac( 'account|o|' . $t . '|' . $parts[2] . '|' . $print ), $parts[3] )
				&& ! hash_equals( self::session_print( $session ), $parts[2] );
		}
		return false;
	}

	/**
	 * Where "Use another account" goes: WordPress's own logout (its link
	 * carries WordPress's logout nonce), then back to the same request. The
	 * login that follows is a fresh login and a chosen account, and the way
	 * back says so.
	 *
	 * @param array  $request Request.
	 * @param string $session The session token being left.
	 * @return string
	 */
	private static function other_account_url( $request, $session ) {
		return wp_logout_url(
			self::request_url(
				$request,
				array(
					'vibresa_reauth'  => self::reauth_mark( $request, 1, $session ),
					'vibresa_account' => self::account_mark( $request, 'o', 0, $session ),
				)
			)
		);
	}

	/**
	 * Issues the single-use code and sends the browser back to the app. Stops.
	 *
	 * @param array $request   Request.
	 * @param array $client    Client.
	 * @param int   $user_id   The logged-in person.
	 * @param array $scopes    What is granted.
	 * @param int   $auth_time When they logged in on this site (the session this answer rests on).
	 */
	private static function send_code( $request, $client, $user_id, $scopes, $auth_time ) {
		$code   = 'vsc_' . bin2hex( random_bytes( 32 ) );
		$stored = Vibresa_Signin_Store::put(
			'code',
			hash( 'sha256', $code ),
			array(
				'family'  => bin2hex( random_bytes( 16 ) ),
				'user_id' => (int) $user_id,
				'client'  => Vibresa_Signin_Clients::id_hash( $client['client_id'] ),
				'scope'   => implode( ' ', $scopes ),
				'data'    => wp_json_encode(
					array(
						'redirect_uri' => $request['redirect_uri'],
						'challenge'    => $request['code_challenge'],
						'resource'     => self::resource(),
						'auth_time'    => (int) $auth_time,
					)
				),
				'expires' => time() + self::CODE_TTL,
			)
		);
		if ( ! $stored ) {
			self::back( $request, array( 'error' => 'server_error' ) );
		}
		self::back( $request, array( 'code' => $code ) );
	}

	/**
	 * A fingerprint of the keys an app's document publishes. A remembered
	 * consent was given to the app that held THESE keys.
	 *
	 * @param array $client Client.
	 * @return string SHA-256 hex.
	 */
	private static function key_print( $client ) {
		$keys = array();
		foreach ( (array) $client['keys'] as $key ) {
			$keys[] = $key['x'] . '.' . $key['y'];
		}
		sort( $keys );
		return hash( 'sha256', implode( '|', $keys ) );
	}

	/**
	 * The consent row of a person and an app, when it still stands for this
	 * app as it is now: not expired, given to the same redirect URI and the
	 * same keys, and not older than CONSENT_MAX. Null otherwise.
	 *
	 * @param int   $user_id The person.
	 * @param array $client  Client.
	 * @param array $request Request.
	 * @return array|null hash, scopes, at.
	 */
	private static function standing_consent( $user_id, $client, $request ) {
		$hash = Vibresa_Signin_Store::consent_hash( $user_id, Vibresa_Signin_Clients::id_hash( $client['client_id'] ), self::resource() );
		$row  = Vibresa_Signin_Store::live( 'consent', $hash );
		$data = null !== $row ? json_decode( (string) $row['data'], true ) : null;
		if ( null === $row || (int) $row['user_id'] !== (int) $user_id || ! is_array( $data ) || ! isset( $data['redirect_uri'], $data['keys'], $data['at'] ) ) {
			return null;
		}
		if ( ! hash_equals( (string) $data['redirect_uri'], $request['redirect_uri'] ) || ! hash_equals( (string) $data['keys'], self::key_print( $client ) ) ) {
			return null;
		}
		if ( (int) $data['at'] + self::CONSENT_MAX <= time() ) {
			return null;
		}
		return array(
			'hash'   => $hash,
			'scopes' => array_values( array_filter( explode( ' ', (string) $row['scope'] ) ) ),
			'at'     => (int) $data['at'],
		);
	}

	/**
	 * Whether this person already allowed this app everything this request
	 * asks for. A request for MORE than was allowed is not remembered: the
	 * page is shown. Using a consent keeps it for another CONSENT_TTL.
	 *
	 * What skipping the page rests on, and what it does not.
	 *
	 * This site's part (RFC 6749 section 10.2: do not repeat an
	 * authorization automatically for a client that cannot be
	 * authenticated): the answer goes silently only to the exact client,
	 * redirect URI, client keys and resource this person allowed, for no
	 * wider scope. The only clients are enrolled ones, each proves itself
	 * with its private key before a code becomes a token, and the code goes
	 * only to the exact redirect URI its document lists.
	 *
	 * NOT this site's part, and not something the silent answer proves:
	 * whether the person who arrives at the app with the code is the one
	 * who started the request, and which of the app's OWN clients (the chat
	 * host behind it) receives the result. A request the app itself made
	 * carries a state and a PKCE challenge the app does accept, so "the
	 * app drops what it did not ask for" covers only requests the app did
	 * not make. That is the app's duty: it is a proxy between its clients
	 * and this site, and the MCP security best practices ("Confused Deputy
	 * Problem") require such a proxy to obtain its own per-client consent
	 * before it forwards to the third-party authorization server, and to
	 * bind the flow to the browser that started it. This site cannot see
	 * the app's clients and makes no claim about them.
	 *
	 * @param int   $user_id The person.
	 * @param array $client  Client.
	 * @param array $request Request.
	 * @param array $scopes  What this request asks for.
	 * @return bool
	 */
	private static function remembered( $user_id, $client, $request, $scopes ) {
		$consent = self::standing_consent( $user_id, $client, $request );
		if ( null === $consent || array_diff( $scopes, $consent['scopes'] ) ) {
			return false;
		}
		Vibresa_Signin_Store::touch( $consent['hash'], min( time() + self::CONSENT_TTL, $consent['at'] + self::CONSENT_MAX ) );
		return true;
	}

	/**
	 * Remembers that the person pressed Allow. What they allowed before, to
	 * the same app with the same keys and address, is kept beside it.
	 *
	 * @param int   $user_id The person.
	 * @param array $client  Client.
	 * @param array $request Request.
	 * @param array $scopes  What they just allowed.
	 */
	private static function remember( $user_id, $client, $request, $scopes ) {
		$before = self::standing_consent( $user_id, $client, $request );
		$all    = array_values( array_intersect( self::scopes(), array_merge( $scopes, null !== $before ? $before['scopes'] : array() ) ) );
		$holder = Vibresa_Signin_Clients::id_hash( $client['client_id'] );
		Vibresa_Signin_Store::replace(
			'consent',
			Vibresa_Signin_Store::consent_hash( $user_id, $holder, self::resource() ),
			array(
				'user_id' => (int) $user_id,
				'client'  => $holder,
				'scope'   => implode( ' ', $all ),
				'data'    => wp_json_encode(
					array(
						'redirect_uri' => $request['redirect_uri'],
						'keys'         => self::key_print( $client ),
						'at'           => time(),
					)
				),
				'expires' => time() + self::CONSENT_TTL,
			)
		);
	}

	// ── what a person allowed, shown to them (and to an admin), with a way to take it back ──

	/**
	 * The apps a person has allowed, as rows for display: host, when, the withdraw link.
	 *
	 * @param int $user_id The person.
	 * @return array[]
	 */
	private static function allowed_apps( $user_id ) {
		$hosts = array();
		foreach ( Vibresa_Signin_Clients::enrolled() as $client_id ) {
			$hosts[ Vibresa_Signin_Clients::id_hash( $client_id ) ] = strtolower( (string) wp_parse_url( $client_id, PHP_URL_HOST ) );
		}
		$out = array();
		foreach ( Vibresa_Signin_Store::consents_of( $user_id ) as $row ) {
			$data  = json_decode( (string) $row['data'], true );
			$out[] = array(
				'host'   => isset( $hosts[ $row['client'] ] ) ? $hosts[ $row['client'] ] : __( 'an app that is no longer connected', 'vibresa-chat-apps' ),
				'at'     => is_array( $data ) && isset( $data['at'] ) ? (int) $data['at'] : 0,
				'scopes' => array_values( array_filter( explode( ' ', (string) $row['scope'] ) ) ),
				// No nonce in the link: the link only opens the page that ASKS. The nonce is in that page's form.
				'link'   => add_query_arg(
					array(
						'action' => 'vibresa_signin_withdraw',
						'user'   => (int) $user_id,
						'app'    => $row['client'],
					),
					admin_url( 'admin-post.php' )
				),
			);
		}
		return $out;
	}

	/**
	 * The list itself (shared by the profile screen and My account).
	 *
	 * @param int $user_id The person.
	 */
	private static function allowed_apps_list( $user_id ) {
		$apps = self::allowed_apps( $user_id );
		if ( ! $apps ) {
			echo '<p>' . esc_html__( 'No app is allowed to sign in with this account.', 'vibresa-chat-apps' ) . '</p>';
			return;
		}
		echo '<ul class="vibresa-signin-apps">';
		foreach ( $apps as $app ) {
			$sees = self::scope_words( $app['scopes'] );
			echo '<li><strong>' . esc_html( $app['host'] ) . '</strong> ';
			echo esc_html(
				sprintf(
					/* translators: 1: what the app may see, such as "name, email address", 2: date. */
					__( 'may see: %1$s. Allowed on %2$s.', 'vibresa-chat-apps' ),
					implode( ', ', $sees ),
					$app['at'] ? wp_date( get_option( 'date_format' ), $app['at'] ) : ''
				)
			);
			echo ' <a class="vibresa-signin-withdraw" href="' . esc_url( $app['link'] ) . '">' . esc_html__( 'Withdraw', 'vibresa-chat-apps' ) . '</a></li>';
		}
		echo '</ul>';
	}

	/**
	 * What a list of scopes lets an app see, in words.
	 *
	 * @param string[] $scopes Scopes.
	 * @return string[]
	 */
	private static function scope_words( $scopes ) {
		$words = array(
			'profile' => __( 'name', 'vibresa-chat-apps' ),
			'email'   => __( 'email address', 'vibresa-chat-apps' ),
			'orders'  => __( 'orders', 'vibresa-chat-apps' ),
		);
		$out   = array();
		foreach ( $scopes as $scope ) {
			if ( isset( $words[ $scope ] ) ) {
				$out[] = $words[ $scope ];
			}
		}
		return $out;
	}

	// ── Tools > Export / Erase Personal Data ──────────────────────────────

	/**
	 * The id the apps know this person by, if one was ever made. Reads only: subject() would make one.
	 *
	 * @param int $user_id WordPress user id.
	 * @return string 32 hex characters, or ''.
	 */
	private static function existing_subject( $user_id ) {
		foreach ( self::subject_rows( $user_id ) as $row ) {
			if ( is_string( $row['meta_value'] ) && preg_match( '/^[a-f0-9]{32}$/', $row['meta_value'] ) ) {
				return $row['meta_value'];
			}
		}
		return '';
	}

	/**
	 * Registers the exporter.
	 *
	 * @param array $exporters Exporters.
	 * @return array
	 */
	public static function register_exporter( $exporters ) {
		$exporters['vibresa-chat-apps-signin'] = array(
			'exporter_friendly_name' => __( 'Apps signed in with this account', 'vibresa-chat-apps' ),
			'callback'               => array( __CLASS__, 'export_personal_data' ),
		);
		return $exporters;
	}

	/**
	 * Registers the eraser.
	 *
	 * @param array $erasers Erasers.
	 * @return array
	 */
	public static function register_eraser( $erasers ) {
		$erasers['vibresa-chat-apps-signin'] = array(
			'eraser_friendly_name' => __( 'Apps signed in with this account', 'vibresa-chat-apps' ),
			'callback'             => array( __CLASS__, 'erase_personal_data' ),
		);
		return $erasers;
	}

	/**
	 * Exports, for the account with this email address: the id the apps know them by, and each app they allowed (its
	 * address, what it may see, when). Key fingerprints are not exported: they identify nothing and open nothing.
	 *
	 * @param string $email Email address.
	 * @param int    $page  Page (one page holds everything).
	 * @return array
	 */
	public static function export_personal_data( $email, $page = 1 ) {
		unset( $page );
		$user  = get_user_by( 'email', (string) $email );
		$items = array();
		if ( $user instanceof WP_User ) {
			$group   = __( 'Apps signed in with this account', 'vibresa-chat-apps' );
			$subject = self::existing_subject( (int) $user->ID );
			if ( '' !== $subject ) {
				$items[] = array(
					'group_id'    => 'vibresa-signin',
					'group_label' => $group,
					'item_id'     => 'vibresa-signin-id',
					'data'        => array(
						array(
							'name'  => __( 'ID given to apps', 'vibresa-chat-apps' ),
							'value' => $subject,
						),
					),
				);
			}
			foreach ( self::allowed_apps( (int) $user->ID ) as $i => $app ) {
				$items[] = array(
					'group_id'    => 'vibresa-signin',
					'group_label' => $group,
					'item_id'     => 'vibresa-signin-app-' . $i,
					'data'        => array(
						array(
							'name'  => __( 'App', 'vibresa-chat-apps' ),
							'value' => $app['host'],
						),
						array(
							'name'  => __( 'May see', 'vibresa-chat-apps' ),
							'value' => implode( ', ', self::scope_words( $app['scopes'] ) ),
						),
						array(
							'name'  => __( 'Allowed on', 'vibresa-chat-apps' ),
							'value' => $app['at'] ? gmdate( 'Y-m-d H:i:s', $app['at'] ) : '',
						),
					),
				);
			}
		}
		return array(
			'data' => $items,
			'done' => true,
		);
	}

	/**
	 * Erases, for the account with this email address, every sign-in record (each app is signed out and must ask again)
	 * and the id the apps knew them by (an app that signs them in later sees a new person).
	 *
	 * @param string $email Email address.
	 * @param int    $page  Page (one pass erases everything).
	 * @return array
	 */
	public static function erase_personal_data( $email, $page = 1 ) {
		unset( $page );
		$user     = get_user_by( 'email', (string) $email );
		$removed  = false;
		$messages = array();
		if ( $user instanceof WP_User ) {
			$user_id = (int) $user->ID;
			if ( Vibresa_Signin_Store::count_user( $user_id ) > 0 ) {
				Vibresa_Signin_Store::delete_user( $user_id );
				$removed    = true;
				$messages[] = __( 'Every app signed in with this account was signed out and will have to ask again.', 'vibresa-chat-apps' );
			}
			if ( self::subject_rows( $user_id ) ) {
				delete_user_meta( $user_id, self::SUBJECT_META );
				$removed    = true;
				$messages[] = __( 'The ID given to apps was removed. An app this person signs in to again sees a new ID.', 'vibresa-chat-apps' );
			}
		}
		return array(
			'items_removed'  => $removed,
			'items_retained' => false,
			'messages'       => $messages,
			'done'           => true,
		);
	}

	/**
	 * Users > Profile (the person themselves) and Users > Edit (an admin).
	 *
	 * @param WP_User $user The profile shown.
	 */
	public static function profile_section( $user ) {
		if ( ! $user instanceof WP_User || ! self::switch_on() || ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}
		echo '<h2 id="vibresa-signin">' . esc_html__( 'Apps signed in with this account', 'vibresa-chat-apps' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Apps that were allowed to sign in with this account on this site. Withdraw signs the app out and makes it ask again.', 'vibresa-chat-apps' ) . '</p>';
		self::allowed_apps_list( (int) $user->ID );
	}

	/**
	 * WooCommerce > My account (the dashboard tab).
	 */
	public static function account_section() {
		if ( ! is_user_logged_in() || ! self::switch_on() ) {
			return;
		}
		echo '<h3 id="vibresa-signin">' . esc_html__( 'Apps signed in with your account', 'vibresa-chat-apps' ) . '</h3>';
		self::allowed_apps_list( get_current_user_id() );
	}

	/**
	 * Withdraw (admin-post.php?action=vibresa_signin_withdraw): the person
	 * themselves, or someone who may edit that user. Ends the consent AND
	 * every token that app holds for the person.
	 *
	 * A GET changes nothing (RFC 9110 section 9.2.1: GET is a safe method,
	 * "the client does not request, and does not expect, any state change"):
	 * it shows a page that asks, whose form POSTs here with the nonce. Only
	 * that POST withdraws.
	 */
	public static function handle_withdraw() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read to build the nonce action; check_admin_referer() follows before anything changes.
		$user_id = isset( $_REQUEST['user'] ) ? absint( wp_unslash( $_REQUEST['user'] ) ) : 0;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- as above.
		$app = isset( $_REQUEST['app'] ) && is_string( $_REQUEST['app'] ) ? sanitize_key( wp_unslash( $_REQUEST['app'] ) ) : '';
		if ( ! is_user_logged_in() || $user_id <= 0 || ! preg_match( '/^[a-f0-9]{64}$/', $app ) || ! current_user_can( 'edit_user', $user_id ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'vibresa-chat-apps' ), 403 );
		}
		$action = 'vibresa_signin_withdraw_' . $user_id . '_' . $app;
		$home   = get_current_user_id() === $user_id ? get_edit_profile_url( $user_id ) : admin_url( 'user-edit.php?user_id=' . $user_id );

		if ( 'POST' !== $method ) {
			$host = '';
			foreach ( Vibresa_Signin_Clients::enrolled() as $client_id ) {
				if ( Vibresa_Signin_Clients::id_hash( $client_id ) === $app ) {
					$host = strtolower( (string) wp_parse_url( $client_id, PHP_URL_HOST ) );
				}
			}
			// Where the person came from, when the browser said so and it is on this site; else their profile.
			// (wp_validate_redirect() hands an EMPTY address back as it came, not the fallback: no Referer
			// must not become "nowhere".)
			$from = wp_get_referer();
			$back = ( is_string( $from ) && '' !== $from ) ? wp_validate_redirect( $from, $home ) : $home;
			if ( '' === $back ) {
				$back = $home;
			}
			$page = '<h1>' . esc_html__( 'Withdraw this app?', 'vibresa-chat-apps' ) . '</h1>'
				. '<p>' . esc_html(
					sprintf(
						/* translators: %s: the app's host name. */
						__( '%s will be signed out of this account and will have to ask again before it can sign in with it.', 'vibresa-chat-apps' ),
						'' !== $host ? $host : __( 'The app', 'vibresa-chat-apps' )
					)
				) . '</p>'
				. '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">'
				. '<input type="hidden" name="action" value="vibresa_signin_withdraw" />'
				. '<input type="hidden" name="user" value="' . esc_attr( (string) $user_id ) . '" />'
				. '<input type="hidden" name="app" value="' . esc_attr( $app ) . '" />'
				. '<input type="hidden" name="back" value="' . esc_attr( $back ) . '" />'
				. wp_nonce_field( $action, '_wpnonce', false, false )
				. '<p><button type="submit" class="button button-primary">' . esc_html__( 'Withdraw', 'vibresa-chat-apps' ) . '</button> '
				. '<a href="' . esc_url( $back ) . '">' . esc_html__( 'Cancel', 'vibresa-chat-apps' ) . '</a></p>'
				. '</form>';
			self::no_store();
			header( 'X-Frame-Options: DENY' );
			// Every value above is escaped where it is put into $page; wp_die() prints it as the page's body.
			wp_die( $page, esc_html__( 'Withdraw this app?', 'vibresa-chat-apps' ), array( 'response' => 200 ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		}

		check_admin_referer( $action );
		Vibresa_Signin_Store::delete_user_client( $user_id, $app );

		// Back to where the asking page was opened from, or to the profile. Never to an empty address: WordPress
		// sends no redirect at all for one, and the person would be left on a blank page (first CI run of this
		// form, 2026-11-22: the administrator's POST, opened without a Referer, answered 200 and nothing).
		$back = isset( $_POST['back'] ) && is_string( $_POST['back'] ) ? esc_url_raw( wp_unslash( $_POST['back'] ) ) : '';
		$back = '' !== $back ? wp_validate_redirect( $back, $home ) : $home;
		wp_safe_redirect( '' !== $back ? $back : $home );
		exit;
	}

	/**
	 * Whether the query string names one of the request's fields twice
	 * (RFC 6749 section 3.1: a parameter must not appear more than once).
	 *
	 * @return bool
	 */
	private static function query_repeats() {
		// Read as sent (sanitize_text_field() would strip percent-encoded bytes and hide a repeat written as
		// "redirect%5Furi"). Only the NAMES are looked at, and only counted: nothing here is stored or shown.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$query = isset( $_SERVER['QUERY_STRING'] ) ? (string) wp_unslash( $_SERVER['QUERY_STRING'] ) : '';
		$seen  = array();
		foreach ( explode( '&', $query ) as $pair ) {
			if ( '' === $pair ) {
				continue;
			}
			$parts = explode( '=', $pair, 2 );
			$name  = urldecode( $parts[0] );
			if ( isset( $seen[ $name ] ) ) {
				return true;
			}
			$seen[ $name ] = true;
		}
		return false;
	}

	/**
	 * The authorization request from its raw fields: strings only, bounded,
	 * URLs as URLs. Null when it cannot be one.
	 *
	 * @param mixed $raw     The fields.
	 * @param bool  $slashed Whether the values come from a superglobal.
	 * @return array|null
	 */
	private static function read_request( $raw, $slashed ) {
		if ( ! is_array( $raw ) ) {
			return null;
		}
		$out = array();
		foreach ( self::$request_fields as $name ) {
			$value = isset( $raw[ $name ] ) ? $raw[ $name ] : '';
			if ( ! is_string( $value ) ) {
				return null;
			}
			if ( $slashed ) {
				$value = wp_unslash( $value );
			}
			if ( strlen( $value ) > 2048 ) {
				return null;
			}
			if ( in_array( $name, array( 'client_id', 'redirect_uri', 'resource' ), true ) ) {
				$value = esc_url_raw( $value );
			} elseif ( 'state' === $name ) {
				// Returned to the app exactly as it came: printable ASCII or nothing.
				if ( ! preg_match( '/^[\x20-\x7e]{0,512}$/', $value ) ) {
					return null;
				}
			} else {
				$value = sanitize_text_field( $value );
			}
			$out[ $name ] = $value;
		}
		return $out;
	}

	/**
	 * The authorization URL for a request (where the login page comes back to).
	 *
	 * @param array $request Request.
	 * @param array $marks   This door's own marks to carry (vibresa_reauth, vibresa_account).
	 * @return string
	 */
	private static function request_url( $request, $marks = array() ) {
		$params = array();
		foreach ( self::$request_fields as $name ) {
			if ( '' !== $request[ $name ] ) {
				$params[ $name ] = $request[ $name ];
			}
		}
		foreach ( (array) $marks as $name => $value ) {
			if ( is_string( $value ) && '' !== $value ) {
				$params[ $name ] = $value;
			}
		}
		return self::authorization_endpoint() . '&' . http_build_query( $params, '', '&', PHP_QUERY_RFC3986 );
	}

	/**
	 * Sends the browser back to the app with the answer, and stops. Only
	 * called once redirect_uri is known to be the client's own.
	 *
	 * The answer to a GET is a 302. The answer to the consent form's POST is
	 * a 200 page on this site that sends the browser on (hand_off()), not a
	 * redirect: Chrome applies the consent page's form-action to every
	 * redirect that follows the form's answer, and the app's callback is on
	 * another origin. What RFC 9700 section 4.12 asks of a redirect after a
	 * POST (that the form's body is not sent on: 303, never 307) holds: the
	 * browser makes a fresh GET of the address in the page.
	 *
	 * @param array $request Request.
	 * @param array $params  code, or error.
	 */
	private static function back( $request, $params ) {
		if ( isset( $params['error'] ) ) {
			self::refused();
		}
		if ( '' !== $request['state'] ) {
			$params['state'] = $request['state'];
		}
		// RFC 9207 section 2: iss is in every authorization response, "including error responses".
		$params['iss'] = self::issuer();
		$url           = $request['redirect_uri'];
		$url          .= ( false === strpos( $url, '?' ) ? '?' : '&' ) . http_build_query( $params, '', '&', PHP_QUERY_RFC3986 );
		if ( self::$posted ) {
			self::hand_off( $url );
		}
		$host = wp_parse_url( $url, PHP_URL_HOST );
		add_filter(
			'allowed_redirect_hosts',
			static function ( $hosts ) use ( $host ) {
				$hosts[] = $host;
				return $hosts;
			}
		);
		wp_safe_redirect( $url, 302 );
		exit;
	}

	/**
	 * The answer to the consent form: a page on this site that takes the
	 * browser to the app's own address at once (and shows a link for a
	 * browser that does not). It is never stored, sends no Referer, takes no
	 * outside resource, and holds no form.
	 *
	 * @param string $url The app's callback with the answer.
	 */
	private static function hand_off( $url ) {
		status_header( 200 );
		header( 'Cache-Control: no-store' );
		header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" );
		self::page_top( __( 'Returning to the app', 'vibresa-chat-apps' ), $url );
		?>
<p><?php esc_html_e( 'One moment. You are being sent back to the app.', 'vibresa-chat-apps' ); ?></p>
<p><a class="btn allow" rel="noreferrer" href="<?php echo esc_url( $url ); ?>"><?php esc_html_e( 'Continue to the app', 'vibresa-chat-apps' ); ?></a></p>
		<?php
		self::page_bottom();
		exit;
	}

	/**
	 * A refused authorization request from a browser nobody is logged in
	 * on: counted against its address, and when that address has used up
	 * its refusals the answer is the 429 page instead (a page, also where
	 * the refusal would have been an error sent back to the app). Does
	 * nothing for a logged-in person (see maybe_authorize()).
	 */
	private static function refused() {
		if ( ! is_array( self::$anonymous ) ) {
			return;
		}
		list( $address, $limit ) = self::$anonymous;
		self::$anonymous         = null;
		if ( ! Vibresa_Rate_Limit::hit( 'signin-authorize', $address, $limit, MINUTE_IN_SECONDS ) ) {
			self::error_page( 429, __( 'Too many requests. Please try again in a minute.', 'vibresa-chat-apps' ) );
		}
	}

	/**
	 * A plain page that says why sign-in stopped, and stops.
	 *
	 * @param int    $status  HTTP status.
	 * @param string $message What to tell the person.
	 */
	private static function error_page( $status, $message ) {
		self::refused();
		status_header( $status );
		header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" );
		self::page_top( __( 'Sign-in', 'vibresa-chat-apps' ) );
		echo '<p>' . esc_html( $message ) . '</p>';
		self::page_bottom();
		exit;
	}

	/**
	 * The start of a standalone page.
	 *
	 * @param string $title   Title.
	 * @param string $go_to   An address the browser goes to at once (the hand-off page), or ''.
	 */
	private static function page_top( $title, $go_to = '' ) {
		header( 'Content-Type: text/html; charset=' . get_bloginfo( 'charset' ) );
		?>
<!DOCTYPE html>
<html <?php language_attributes(); ?>>
<head>
<meta charset="<?php echo esc_attr( get_bloginfo( 'charset' ) ); ?>" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex, nofollow" />
<meta name="referrer" content="no-referrer" />
		<?php if ( '' !== $go_to ) : ?>
<meta http-equiv="refresh" content="0;url=<?php echo esc_url( $go_to ); ?>" />
		<?php endif; ?>
<title><?php echo esc_html( $title ); ?></title>
<style>
body{margin:0;background:#f0f0f1;color:#1d2327;font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:26rem;margin:8vh auto;padding:1.5rem;background:#fff;border:1px solid #c3c4c7;border-radius:8px}
h1{font-size:1.25rem;margin:0 0 .75rem}
ul{padding-left:1.2rem}
.who{color:#50575e;font-size:.9rem}
.row{display:flex;gap:.75rem;margin-top:1.25rem}
button{font:inherit;padding:.6rem 1.1rem;border-radius:6px;border:1px solid #2271b1;cursor:pointer}
button.allow{background:#2271b1;color:#fff}
button.allow[aria-disabled=true]{opacity:.55;cursor:default}
button.deny{background:#fff;color:#2271b1}
a.btn{display:inline-block;padding:.6rem 1.1rem;border-radius:6px;border:1px solid #2271b1;text-decoration:none}
a.btn.allow{background:#2271b1;color:#fff}
a.btn.deny{background:#fff;color:#2271b1}
</style>
</head>
<body>
<main>
<h1><?php echo esc_html( $title ); ?></h1>
		<?php
	}

	/**
	 * The end of a standalone page.
	 */
	private static function page_bottom() {
		?>
</main>
</body>
</html>
		<?php
	}

	/**
	 * The consent page, and stops.
	 *
	 * @param array   $request Request.
	 * @param array   $client  Client.
	 * @param WP_User $user    The logged-in user.
	 * @param array   $scopes  What will be granted.
	 * @param string  $action  The nonce action for this exact request.
	 * @param array   $marks   This door's marks, as they arrived (they travel through the form).
	 * @param string  $session The person's session token (for "Use another account").
	 */
	private static function consent_page( $request, $client, $user, $scopes, $action, $marks, $session ) {
		$site = wp_strip_all_tags( get_bloginfo( 'name' ) );
		// form-action 'self': the form posts here and nowhere else. Chrome applies the directive to EVERY redirect
		// that follows the form's answer, and the app's callback (and whatever it redirects to) is on other
		// origins (found live 2026-11-21: Allow did nothing). So the answer to the POST is not a redirect at all:
		// it is the 200 hand-off page (back() -> hand_off()), and the browser's next request is a fresh GET.
		status_header( 200 );
		header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" );
		/* translators: %s: site name. */
		self::page_top( sprintf( __( 'Sign in with your %s account', 'vibresa-chat-apps' ), $site ) );
		?>
<p>
		<?php
		echo esc_html(
			sprintf(
				/* translators: 1: app name, 2: app host, 3: site name. */
				__( '%1$s (%2$s) is asking to sign you in with your account on %3$s.', 'vibresa-chat-apps' ),
				$client['name'],
				$client['host'],
				$site
			)
		);
		?>
</p>
<p><?php esc_html_e( 'If you allow it, the app will be able to:', 'vibresa-chat-apps' ); ?></p>
<ul>
		<?php if ( in_array( 'profile', $scopes, true ) ) : ?>
	<li><?php esc_html_e( 'See your name', 'vibresa-chat-apps' ); ?></li>
		<?php endif; ?>
		<?php if ( in_array( 'email', $scopes, true ) ) : ?>
	<li><?php esc_html_e( 'See your email address', 'vibresa-chat-apps' ); ?></li>
		<?php endif; ?>
		<?php if ( in_array( 'orders', $scopes, true ) ) : ?>
	<li><?php esc_html_e( 'See your orders on this site', 'vibresa-chat-apps' ); ?></li>
		<?php endif; ?>
</ul>
<p><?php esc_html_e( 'The app never sees your password.', 'vibresa-chat-apps' ); ?></p>
<p class="who"><?php esc_html_e( 'This site will remember your answer, so you are not asked again each time you sign in to this app. You can withdraw it at any time on your account page here.', 'vibresa-chat-apps' ); ?></p>
<p class="who">
		<?php
		echo esc_html(
			sprintf(
				/* translators: 1: display name, 2: email address. */
				__( 'You are logged in as %1$s (%2$s).', 'vibresa-chat-apps' ),
				$user->display_name,
				$user->user_email
			)
		);
		?>
	<a href="<?php echo esc_url( self::other_account_url( $request, $session ) ); ?>"><?php esc_html_e( 'Use another account', 'vibresa-chat-apps' ); ?></a>
</p>
<form method="post" action="<?php echo esc_url( self::authorization_endpoint() ); ?>">
	<input type="hidden" name="request" value="<?php echo esc_attr( Vibresa_Signin_Jose::b64url_encode( (string) wp_json_encode( $request ) ) ); ?>" />
		<?php foreach ( $marks as $name => $value ) : ?>
			<?php if ( '' !== $value ) : ?>
	<input type="hidden" name="<?php echo esc_attr( 'vibresa_' . $name ); ?>" value="<?php echo esc_attr( $value ); ?>" />
			<?php endif; ?>
		<?php endforeach; ?>
		<?php wp_nonce_field( $action, '_vibresa_nonce', false ); ?>
	<div class="row">
		<button class="allow" type="submit" name="decision" value="allow"><?php esc_html_e( 'Allow', 'vibresa-chat-apps' ); ?></button>
		<button class="deny" type="submit" name="decision" value="deny"><?php esc_html_e( 'Cancel', 'vibresa-chat-apps' ); ?></button>
	</div>
</form>
		<?php
		self::page_bottom();
		exit;
	}

	/**
	 * The "which account" page (prompt=select_account), and stops. Two
	 * links, no form: going on as the person logged in here, or logging out
	 * of this site (WordPress's own logout, with its nonce) and coming back
	 * to the same request as somebody else.
	 *
	 * @param array   $request Request.
	 * @param array   $client  Client.
	 * @param WP_User $user    The logged-in user.
	 * @param string  $session Their session token.
	 */
	private static function account_page( $request, $client, $user, $session ) {
		$site = wp_strip_all_tags( get_bloginfo( 'name' ) );
		$go   = self::request_url( $request, array( 'vibresa_account' => self::account_mark( $request, 'c', (int) $user->ID, $session ) ) );
		status_header( 200 );
		header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" );
		/* translators: %s: site name. */
		self::page_top( sprintf( __( 'Sign in with your %s account', 'vibresa-chat-apps' ), $site ) );
		?>
<p>
		<?php
		echo esc_html(
			sprintf(
				/* translators: 1: app name, 2: app host, 3: site name. */
				__( '%1$s (%2$s) is asking to sign you in with your account on %3$s.', 'vibresa-chat-apps' ),
				$client['name'],
				$client['host'],
				$site
			)
		);
		?>
</p>
<p class="who">
		<?php
		echo esc_html(
			sprintf(
				/* translators: 1: display name, 2: email address. */
				__( 'You are logged in as %1$s (%2$s).', 'vibresa-chat-apps' ),
				$user->display_name,
				$user->user_email
			)
		);
		?>
</p>
<div class="row">
	<a class="btn allow" href="<?php echo esc_url( $go ); ?>">
		<?php
		/* translators: %s: display name. */
		echo esc_html( sprintf( __( 'Continue as %s', 'vibresa-chat-apps' ), $user->display_name ) );
		?>
	</a>
	<a class="btn deny" href="<?php echo esc_url( self::other_account_url( $request, $session ) ); ?>"><?php esc_html_e( 'Use another account', 'vibresa-chat-apps' ); ?></a>
</div>
		<?php
		self::page_bottom();
		exit;
	}

	// ── the logout endpoint (OpenID Connect RP-Initiated Logout 1.0) ──────

	/**
	 * Handles <home>/?vibresa_signin=logout: an app asks this site to end the
	 * person's login here after they signed out of the app (OpenID Connect
	 * RP-Initiated Logout 1.0, "the spec" below; design:
	 * docs/SITE-SIGNIN-RFC-2026-11.md section 19).
	 *
	 *   GET  (or an app's POST without "decision")   the request: shows the
	 *        confirmation page; it never logs anybody out
	 *   POST decision=signout                         the person's answer: with
	 *        the page's nonce, from this site's own page only, wp_logout(), then
	 *        a 303 to the app's registered post_logout_redirect_uri (with state),
	 *        or this site's own "signed out" page
	 *   POST decision=stay                            nothing changes
	 *
	 * Rules, each one enforced here:
	 *   - client_id is required and must be an ENROLLED client. Unknown, or a
	 *     malformed request: an error page, never a redirect (section 4: "the OP
	 *     MUST not perform post-logout redirection to an RP" on an error).
	 *   - post_logout_redirect_uri is followed only when it equals, byte for
	 *     byte, one the client's own document registers (section 3); anything
	 *     else is never followed and the person lands on this site's page.
	 *   - The person is ALWAYS asked (section 2: "the OP MUST ask the End-User
	 *     this question if an id_token_hint was not provided"; this site issues
	 *     no ID Token, so no hint can be ours). An id_token_hint that was sent
	 *     is not validated and not used, and with one no post-logout redirect is
	 *     made (section 4: information that failed to validate MUST NOT be used).
	 *   - Nobody logged in on this site: nothing to ask, and the redirect (or the
	 *     page) follows at once (section 4: a logout request when the End-User is
	 *     not logged in "is explicitly not an error").
	 *   - Only THIS browser's session ends (wp_logout()). The person's other
	 *     sessions, their consents and their tokens are left as they are.
	 */
	public static function maybe_logout() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing only; the decision (POST) is nonce-checked below.
		if ( ! isset( $_GET[ self::QUERY_VAR ] ) || ! is_string( $_GET[ self::QUERY_VAR ] ) || 'logout' !== sanitize_key( wp_unslash( $_GET[ self::QUERY_VAR ] ) ) ) {
			return;
		}

		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- the constant page-caching plugins read; it is theirs, not ours.
			define( 'DONOTCACHEPAGE', true );
		}
		// Every page and every redirect of this door: not cached, not framed, no Referer sent onwards (RFC 9700 section 4.16).
		self::no_store();
		header( 'X-Frame-Options: DENY' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Robots-Tag: noindex, nofollow' );

		if ( ! self::enabled() ) {
			self::logout_page( 404, __( 'Signing out with this site is not available.', 'vibresa-chat-apps' ) );
		}
		$limit = max( 1, (int) apply_filters( 'vibresa_signin_logout_rate_limit', self::LOGOUT_LIMIT ) );
		if ( ! Vibresa_Rate_Limit::hit( 'signin-logout', Vibresa_Rate_Limit::client_ip(), $limit, MINUTE_IN_SECONDS ) ) {
			self::logout_page( 429, __( 'Too many requests. Please try again in a minute.', 'vibresa-chat-apps' ) );
		}

		$method   = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		$decision = '';
		if ( 'POST' === $method ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- the decision is nonce-checked below, before anything changes.
			$decision = isset( $_POST['decision'] ) && is_string( $_POST['decision'] ) ? sanitize_key( wp_unslash( $_POST['decision'] ) ) : '';
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- every field is validated below.
			$request = self::read_logout_request( $_POST );
			if ( null === $request ) {
				self::logout_page( 400, __( 'This sign-out link is not valid.', 'vibresa-chat-apps' ) );
			}
			if ( '' === $decision ) {
				// An app's logout request sent as a form POST (section 2: "OpenID Providers MUST support the use of the
				// HTTP GET and POST methods"). A cross-site POST carries no SameSite=Lax login cookie, so here it would
				// look as if nobody were logged in. The same request goes on as a GET of this door, which a top-level
				// navigation sends WITH the cookie: the GET path below is the one that asks.
				self::logout_redirect( self::logout_request_url( $request ) );
			}
		} elseif ( 'GET' === $method || 'HEAD' === $method ) {
			if ( self::query_repeats() ) {
				self::logout_page( 400, __( 'This sign-out link is not valid.', 'vibresa-chat-apps' ) );
			}
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- a logout request; every field is validated below.
			$request = self::read_logout_request( $_GET );
			if ( null === $request ) {
				self::logout_page( 400, __( 'This sign-out link is not valid.', 'vibresa-chat-apps' ) );
			}
		} else {
			self::logout_page( 405, __( 'This sign-out link is not valid.', 'vibresa-chat-apps' ) );
		}

		// Who is asking. Until the client is known to be enrolled, nothing is followed anywhere.
		$client = Vibresa_Signin_Clients::load( $request['client_id'] );
		if ( ! is_array( $client ) ) {
			self::logout_page( 400, __( 'This app is not allowed to sign people out of this site.', 'vibresa-chat-apps' ) );
		}
		$target = self::post_logout_target( $request, $client );

		if ( '' === $decision ) {
			// The request (GET). Nobody logged in here: nothing to end and nothing to ask.
			if ( ! is_user_logged_in() ) {
				self::after_logout( $target, false );
			}
			self::logout_confirm_page( $request, $client, wp_get_current_user(), $target );
		}

		// The person's answer, from this site's own page.
		if ( 'stay' === $decision ) {
			self::logout_page( 200, self::still_logged_in_text(), true );
		}
		if ( 'signout' !== $decision ) {
			self::logout_page( 400, __( 'This sign-out link is not valid.', 'vibresa-chat-apps' ) );
		}
		if ( ! self::same_origin_post() ) {
			self::logout_page( 403, __( 'This request did not come from this site\'s own page. Nothing was changed.', 'vibresa-chat-apps' ) );
		}
		if ( ! is_user_logged_in() ) {
			// Logged out meanwhile (another tab): the answer is already true.
			self::after_logout( $target, false );
		}
		$nonce = isset( $_POST['_vibresa_nonce'] ) && is_string( $_POST['_vibresa_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_vibresa_nonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, self::logout_action( $request ) ) ) {
			self::logout_page( 403, __( 'This page expired. Nothing was changed. Go back to the app and try again.', 'vibresa-chat-apps' ) );
		}
		// The click guard: a press the page's script did not arm (no script ran) is asked once more, on a second page.
		$guarded = isset( $_POST['_vibresa_g'] ) && '1' === $_POST['_vibresa_g'];
		$step    = isset( $_POST['step'] ) && 'confirm' === $_POST['step'];
		if ( ! $guarded && ! $step ) {
			self::logout_confirm_page( $request, $client, wp_get_current_user(), $target, true );
		}
		// Ends THIS browser's WordPress session: its session token is destroyed and its login cookies cleared.
		wp_logout();
		self::after_logout( $target, true );
	}

	/**
	 * A logout request from its raw fields: strings only, bounded. Null when
	 * it cannot be one (a field that is not a string, too long, a state that
	 * is not printable ASCII, no client_id).
	 *
	 * @param mixed $raw The fields (a superglobal: slashed).
	 * @return array|null
	 */
	private static function read_logout_request( $raw ) {
		if ( ! is_array( $raw ) ) {
			return null;
		}
		$out = array();
		foreach ( self::$logout_fields as $name ) {
			$value = isset( $raw[ $name ] ) ? $raw[ $name ] : '';
			if ( ! is_string( $value ) ) {
				return null;
			}
			$value = wp_unslash( $value );
			if ( strlen( $value ) > ( 'id_token_hint' === $name ? 16384 : 2048 ) ) {
				return null;
			}
			$out[ $name ] = $value;
		}
		// The redirect URI is compared byte for byte, never cleaned first (a cleaned value could match where the sent one
		// does not). State goes back exactly as it came: printable ASCII or nothing (as for the authorization request).
		if ( ! preg_match( '/^[\x20-\x7e]{0,512}$/', $out['state'] ) ) {
			return null;
		}
		if ( '' === $out['client_id'] || strlen( $out['client_id'] ) > 512 ) {
			return null;
		}
		return array(
			'client_id'                => $out['client_id'],
			'post_logout_redirect_uri' => $out['post_logout_redirect_uri'],
			'state'                    => $out['state'],
			'hint'                     => '' !== $out['id_token_hint'],
		);
	}

	/**
	 * Where the browser goes after the logout: the client's registered
	 * post_logout_redirect_uri that EXACTLY equals the one asked for, with
	 * state; '' when there is none (then this site's own page).
	 *
	 * @param array $request Request.
	 * @param array $client  An enrolled client.
	 * @return string
	 */
	private static function post_logout_target( $request, $client ) {
		// With an id_token_hint (never one of ours): no redirect (section 4).
		if ( $request['hint'] || '' === $request['post_logout_redirect_uri'] ) {
			return '';
		}
		$registered = isset( $client['post_logout_redirect_uris'] ) && is_array( $client['post_logout_redirect_uris'] ) ? $client['post_logout_redirect_uris'] : array();
		if ( ! in_array( $request['post_logout_redirect_uri'], $registered, true ) ) {
			return '';
		}
		// The CSP source it must be allowed under (see logout_confirm_page()); a URL whose origin cannot be written as one is not followed.
		if ( '' === self::csp_origin( $request['post_logout_redirect_uri'] ) ) {
			return '';
		}
		$url = $request['post_logout_redirect_uri'];
		if ( '' !== $request['state'] ) {
			$url .= ( false === strpos( $url, '?' ) ? '?' : '&' ) . http_build_query( array( 'state' => $request['state'] ), '', '&', PHP_QUERY_RFC3986 );
		}
		return $url;
	}

	/**
	 * A URL's origin as a CSP host-source ("https://app.example"), or '' when it
	 * is not a plain scheme, host and port.
	 *
	 * @param string $url URL.
	 * @return string
	 */
	private static function csp_origin( $url ) {
		$origin = Vibresa_Signin_Clients::origin( $url );
		return preg_match( '#^https?://[a-z0-9.-]+(:[0-9]{1,5})?$#', $origin ) ? $origin : '';
	}

	/**
	 * The same request as a GET of this door.
	 *
	 * @param array $request Request.
	 * @return string
	 */
	private static function logout_request_url( $request ) {
		$params = array( 'client_id' => $request['client_id'] );
		if ( '' !== $request['post_logout_redirect_uri'] ) {
			$params['post_logout_redirect_uri'] = $request['post_logout_redirect_uri'];
		}
		if ( '' !== $request['state'] ) {
			$params['state'] = $request['state'];
		}
		if ( $request['hint'] ) {
			$params['id_token_hint'] = '1';
		}
		return self::end_session_endpoint() . '&' . http_build_query( $params, '', '&', PHP_QUERY_RFC3986 );
	}

	/**
	 * The nonce action of one logout request (WordPress binds the nonce to the
	 * person and their session as well).
	 *
	 * @param array $request Request.
	 * @return string
	 */
	private static function logout_action( $request ) {
		return 'vibresa_signin_logout_' . hash( 'sha256', (string) wp_json_encode( array( $request['client_id'], $request['post_logout_redirect_uri'], $request['state'], $request['hint'] ) ) );
	}

	/**
	 * Whether a POST came from this site's own page. A browser says where a
	 * form was sent from: Sec-Fetch-Site (sent whatever the page's referrer
	 * policy), else Origin, else Referer. Any of them naming another origin
	 * refuses. A browser that sends none of them, or only "Origin: null" (what
	 * a page under "Referrer-Policy: no-referrer" sends with a form, Fetch
	 * standard, "append a request Origin header"), is left to the nonce, which
	 * no other site can read (OWASP CSRF Prevention Cheat Sheet: the token is
	 * the defence, the headers are the defence in depth).
	 *
	 * @return bool
	 */
	private static function same_origin_post() {
		$home = Vibresa_Signin_Clients::origin( home_url( '/' ) );
		$site = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) ) : '';
		if ( '' !== $site ) {
			return 'same-origin' === $site;
		}
		$origin = isset( $_SERVER['HTTP_ORIGIN'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) ) : '';
		if ( '' !== $origin && 'null' !== $origin ) {
			return Vibresa_Signin_Clients::origin( $origin ) === $home;
		}
		$referer = isset( $_SERVER['HTTP_REFERER'] ) ? esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';
		if ( '' !== $referer ) {
			return Vibresa_Signin_Clients::origin( $referer ) === $home;
		}
		return true;
	}

	/**
	 * After the logout (or when there was nothing to end): a 303 to the app's
	 * registered address, or this site's own page saying so. Stops.
	 *
	 * @param string $target  From post_logout_target(), or ''.
	 * @param bool   $changed Whether this request logged somebody out.
	 */
	private static function after_logout( $target, $changed ) {
		if ( '' !== $target ) {
			self::logout_redirect( $target );
		}
		$site = wp_strip_all_tags( get_bloginfo( 'name' ) );
		/* translators: %s: site name. */
		self::logout_page( 200, sprintf( $changed ? __( 'You are signed out of %s.', 'vibresa-chat-apps' ) : __( 'You are not signed in to %s in this browser.', 'vibresa-chat-apps' ), $site ), true );
	}

	/**
	 * A 303 (RFC 9700 section 4.12: after a POST, never 307) to an address this
	 * door has already checked, and stops.
	 *
	 * @param string $url URL.
	 */
	private static function logout_redirect( $url ) {
		$host = wp_parse_url( $url, PHP_URL_HOST );
		add_filter(
			'allowed_redirect_hosts',
			static function ( $hosts ) use ( $host ) {
				$hosts[] = $host;
				return $hosts;
			}
		);
		header( "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" );
		wp_safe_redirect( $url, 303 );
		exit;
	}

	/**
	 * Never stored by a browser or a proxy. nocache_headers() on WordPress 6.4, the lowest this plugin runs on, does not
	 * say no-store (newer releases do; the release check found it on 6.4): so the value newer releases send is set here.
	 */
	private static function no_store() {
		nocache_headers();
		header( 'Cache-Control: no-cache, must-revalidate, max-age=0, no-store, private' );
	}

	/**
	 * The words for "nothing was changed".
	 *
	 * @return string
	 */
	private static function still_logged_in_text() {
		$site = wp_strip_all_tags( get_bloginfo( 'name' ) );
		if ( is_user_logged_in() ) {
			/* translators: %s: site name. */
			return sprintf( __( 'Nothing was changed. You are still logged in to %s.', 'vibresa-chat-apps' ), $site );
		}
		return __( 'Nothing was changed.', 'vibresa-chat-apps' );
	}

	/**
	 * The click guard of the confirmation page (RFC 9700 section 4.16; "DoubleClickjacking", 2024-12: a page that swaps the
	 * window under the second click of a double-click is not stopped by frame-ancestors). "Sign out" does nothing for the
	 * first 500 ms the page is visible (hiding the page restarts the count) and is marked aria-disabled until then; after
	 * that it is ready on its own, so one tap is enough on a phone, which has no pointer movement before a tap. Only a press
	 * that STARTED after the 500 ms fills the hidden field `_vibresa_g` (from its data-g); any other press posts without it
	 * and gets a SECOND, separate confirmation page, as does a browser that runs no script. The same script, byte for byte,
	 * as the platform's own Allow and Continue buttons (services/builder-mcp/src/browser-state/page.ts GUARD_SCRIPT).
	 * Printed with wp_print_inline_script_tag() and allowed by the hash of exactly what that prints, nothing else.
	 */
	const LOGOUT_GUARD_JS = '(()=>{const bs=[...document.querySelectorAll("[data-guard]")];const dim=v=>bs.forEach(b=>v?b.setAttribute("aria-disabled","true"):b.removeAttribute("aria-disabled"));let t0=null,down=null;const now=()=>performance.now();const ready=()=>t0!==null&&now()-t0>=500;const tick=()=>{if(t0===null)return;if(ready())dim(false);else setTimeout(tick,50)};const arm=()=>{if(document.visibilityState==="visible"){if(t0===null){t0=now();setTimeout(tick,50)}}else{t0=null;down=null;dim(true)}};dim(true);arm();document.addEventListener("visibilitychange",arm);const mark=()=>{down=ready()?now():null};for(const e of ["pointerdown","keydown"])document.addEventListener(e,mark,{capture:true,passive:true});document.addEventListener("click",e=>{const b=e.target&&e.target.closest?e.target.closest("[data-guard]"):null;if(!b)return;if(!ready()){e.preventDefault();e.stopImmediatePropagation();return}const ok=down!==null;for(const g of document.querySelectorAll("input[data-g]"))g.value=ok?g.dataset.g:""},true)})();';

	/**
	 * The click guard's script tag, as WordPress prints it (its filters may add attributes or wrap the text).
	 *
	 * @return string
	 */
	private static function logout_guard_tag() {
		return wp_get_inline_script_tag( self::LOGOUT_GUARD_JS );
	}

	/**
	 * The CSP source that allows exactly the text inside a script tag.
	 *
	 * @param string $tag A whole script tag.
	 * @return string
	 */
	private static function script_hash_source( $tag ) {
		$text = preg_match( '#<script\b[^>]*>(.*)</script>#s', $tag, $m ) ? $m[1] : '';
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- a CSP hash source is base64 by definition.
		return "'sha256-" . base64_encode( hash( 'sha256', $text, true ) ) . "'";
	}

	/**
	 * A plain page of the logout door, and stops.
	 *
	 * @param int    $status  HTTP status.
	 * @param string $message What to tell the person.
	 * @param bool   $done    A page that ends the visit (it says the browser may be closed).
	 */
	private static function logout_page( $status, $message, $done = false ) {
		status_header( $status );
		header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" );
		self::page_top( __( 'Sign out', 'vibresa-chat-apps' ) );
		echo '<p>' . esc_html( $message ) . '</p>';
		if ( $done ) {
			echo '<p class="who">' . esc_html__( 'You can close this page and go back to the chat.', 'vibresa-chat-apps' ) . '</p>';
		}
		self::page_bottom();
		exit;
	}

	/**
	 * The confirmation page, and stops. It names the app (the name and host
	 * of its own document) and this site, and asks.
	 *
	 * @param array   $request Request.
	 * @param array   $client  The enrolled client.
	 * @param WP_User $user    The logged-in user.
	 * @param string  $target  Where the browser goes after "Sign out" ('' = this site's page).
	 * @param bool    $confirming The no-script second confirmation (no guard on it: it is the second, separate page).
	 */
	private static function logout_confirm_page( $request, $client, $user, $target, $confirming = false ) {
		$site = wp_strip_all_tags( get_bloginfo( 'name' ) );
		// form-action: the form posts here; and Chrome applies the directive to the redirect that answers the form too, so
		// the ONE origin that redirect may go to (the app's registered address, already checked) is named beside 'self'.
		$form_action = "'self'" . ( '' !== $target ? ' ' . self::csp_origin( $target ) : '' );
		status_header( 200 );
		$guard       = $confirming ? '' : self::logout_guard_tag();
		$script_src  = '' !== $guard ? self::script_hash_source( $guard ) : "'none'";
		header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src " . $script_src . "; frame-ancestors 'none'; base-uri 'none'; form-action " . $form_action );
		self::page_top(
			$confirming
				/* translators: %s: site name. */
				? sprintf( __( 'Confirm: sign out of %s?', 'vibresa-chat-apps' ), $site )
				/* translators: %s: site name. */
				: sprintf( __( 'Sign out of %s?', 'vibresa-chat-apps' ), $site )
		);
		?>
<p>
		<?php
		echo esc_html(
			sprintf(
				/* translators: 1: app name, 2: app host, 3: site name. */
				__( '%1$s (%2$s) is asking to sign you out of %3$s in this browser.', 'vibresa-chat-apps' ),
				$client['name'],
				$client['host'],
				$site
			)
		);
		?>
</p>
<p class="who">
		<?php
		echo esc_html(
			sprintf(
				/* translators: %s: display name. */
				__( 'You are logged in as %s.', 'vibresa-chat-apps' ),
				$user->display_name
			)
		);
		?>
</p>
<p class="who"><?php esc_html_e( 'You are already signed out of the app. This only ends your login on this site.', 'vibresa-chat-apps' ); ?></p>
<form method="post" action="<?php echo esc_url( self::end_session_endpoint() ); ?>">
	<input type="hidden" name="client_id" value="<?php echo esc_attr( $request['client_id'] ); ?>" />
		<?php if ( '' !== $request['post_logout_redirect_uri'] ) : ?>
	<input type="hidden" name="post_logout_redirect_uri" value="<?php echo esc_attr( $request['post_logout_redirect_uri'] ); ?>" />
		<?php endif; ?>
		<?php if ( '' !== $request['state'] ) : ?>
	<input type="hidden" name="state" value="<?php echo esc_attr( $request['state'] ); ?>" />
		<?php endif; ?>
		<?php if ( $request['hint'] ) : ?>
	<input type="hidden" name="id_token_hint" value="1" />
		<?php endif; ?>
		<?php wp_nonce_field( self::logout_action( $request ), '_vibresa_nonce', false ); ?>
		<?php if ( $confirming ) : ?>
	<input type="hidden" name="step" value="confirm" />
		<?php else : ?>
	<input type="hidden" name="_vibresa_g" value="" data-g="1" />
		<?php endif; ?>
	<div class="row">
		<button class="allow" type="submit" name="decision" value="signout"<?php echo $confirming ? '' : ' data-guard'; ?>><?php echo $confirming ? esc_html__( 'Yes, sign out', 'vibresa-chat-apps' ) : esc_html__( 'Sign out', 'vibresa-chat-apps' ); ?></button>
		<button class="deny" type="submit" name="decision" value="stay"><?php esc_html_e( 'Stay signed in', 'vibresa-chat-apps' ); ?></button>
	</div>
</form>
		<?php
		if ( ! $confirming ) {
			// The same call as logout_guard_tag(): the policy's hash names exactly what it prints.
			wp_print_inline_script_tag( self::LOGOUT_GUARD_JS );
		}
		self::page_bottom();
		exit;
	}

	// ── Site Health ───────────────────────────────────────────────────────

	/**
	 * Adds the discovery check to Tools > Site Health while the switch is on.
	 *
	 * @param array $tests Tests.
	 * @return array
	 */
	public static function site_health( $tests ) {
		if ( self::switch_on() ) {
			$tests['direct']['vibresa_signin'] = array(
				'label' => __( 'Customer sign-in: discovery address', 'vibresa-chat-apps' ),
				'test'  => array( __CLASS__, 'site_health_test' ),
			);
		}
		return $tests;
	}

	/**
	 * Asks this site for its own discovery document at the /.well-known/
	 * address, the way an app would. Many web servers answer /.well-known/
	 * themselves and never pass it to WordPress.
	 *
	 * @return array
	 */
	public static function site_health_test() {
		$result = array(
			'label'       => __( 'Customer sign-in is reachable at the standard address', 'vibresa-chat-apps' ),
			'status'      => 'good',
			'badge'       => array(
				'label' => __( 'Vibresa Chat Apps', 'vibresa-chat-apps' ),
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html__( 'Apps find this site\'s sign-in at its /.well-known/ address.', 'vibresa-chat-apps' ) . '</p>',
			'actions'     => '',
			'test'        => 'vibresa_signin',
		);

		$problems = self::problems();
		if ( $problems ) {
			$result['status']      = 'critical';
			$result['label']       = __( 'Customer sign-in is switched on but cannot work yet', 'vibresa-chat-apps' );
			$result['description'] = '<p>' . esc_html( self::problem_text( $problems ) ) . '</p>';
			return $result;
		}

		$home     = home_url( '/' );
		$origin   = Vibresa_Signin_Clients::origin( $home );
		$url      = $origin . '/.well-known/oauth-authorization-server' . (string) wp_parse_url( self::issuer(), PHP_URL_PATH );
		$response = wp_remote_get(
			$url,
			array(
				'timeout'     => 5,
				'redirection' => 0,
			)
		);
		if ( is_wp_error( $response ) ) {
			// The site could not ask itself (a loopback blocked by the host, or a certificate this server does not trust):
			// that says nothing about what apps reach, so it is not reported as a problem with /.well-known/.
			$result['status']      = 'recommended';
			$result['label']       = __( 'Site Health could not check the customer sign-in address', 'vibresa-chat-apps' );
			$result['description'] = '<p>' . esc_html(
				sprintf(
					/* translators: %s: the error WordPress gave. */
					__( 'Your site could not request its own address to check it (%s). Some hosts block that. It does not by itself mean that apps cannot sign customers in.', 'vibresa-chat-apps' ),
					$response->get_error_message()
				)
			) . '</p>';
			return $result;
		}
		$doc      = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( is_array( $doc ) && isset( $doc['issuer'] ) && self::issuer() === $doc['issuer'] ) {
			return $result;
		}

		$result['status']      = 'recommended';
		$result['label']       = __( 'Customer sign-in uses its address under /wp-json/', 'vibresa-chat-apps' );
		$result['description'] = '<p>' . esc_html__( 'Your web server answers addresses under /.well-known/ itself instead of passing them to WordPress. Your Vibresa app is not affected: it finds the sign-in under /wp-json/ instead. Other tools may only look under /.well-known/. To serve them too, ask your host to pass /.well-known/oauth-authorization-server and /.well-known/oauth-protected-resource to WordPress.', 'vibresa-chat-apps' ) . '</p>';
		return $result;
	}

	/**
	 * What is missing, in words, for the settings page and Site Health.
	 *
	 * @param string[] $problems From problems().
	 * @return string
	 */
	public static function problem_text( $problems ) {
		$text = array();
		if ( in_array( 'not_connected', $problems, true ) ) {
			$text[] = __( 'Connect the site first.', 'vibresa-chat-apps' );
		}
		if ( in_array( 'not_https', $problems, true ) ) {
			$text[] = __( 'The site must use https.', 'vibresa-chat-apps' );
		}
		if ( in_array( 'plain_permalinks', $problems, true ) ) {
			$text[] = __( 'Choose a permalink structure other than Plain under Settings > Permalinks.', 'vibresa-chat-apps' );
		}
		if ( in_array( 'no_openssl', $problems, true ) ) {
			$text[] = __( 'PHP\'s openssl extension is needed; ask your host to turn it on.', 'vibresa-chat-apps' );
		}
		if ( in_array( 'no_curl', $problems, true ) ) {
			$text[] = __( 'PHP\'s curl extension is needed; ask your host to turn it on.', 'vibresa-chat-apps' );
		}
		return implode( ' ', $text );
	}
}
