<?php
/**
 * HMAC signatures for requests from the Vibresa app.
 *
 * The one write ability (submit_contact_request) is not open to anyone on the
 * internet. It accepts only requests signed with the shared secret this site
 * hands to Vibresa once, at Connect time (see Vibresa_Claim::rest_exchange).
 * WordPress nonces do not apply here: the caller is a server, not a logged-in
 * browser.
 *
 * Signed string, version v2 (each part on its own line, joined with "\n"):
 *
 *   v2
 *   <X-Vibresa-Timestamp, unix seconds>
 *   <X-Vibresa-Request-Id, 16 to 64 chars of [A-Za-z0-9_-]>
 *   <HTTP method, upper case>
 *   <REST route, such as /vibresa/v1/run/submit-contact-request>
 *   <X-Vibresa-Visitor, opaque visitor key or empty>
 *   <test mode: "1" when X-Vibresa-Test: 1 was sent, "0" when the header is absent>
 *   <lower-case hex SHA-256 of the raw request body>
 *
 * Header: X-Vibresa-Signature: v2=<lower-case hex HMAC-SHA256(secret, signed string)>
 *
 * Only v2 is accepted (v1 left test mode out of the signed string; there is
 * no fallback to it).
 *
 * Checks: timestamp within 300 seconds of now; request id not seen in the
 * last 10 minutes (replay, one INSERT IGNORE in the plugin's table);
 * constant-time compare.
 *
 * Test mode: a signed write that also carries "X-Vibresa-Test: 1" is checked
 * exactly like a real one and then stopped before anything is stored, sent
 * or hooked (see Vibresa_Rest::run_test). Any other value of that header is
 * refused, so a typo can never turn a test into a real submission. The test
 * flag is part of the signed string, computed from the header this request
 * actually carried: a signed test whose header is stripped on the way (or a
 * real call that gains one) no longer matches its signature and is refused.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * Signature verification.
 */
class Vibresa_Signature {

	const MAX_SKEW = 300;

	/**
	 * Set to true for the rest of this PHP request once a signed request has
	 * been verified. The write ability's permission_callback reads it.
	 *
	 * @var bool
	 */
	private static $verified = false;

	/**
	 * The verified visitor key for this request, if the caller sent one.
	 *
	 * @var string
	 */
	private static $visitor = '';

	/**
	 * Whether the verified request asked for test mode.
	 *
	 * @var bool
	 */
	private static $test = false;

	/**
	 * Whether this PHP request carried a valid Vibresa signature.
	 *
	 * @return bool
	 */
	public static function current_request_verified() {
		return self::$verified;
	}

	/**
	 * Forgets the verification. Called by the REST door when the run ends, so
	 * a verified flag can never outlive the one call it was checked for (a
	 * persistent PHP worker, or other code running abilities later in the
	 * same request).
	 */
	public static function reset() {
		self::$verified = false;
		self::$visitor  = '';
		self::$test     = false;
	}

	/**
	 * Whether this verified request is a test ("X-Vibresa-Test: 1").
	 *
	 * @return bool
	 */
	public static function current_request_is_test() {
		return self::$verified && self::$test;
	}

	/**
	 * The signed visitor key, or an empty string.
	 *
	 * @return string
	 */
	public static function current_visitor() {
		return self::$visitor;
	}

	/**
	 * The shared secret, or an empty string when the site is not connected.
	 *
	 * @return string
	 */
	public static function secret() {
		$secret = get_option( 'vibresa_shared_secret', '' );
		return is_string( $secret ) ? $secret : '';
	}

	/**
	 * Verifies a REST request. On success marks this PHP request as verified.
	 *
	 * @param WP_REST_Request $request The request.
	 * @return true|WP_Error
	 */
	public static function verify( WP_REST_Request $request ) {
		self::reset();
		$secret = self::secret();
		if ( '' === $secret ) {
			return new WP_Error( 'vibresa_not_connected', __( 'This site is not connected to Vibresa.', 'vibresa-chat-apps' ), array( 'status' => 403 ) );
		}

		$timestamp  = (string) $request->get_header( 'x_vibresa_timestamp' );
		$request_id = (string) $request->get_header( 'x_vibresa_request_id' );
		$visitor    = (string) $request->get_header( 'x_vibresa_visitor' );
		$signature  = (string) $request->get_header( 'x_vibresa_signature' );
		$test       = $request->get_header( 'x_vibresa_test' );

		// "1" or absent. Anything else is refused, never read as "not a test".
		if ( null !== $test && '1' !== (string) $test ) {
			return new WP_Error( 'vibresa_bad_test_header', __( 'X-Vibresa-Test must be 1 when present.', 'vibresa-chat-apps' ), array( 'status' => 400 ) );
		}

		if ( ! ctype_digit( $timestamp ) || abs( time() - (int) $timestamp ) > self::MAX_SKEW ) {
			return self::fail( 'stale or missing timestamp' );
		}
		if ( ! preg_match( '/^[A-Za-z0-9_-]{16,64}$/', $request_id ) ) {
			return self::fail( 'bad request id' );
		}
		if ( '' !== $visitor && ! preg_match( '/^[A-Za-z0-9_-]{8,128}$/', $visitor ) ) {
			return self::fail( 'bad visitor key' );
		}
		if ( ! preg_match( '/^v2=[a-fA-F0-9]{64}$/', $signature ) ) {
			return self::fail( 'missing signature' );
		}

		$signed = implode(
			"\n",
			array(
				'v2',
				$timestamp,
				$request_id,
				strtoupper( $request->get_method() ),
				$request->get_route(),
				$visitor,
				// The test flag as received: the header was checked above to be absent or "1".
				null !== $test ? '1' : '0',
				hash( 'sha256', (string) $request->get_body() ),
			)
		);

		$expected = hash_hmac( 'sha256', $signed, $secret );
		if ( ! hash_equals( $expected, strtolower( substr( $signature, 3 ) ) ) ) {
			return self::fail( 'signature mismatch' );
		}

		// Replay guard: a request id is good once. Checked after the HMAC so
		// unsigned junk cannot fill the table. ONE statement (an INSERT IGNORE
		// on the unique hash, like a client assertion's jti), so two copies of
		// a request arriving at the same moment cannot both pass.
		if ( ! self::first_use( $request_id ) ) {
			// A correctly signed request seen before: said plainly (409), because the platform retries a request whose
			// connection broke with the SAME request id, and this answer tells it the first one arrived. Only a holder
			// of the secret (or a replay of their own request) can reach this line, so it reveals nothing.
			return new WP_Error( 'vibresa_replayed', __( 'This request was already received.', 'vibresa-chat-apps' ), array( 'status' => 409 ) );
		}

		self::$verified = true;
		self::$visitor  = $visitor;
		self::$test     = null !== $test;
		return true;
	}

	/**
	 * Whether this is the first time a request id is seen in the last ten
	 * minutes (twice the clock skew allowed: an older copy has a stale
	 * timestamp anyway). Kept in the plugin's table; a database that refuses
	 * the table falls back to a transient (not atomic).
	 *
	 * @param string $request_id Request id.
	 * @return bool
	 */
	private static function first_use( $request_id ) {
		if ( Vibresa_Signin_Store::ready() ) {
			if ( 1 === wp_rand( 1, 200 ) ) {
				Vibresa_Signin_Store::gc_counters();
			}
			$fresh = Vibresa_Signin_Store::once( 'rid', hash( 'sha256', 'rid|' . $request_id ), time() + 2 * self::MAX_SKEW );
			if ( null !== $fresh ) {
				return $fresh;
			}
		}
		$seen_key = 'vibresa_rid_' . md5( $request_id );
		if ( false !== get_transient( $seen_key ) ) {
			return false;
		}
		set_transient( $seen_key, 1, 2 * self::MAX_SKEW );
		return true;
	}

	/**
	 * One refusal shape. The reason goes to the PHP error log only when
	 * WP_DEBUG is on; the caller gets a generic answer.
	 *
	 * @param string $reason Why it failed.
	 * @return WP_Error
	 */
	private static function fail( $reason ) {
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
			error_log( '[vibresa] signed request refused: ' . $reason ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		}
		return new WP_Error( 'vibresa_bad_signature', __( 'Request signature not accepted.', 'vibresa-chat-apps' ), array( 'status' => 401 ) );
	}
}
