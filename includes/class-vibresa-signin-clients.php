<?php
/**
 * Who may be a client of this site's sign-in: the connected Vibresa app, and
 * nobody else.
 *
 * A client is named by the address of its own client document (an OAuth
 * "Client ID Metadata Document"), for example
 * https://your-app.vibresa.com/oauth/client.json. Vibresa enrols those
 * addresses with a request signed with the site's shared secret
 * (Vibresa_Signin::rest_enrol). Only an enrolled address is ever fetched, so
 * a stranger cannot make this site call a URL of their choosing, and cannot
 * put a consent screen in front of the site's customers.
 *
 * This is the plugin's ONE outbound call. It is made over https only, to a
 * public address only: the name's IPv4 AND IPv6 addresses are resolved first
 * and every one of them must be outside the special-use blocks (Client ID
 * Metadata Document draft-03, section 10.7); the connection is then pinned
 * to one checked address, and where it cannot be pinned (no curl) the call
 * is not made at all. No redirect is followed. 5 second limit, 5 KB limit
 * (section 10.11). Only a document that passed every check is kept
 * (section 6.2: an error or a malformed document is never cached).
 *
 * The address must also be on a host this site lets sign people in
 * (0.7.1): vibresa.com and its subdomains, where Vibresa runs every app.
 * So the shared secret alone cannot make an app on another host a client
 * here. A site owner who runs an app elsewhere widens the list with the
 * filter "vibresa_signin_client_host_suffixes" (see host_allowed()). Every
 * change to the enrolled list is shown to the site's administrators as a
 * notice until one of them dismisses it (Vibresa_Admin::clients_notice).
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * Enrolled clients and their documents.
 */
class Vibresa_Signin_Clients {

	const OPTION    = 'vibresa_signin_clients';
	const NOTICE    = 'vibresa_signin_clients_notice';
	const MAX       = 5;
	const DOC_TTL   = 600;
	const MAX_BYTES = 5120;

	/**
	 * Test sites only: a client document over http, or on a private address.
	 * A real site never sets this: the CI WordPress does, in its mu-plugin.
	 *
	 * @return bool
	 */
	public static function insecure() {
		return true === apply_filters( 'vibresa_signin_allow_insecure_clients', false );
	}

	/**
	 * The enrolled client ids.
	 *
	 * @return string[]
	 */
	public static function enrolled() {
		$list = get_option( self::OPTION, array() );
		if ( ! is_array( $list ) ) {
			return array();
		}
		$out = array();
		foreach ( $list as $id ) {
			if ( is_string( $id ) && '' !== $id ) {
				$out[] = $id;
			}
		}
		return array_slice( array_values( array_unique( $out ) ), 0, self::MAX );
	}

	/**
	 * Whether a client id is enrolled.
	 *
	 * @param mixed $client_id Client id.
	 * @return bool
	 */
	public static function is_enrolled( $client_id ) {
		return is_string( $client_id ) && '' !== $client_id && in_array( $client_id, self::enrolled(), true );
	}

	/**
	 * How a client id is named in the sign-in table.
	 *
	 * @param string $client_id Client id.
	 * @return string SHA-256 hex.
	 */
	public static function id_hash( $client_id ) {
		return hash( 'sha256', (string) $client_id );
	}

	/**
	 * Replaces the enrolled list, and ends the grants of clients that left it.
	 *
	 * @param string[] $ids Checked client ids.
	 */
	public static function replace( $ids ) {
		$old = self::enrolled();
		$ids = array_slice( array_values( array_unique( array_filter( (array) $ids, 'is_string' ) ) ), 0, self::MAX );
		update_option( self::OPTION, $ids, false );
		foreach ( $old as $id ) {
			if ( ! in_array( $id, $ids, true ) ) {
				delete_transient( self::cache_key( $id ) );
			}
		}
		Vibresa_Signin_Store::delete_clients_except( array_map( array( __CLASS__, 'id_hash' ), $ids ) );
		self::note_change( $old, $ids );
	}

	/**
	 * Forgets every enrolled client (Disconnect, or a new connection).
	 * The caller ends the grants.
	 */
	public static function clear() {
		$old = self::enrolled();
		update_option( self::OPTION, array(), false );
		foreach ( $old as $id ) {
			delete_transient( self::cache_key( $id ) );
		}
		self::note_change( $old, array() );
	}

	/**
	 * Keeps what changed in the enrolled list for the administrators' notice:
	 * the app addresses added and removed since the notice was last dismissed.
	 *
	 * @param string[] $old The list before.
	 * @param string[] $new The list after.
	 */
	private static function note_change( $old, $new ) {
		$added   = array_values( array_diff( $new, $old ) );
		$removed = array_values( array_diff( $old, $new ) );
		if ( ! $added && ! $removed ) {
			return;
		}
		$note = get_option( self::NOTICE, array() );
		$note = is_array( $note ) ? $note : array();
		$was  = array(
			'added'   => isset( $note['added'] ) && is_array( $note['added'] ) ? $note['added'] : array(),
			'removed' => isset( $note['removed'] ) && is_array( $note['removed'] ) ? $note['removed'] : array(),
		);
		// An app added and then removed again before anyone looked is still named: as removed.
		$now_added   = array_values( array_unique( array_diff( array_merge( $was['added'], $added ), $removed ) ) );
		$now_removed = array_values( array_unique( array_diff( array_merge( $was['removed'], $removed ), $added ) ) );
		update_option(
			self::NOTICE,
			array(
				'at'      => time(),
				'added'   => array_slice( $now_added, 0, 20 ),
				'removed' => array_slice( $now_removed, 0, 20 ),
			),
			false
		);
	}

	/**
	 * Whether a host may be a client's: one of the allowed host suffixes
	 * itself, or a subdomain of one. The default is vibresa.com only.
	 *
	 * @param string $host Lower-case host name.
	 * @return bool
	 */
	public static function host_allowed( $host ) {
		$host = strtolower( (string) $host );
		if ( '' === $host ) {
			return false;
		}
		/**
		 * Filters the hosts whose apps Vibresa may enrol for customer sign-in.
		 * Each entry allows that host and every subdomain of it. The default is
		 * array( 'vibresa.com' ). Add a host only for an app you run there.
		 *
		 *     add_filter( 'vibresa_signin_client_host_suffixes', function ( $suffixes ) {
		 *         $suffixes[] = 'apps.example.com';
		 *         return $suffixes;
		 *     } );
		 *
		 * @param string[] $suffixes Host suffixes.
		 */
		$suffixes = apply_filters( 'vibresa_signin_client_host_suffixes', array( 'vibresa.com' ) );
		foreach ( is_array( $suffixes ) ? $suffixes : array() as $suffix ) {
			if ( ! is_string( $suffix ) ) {
				continue;
			}
			$suffix = strtolower( trim( $suffix, " \t\n\r\0\x0B." ) );
			if ( '' === $suffix ) {
				continue;
			}
			if ( $host === $suffix || ( strlen( $host ) > strlen( $suffix ) + 1 && substr( $host, -strlen( $suffix ) - 1 ) === '.' . $suffix ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Scheme, host and port of a URL, lower case, or '' when it has none.
	 *
	 * @param string $url URL.
	 * @return string
	 */
	public static function origin( $url ) {
		$parts = wp_parse_url( (string) $url );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return '';
		}
		$origin = strtolower( $parts['scheme'] ) . '://' . strtolower( $parts['host'] );
		if ( isset( $parts['port'] ) ) {
			$origin .= ':' . (int) $parts['port'];
		}
		return $origin;
	}

	/**
	 * Whether a URL may be a client document address.
	 *
	 * @param mixed $url URL.
	 * @return true|string True, or the reason it is refused.
	 */
	public static function check_url( $url ) {
		if ( ! is_string( $url ) || '' === $url || strlen( $url ) > 512 || preg_match( '/[\s"\'<>\\\\]/', $url ) ) {
			return 'bad_url';
		}
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return 'bad_url';
		}
		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['query'] ) || isset( $parts['fragment'] ) ) {
			return 'bad_url';
		}
		if ( empty( $parts['path'] ) || '/' === $parts['path'] ) {
			return 'bad_url';
		}
		$scheme = strtolower( $parts['scheme'] );
		$host   = strtolower( $parts['host'] );
		if ( self::insecure() ) {
			if ( 'https' !== $scheme && 'http' !== $scheme ) {
				return 'not_https';
			}
			return self::host_allowed( $host ) ? true : 'host_not_allowed';
		}
		if ( 'https' !== $scheme ) {
			return 'not_https';
		}
		if ( isset( $parts['port'] ) ) {
			return 'bad_url';
		}
		// A DNS name with a dot: never an address, never a bare local name.
		if ( ! preg_match( '/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/', $host ) || preg_match( '/^[0-9.]+$/', $host ) ) {
			return 'bad_url';
		}
		return self::host_allowed( $host ) ? true : 'host_not_allowed';
	}

	/**
	 * Whether an IPv4 address is on the public internet: outside every
	 * special-use block (RFC 6890 and the IANA registry it started).
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function is_public_ipv4( $ip ) {
		if ( ! is_string( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return false;
		}
		$long = ip2long( $ip );
		if ( false === $long ) {
			return false;
		}
		$closed = array(
			array( '0.0.0.0', 8 ),
			array( '10.0.0.0', 8 ),
			array( '100.64.0.0', 10 ),
			array( '127.0.0.0', 8 ),
			array( '169.254.0.0', 16 ),
			array( '172.16.0.0', 12 ),
			array( '192.0.0.0', 24 ),
			array( '192.0.2.0', 24 ),
			array( '192.31.196.0', 24 ),
			array( '192.52.193.0', 24 ),
			array( '192.88.99.0', 24 ),
			array( '192.168.0.0', 16 ),
			array( '192.175.48.0', 24 ),
			array( '198.18.0.0', 15 ),
			array( '198.51.100.0', 24 ),
			array( '203.0.113.0', 24 ),
			array( '224.0.0.0', 3 ),
		);
		foreach ( $closed as $block ) {
			$mask = -1 << ( 32 - $block[1] );
			if ( ( $long & $mask ) === ( ip2long( $block[0] ) & $mask ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Whether an IPv6 address is on the public internet. Only global unicast
	 * (2000::/3) can be, and inside it the special-use blocks are closed too:
	 * 2001::/23 (Teredo, ORCHID, benchmarking and the other protocol
	 * assignments), 2001:db8::/32 and 3fff::/20 (documentation), 2002::/16
	 * (6to4) and 2620:4f:8000::/48. Everything outside 2000::/3 is refused
	 * with it: loopback, unspecified, IPv4-mapped (::ffff:0:0/96), the
	 * translation prefixes (64:ff9b::/96, 64:ff9b:1::/48), discard-only
	 * (100::/64), unique local (fc00::/7), link-local (fe80::/10), multicast.
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function is_public_ipv6( $ip ) {
		if ( ! is_string( $ip ) || ! function_exists( 'inet_pton' ) || ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return false;
		}
		$packed = inet_pton( $ip );
		if ( false === $packed || 16 !== strlen( $packed ) ) {
			return false;
		}
		$hex = bin2hex( $packed );
		if ( '2' !== $hex[0] && '3' !== $hex[0] ) {
			return false;
		}
		if ( '2001' === substr( $hex, 0, 4 ) && in_array( substr( $hex, 4, 2 ), array( '00', '01' ), true ) ) {
			return false;
		}
		foreach ( array( '20010db8', '2002', '3fff0', '2620004f8000' ) as $prefix ) {
			if ( 0 === strpos( $hex, $prefix ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Whether an address, IPv4 or IPv6, is on the public internet.
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function is_public_ip( $ip ) {
		return is_string( $ip ) && ( false !== strpos( $ip, ':' ) ? self::is_public_ipv6( $ip ) : self::is_public_ipv4( $ip ) );
	}

	/**
	 * Every address a name answers with, IPv4 and IPv6.
	 *
	 * @param string $host DNS name.
	 * @return string[]
	 */
	private static function resolve( $host ) {
		$ips = array();
		if ( function_exists( 'dns_get_record' ) ) {
			$v4 = array();
			$v6 = array();
			// A name that does not answer makes dns_get_record() raise a PHP warning; here that is an answer, not an error.
			// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler
			set_error_handler( '__return_true' );
			try {
				$v4 = dns_get_record( $host, DNS_A );
				$v6 = dns_get_record( $host, DNS_AAAA );
			} finally {
				restore_error_handler();
			}
			foreach ( is_array( $v4 ) ? $v4 : array() as $record ) {
				if ( isset( $record['ip'] ) && is_string( $record['ip'] ) ) {
					$ips[] = $record['ip'];
				}
			}
			foreach ( is_array( $v6 ) ? $v6 : array() as $record ) {
				if ( isset( $record['ipv6'] ) && is_string( $record['ipv6'] ) ) {
					$ips[] = $record['ipv6'];
				}
			}
		}
		// The system resolver too (it also reads the hosts file): what it answers must pass the same check.
		$system = gethostbynamel( $host );
		foreach ( is_array( $system ) ? $system : array() as $ip ) {
			$ips[] = $ip;
		}
		return array_values( array_unique( $ips ) );
	}

	/**
	 * Whether this PHP can connect to an address of OUR choosing for a name
	 * (curl's CURLOPT_RESOLVE). Without it a client document is not fetched.
	 *
	 * @return bool
	 */
	public static function can_pin() {
		return function_exists( 'curl_init' ) && function_exists( 'curl_setopt' ) && defined( 'CURLOPT_RESOLVE' );
	}

	/**
	 * GETs one JSON document from a client's host.
	 *
	 * @param string $url URL (checked again here).
	 * @return array|string The decoded object, or the reason there is none.
	 */
	public static function fetch_json( $url ) {
		$allowed = self::check_url( $url );
		if ( true !== $allowed ) {
			return $allowed;
		}
		$args = array(
			'timeout'             => 5,
			'redirection'         => 0,
			'limit_response_size' => self::MAX_BYTES + 1,
			'headers'             => array( 'Accept' => 'application/json' ),
		);

		if ( self::insecure() ) {
			$response = wp_remote_get( $url, $args );
		} else {
			// A proxy set for WordPress (WP_PROXY_HOST) would carry the request: the address checked below would not be
			// the one connected to, and the pin would only name the proxy's view of the name. Then no call is made.
			if ( class_exists( 'WP_HTTP_Proxy' ) ) {
				$proxy = new WP_HTTP_Proxy();
				if ( $proxy->is_enabled() && $proxy->send_through_proxy( $url ) ) {
					return 'cannot_pin';
				}
			}
			$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
			$ips  = self::resolve( $host );
			if ( ! $ips ) {
				return 'unreachable';
			}
			$pin_to = '';
			foreach ( $ips as $ip ) {
				if ( ! self::is_public_ip( $ip ) ) {
					return 'private_address';
				}
				// IPv4 first: a server without an IPv6 route still reaches it.
				if ( '' === $pin_to || ( false !== strpos( $pin_to, ':' ) && false === strpos( $ip, ':' ) ) ) {
					$pin_to = $ip;
				}
			}
			// Connect to the address that was checked, not to whatever the name
			// answers a moment later. Without a way to do that, do not connect.
			if ( ! self::can_pin() ) {
				return 'cannot_pin';
			}
			$pin    = $host . ':443:' . $pin_to;
			$pinned = false;
			$hook   = static function ( $handle ) use ( $pin, &$pinned ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- inside WordPress's own http_api_curl hook; there is no HTTP API argument for this.
				$pinned = curl_setopt( $handle, CURLOPT_RESOLVE, array( $pin ) );
			};
			add_action( 'http_api_curl', $hook );
			$args['reject_unsafe_urls'] = true;
			$response                   = wp_safe_remote_get( $url, $args );
			remove_action( 'http_api_curl', $hook );
			if ( ! $pinned ) {
				// WordPress used another transport after all: whatever answered was not the checked address.
				return 'cannot_pin';
			}
		}

		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return 'unreachable';
		}
		$body = (string) wp_remote_retrieve_body( $response );
		if ( strlen( $body ) > self::MAX_BYTES ) {
			return 'too_large';
		}
		$type = wp_remote_retrieve_header( $response, 'content-type' );
		$type = is_array( $type ) ? implode( ',', $type ) : (string) $type;
		if ( false === stripos( $type, 'json' ) ) {
			return 'not_json';
		}
		$doc = json_decode( $body, true );
		return is_array( $doc ) ? $doc : 'not_json';
	}

	/**
	 * Checks a fetched client document.
	 *
	 * @param string $client_id The address it was fetched from.
	 * @param array  $doc       The document.
	 * @return array|string The client (client_id, name, host, redirect_uris, keys), or the reason it is refused.
	 */
	public static function validate_document( $client_id, $doc ) {
		if ( ! isset( $doc['client_id'] ) || ! is_string( $doc['client_id'] ) || $doc['client_id'] !== $client_id ) {
			return 'client_id_mismatch';
		}
		foreach ( array_keys( $doc ) as $key ) {
			if ( 0 === strpos( (string) $key, 'client_secret' ) ) {
				return 'has_secret';
			}
		}
		if ( ! isset( $doc['token_endpoint_auth_method'] ) || 'private_key_jwt' !== $doc['token_endpoint_auth_method'] ) {
			return 'not_private_key_jwt';
		}
		if ( isset( $doc['grant_types'] ) && ( ! is_array( $doc['grant_types'] ) || ! in_array( 'authorization_code', $doc['grant_types'], true ) ) ) {
			return 'bad_grant_types';
		}
		if ( isset( $doc['response_types'] ) && ( ! is_array( $doc['response_types'] ) || ! in_array( 'code', $doc['response_types'], true ) ) ) {
			return 'bad_grant_types';
		}

		$origin    = self::origin( $client_id );
		$redirects = array();
		if ( isset( $doc['redirect_uris'] ) && is_array( $doc['redirect_uris'] ) ) {
			foreach ( $doc['redirect_uris'] as $uri ) {
				if ( ! is_string( $uri ) || '' === $uri || strlen( $uri ) > 2048 || false !== strpos( $uri, '#' ) ) {
					continue;
				}
				// The app's own callback, on the app's own origin (Client ID Metadata Document draft-03, section 4.4:
				// a server MAY restrict redirect_uris to the origin of the client_id).
				if ( '' === $origin || self::origin( $uri ) !== $origin ) {
					continue;
				}
				$redirects[] = $uri;
				if ( count( $redirects ) >= 10 ) {
					break;
				}
			}
		}
		if ( ! $redirects ) {
			return 'no_redirect_uri';
		}

		// Where the app may ask this site's logout to send the browser back to (OpenID Connect RP-Initiated
		// Logout 1.0, section 3.1: the Dynamic Client Registration member post_logout_redirect_uris). Optional.
		// The same rules as redirect_uris: the app's own origin, no fragment, at most 10. Only these are kept,
		// and the logout door redirects only to one of them, compared byte for byte (section 3).
		$after_logout = array();
		if ( isset( $doc['post_logout_redirect_uris'] ) && is_array( $doc['post_logout_redirect_uris'] ) ) {
			foreach ( $doc['post_logout_redirect_uris'] as $uri ) {
				if ( ! is_string( $uri ) || '' === $uri || strlen( $uri ) > 2048 || false !== strpos( $uri, '#' ) || preg_match( '/[\x00-\x20\x7f"\'<>\\\\]/', $uri ) ) {
					continue;
				}
				if ( '' === $origin || self::origin( $uri ) !== $origin ) {
					continue;
				}
				$after_logout[] = $uri;
				if ( count( $after_logout ) >= 10 ) {
					break;
				}
			}
		}

		$raw = array();
		if ( isset( $doc['jwks']['keys'] ) && is_array( $doc['jwks']['keys'] ) ) {
			$raw = $doc['jwks']['keys'];
		} elseif ( isset( $doc['jwks_uri'] ) && is_string( $doc['jwks_uri'] ) && self::origin( $doc['jwks_uri'] ) === $origin ) {
			$set = self::fetch_json( $doc['jwks_uri'] );
			if ( is_array( $set ) && isset( $set['keys'] ) && is_array( $set['keys'] ) ) {
				$raw = $set['keys'];
			}
		}
		$keys = array();
		foreach ( array_slice( $raw, 0, 20 ) as $jwk ) {
			$key = Vibresa_Signin_Jose::public_key( $jwk );
			if ( null !== $key ) {
				$keys[] = $key;
			}
			if ( count( $keys ) >= 10 ) {
				break;
			}
		}
		if ( ! $keys ) {
			return 'no_key';
		}

		$host = strtolower( (string) wp_parse_url( $client_id, PHP_URL_HOST ) );
		$name = isset( $doc['client_name'] ) && is_string( $doc['client_name'] ) ? sanitize_text_field( $doc['client_name'] ) : '';
		if ( strlen( $name ) > 80 ) {
			$name = substr( $name, 0, 80 );
		}
		return array(
			'client_id'                 => $client_id,
			'name'                      => '' !== $name ? $name : $host,
			'host'                      => $host,
			'redirect_uris'             => $redirects,
			'post_logout_redirect_uris' => $after_logout,
			'keys'                      => $keys,
		);
	}

	/**
	 * Fetches and checks a client document, enrolled or not (enrolment uses
	 * this before it stores anything).
	 *
	 * @param string $client_id The document's address.
	 * @return array|string The client, or the reason it is refused.
	 */
	public static function read( $client_id ) {
		$doc = self::fetch_json( $client_id );
		if ( ! is_array( $doc ) ) {
			return $doc;
		}
		return self::validate_document( $client_id, $doc );
	}

	/**
	 * An ENROLLED client, from its document (kept for ten minutes).
	 *
	 * @param mixed $client_id Client id.
	 * @param bool  $fresh     Fetch the document again even if one is kept.
	 * @return array|string The client, or the reason there is none.
	 */
	public static function load( $client_id, $fresh = false ) {
		if ( ! self::is_enrolled( $client_id ) ) {
			return 'not_enrolled';
		}
		// Enrolled before the host list was narrowed (or before 0.7.1): no longer a client.
		$allowed = self::check_url( $client_id );
		if ( true !== $allowed ) {
			return $allowed;
		}
		$cache = self::cache_key( $client_id );
		if ( ! $fresh ) {
			$kept = get_transient( $cache );
			// A copy kept by 0.5.0 has no post_logout_redirect_uris: it is read again rather than taken as "none".
			if ( is_array( $kept ) && isset( $kept['client_id'], $kept['keys'], $kept['redirect_uris'], $kept['post_logout_redirect_uris'] ) && $kept['client_id'] === $client_id ) {
				return $kept;
			}
		}
		// Every real fetch is counted: an enrolled client whose document is
		// down cannot be turned into a stream of outbound calls.
		if ( ! Vibresa_Rate_Limit::hit( 'cimd', md5( $client_id ), 20, MINUTE_IN_SECONDS ) ) {
			return 'unreachable';
		}
		$client = self::read( $client_id );
		if ( is_array( $client ) ) {
			set_transient( $cache, $client, self::DOC_TTL );
		}
		return $client;
	}

	/**
	 * Keeps a client that was just read (enrolment).
	 *
	 * @param array $client From read().
	 */
	public static function remember( $client ) {
		if ( is_array( $client ) && isset( $client['client_id'] ) ) {
			set_transient( self::cache_key( $client['client_id'] ), $client, self::DOC_TTL );
		}
	}

	/**
	 * Transient name for a client's document.
	 *
	 * @param string $client_id Client id.
	 * @return string
	 */
	private static function cache_key( $client_id ) {
		return 'vibresa_cimd_' . md5( (string) $client_id );
	}
}
