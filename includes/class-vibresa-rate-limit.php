<?php
/**
 * Fixed-window rate limiting.
 *
 * Each counter is one row of the plugin's table (Vibresa_Signin_Store,
 * kind "rl"), raised by ONE statement, so two requests at the same moment
 * are both counted and no more than the limit can pass (0.7.1; before, a
 * transient was read and written back, and two requests could both read
 * the same count). The window starts at a counter's first hit. A site
 * whose database refuses the table falls back to transients.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * Rate limiter.
 */
class Vibresa_Rate_Limit {

	/**
	 * How a counter is named.
	 *
	 * @param string $bucket Bucket.
	 * @param string $key    Key.
	 * @return string SHA-256 hex.
	 */
	private static function counter( $bucket, $key ) {
		return hash( 'sha256', 'rl|' . $bucket . '|' . $key );
	}

	/**
	 * Counts one hit for a bucket and key. Returns true while under the limit.
	 *
	 * @param string $bucket Short bucket name, such as "read" or "contact-ip".
	 * @param string $key    The thing being limited, such as an IP address.
	 * @param int    $limit  Hits allowed per window.
	 * @param int    $window Window length in seconds.
	 * @return bool True if this hit is allowed.
	 */
	public static function hit( $bucket, $key, $limit, $window ) {
		if ( Vibresa_Signin_Store::ready() ) {
			if ( 1 === wp_rand( 1, 200 ) ) {
				Vibresa_Signin_Store::gc_counters();
			}
			$count = Vibresa_Signin_Store::count_hit( self::counter( $bucket, $key ), $window );
			if ( null !== $count ) {
				return $count <= (int) $limit;
			}
		}
		return self::hit_transient( $bucket, $key, $limit, $window );
	}

	/**
	 * How many hits a bucket and key has in its current window, without counting one.
	 *
	 * @param string $bucket Bucket.
	 * @param string $key    Key.
	 * @return int
	 */
	public static function used( $bucket, $key ) {
		if ( Vibresa_Signin_Store::ready() ) {
			return Vibresa_Signin_Store::hits( self::counter( $bucket, $key ) );
		}
		$state = get_transient( 'vibresa_rl_' . md5( $bucket . '|' . $key ) );
		return ( is_array( $state ) && isset( $state['count'], $state['reset'] ) && $state['reset'] > time() ) ? (int) $state['count'] : 0;
	}

	/**
	 * The fallback for a database without the plugin's table: a transient,
	 * read and written back (not atomic).
	 *
	 * @param string $bucket Bucket.
	 * @param string $key    Key.
	 * @param int    $limit  Hits allowed per window.
	 * @param int    $window Window length in seconds.
	 * @return bool
	 */
	private static function hit_transient( $bucket, $key, $limit, $window ) {
		$name  = 'vibresa_rl_' . md5( $bucket . '|' . $key );
		$state = get_transient( $name );
		$now   = time();

		if ( ! is_array( $state ) || empty( $state['reset'] ) || $state['reset'] <= $now ) {
			$state = array(
				'count' => 0,
				'reset' => $now + $window,
			);
		}

		if ( $state['count'] >= $limit ) {
			return false;
		}

		++$state['count'];
		set_transient( $name, $state, max( 1, $state['reset'] - $now ) );
		return true;
	}

	/**
	 * The caller's IP address.
	 *
	 * REMOTE_ADDR, and nothing a caller can write: headers such as
	 * X-Forwarded-For are never read here. A site behind a proxy or CDN sees
	 * the proxy's address in REMOTE_ADDR for every visitor, so all of them
	 * would share one count; its owner names the header THEIR proxy sets
	 * with the "vibresa_chat_apps_client_ip" filter:
	 *
	 *     add_filter( 'vibresa_chat_apps_client_ip', function ( $ip ) {
	 *         // Only when every request reaches this server through the proxy.
	 *         return isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? $_SERVER['HTTP_CF_CONNECTING_IP'] : $ip;
	 *     } );
	 *
	 * What the filter returns is used only when it is an IP address; anything
	 * else leaves REMOTE_ADDR in place.
	 *
	 * @return string IP address, or "unknown".
	 */
	public static function client_ip() {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$remote = filter_var( $remote, FILTER_VALIDATE_IP ) ? $remote : 'unknown';

		/**
		 * Filters the IP address used for rate limiting. For a site behind a
		 * trusted proxy or CDN: return the address from the header that proxy
		 * sets. Never return a header a visitor can write themselves.
		 *
		 * @param string $ip The REMOTE_ADDR value, validated ("unknown" when there is none).
		 */
		$ip = apply_filters( 'vibresa_chat_apps_client_ip', $remote );
		$ip = ( is_string( $ip ) && filter_var( trim( $ip ), FILTER_VALIDATE_IP ) ) ? trim( $ip ) : $remote;
		return self::bucket_ip( $ip );
	}

	/**
	 * IPv6 callers are limited per /64: one host usually holds a whole /64,
	 * so counting single addresses would let one caller rotate through
	 * billions of keys (and fill the options table with transients).
	 *
	 * @param string $ip A validated IP or "unknown".
	 * @return string
	 */
	private static function bucket_ip( $ip ) {
		if ( false === strpos( $ip, ':' ) || ! function_exists( 'inet_pton' ) ) {
			return $ip;
		}
		$packed = inet_pton( $ip );
		if ( false === $packed || 16 !== strlen( $packed ) ) {
			return $ip;
		}
		$prefix = inet_ntop( substr( $packed, 0, 8 ) . str_repeat( "\0", 8 ) );
		return false === $prefix ? $ip : $prefix . '/64';
	}
}
