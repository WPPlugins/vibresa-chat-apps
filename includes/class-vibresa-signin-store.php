<?php
/**
 * Storage for customer sign-in: one table, <prefix>vibresa_signin.
 *
 * A row is an authorization code (kept for a day once used, so a replay is
 * recognised), an access token, a refresh token, a used client-assertion id
 * ("jti") or a remembered consent. What is stored of each
 * secret is its SHA-256; the secret itself exists only in the answer that
 * issued it. No name and no email address is stored: a row names a WordPress
 * user by id.
 *
 * A remembered consent ("consent") holds no secret at all. Its hash is the
 * SHA-256 of "consent|<user id>|<client hash>|<resource>", so there is at
 * most one per person, app and resource; scope is what the person allowed;
 * data is the redirect URI and a fingerprint of the app's keys at that time,
 * and when Allow was pressed.
 *
 * Every "use it once" is ONE SQL statement: an UPDATE ... WHERE used = 0 that
 * either changes the row or does not, or an INSERT IGNORE on the unique hash.
 * Two requests racing for the same code or refresh token cannot both win.
 *
 * Two kinds of row are not about sign-in and exist whether or not it is on
 * (0.7.1): "rid", the request id of a signed call from Vibresa, kept for ten
 * minutes so it is accepted once (INSERT IGNORE, like a client assertion's
 * jti); and "rl", one rate-limit counter (used = the count, expires = when
 * the window ends), raised by one INSERT ... ON DUPLICATE KEY UPDATE so two
 * requests at the same moment are both counted. Neither names a person.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * The sign-in table.
 */
class Vibresa_Signin_Store {

	const DB_VERSION = '1';
	const DB_OPTION  = 'vibresa_signin_db';

	/**
	 * Table name for the current site.
	 *
	 * @return string
	 */
	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'vibresa_signin';
	}

	/**
	 * Whether the table was created at this version.
	 *
	 * @return bool
	 */
	public static function installed() {
		return self::DB_VERSION === get_option( self::DB_OPTION, '' );
	}

	/**
	 * Creates the table when it is missing. True when it is there.
	 *
	 * @return bool
	 */
	public static function ready() {
		if ( self::installed() ) {
			return true;
		}
		// The table is asked for by every signed call and every limit (0.7.1), not only by sign-in: a database that
		// refused to make it is not asked again for an hour.
		if ( false !== get_transient( 'vibresa_signin_db_failed' ) ) {
			return false;
		}
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$table   = self::table();
		$collate = $wpdb->get_charset_collate();
		dbDelta(
			"CREATE TABLE {$table} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  kind varchar(8) NOT NULL,
  hash char(64) NOT NULL,
  family char(32) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  client char(64) NOT NULL DEFAULT '',
  scope varchar(191) NOT NULL DEFAULT '',
  data text NULL,
  expires bigint(20) unsigned NOT NULL DEFAULT 0,
  used bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY hash (hash),
  KEY family (family),
  KEY user_id (user_id),
  KEY expires (expires)
) {$collate};"
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
		if ( $found !== $table ) {
			set_transient( 'vibresa_signin_db_failed', 1, HOUR_IN_SECONDS );
			return false;
		}
		update_option( self::DB_OPTION, self::DB_VERSION, false );
		return true;
	}

	/**
	 * Adds a row. False when the hash is already there (or on a database error).
	 *
	 * @param string $kind   code, access, refresh or jti.
	 * @param string $hash   SHA-256 hex of the secret.
	 * @param array  $fields family, user_id, client, scope, data, expires.
	 * @return bool
	 */
	public static function put( $kind, $hash, $fields ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->query(
			$wpdb->prepare(
				'INSERT IGNORE INTO %i (kind, hash, family, user_id, client, scope, data, expires, used) VALUES (%s, %s, %s, %d, %s, %s, %s, %d, 0)',
				self::table(),
				$kind,
				$hash,
				isset( $fields['family'] ) ? (string) $fields['family'] : '',
				isset( $fields['user_id'] ) ? (int) $fields['user_id'] : 0,
				isset( $fields['client'] ) ? (string) $fields['client'] : '',
				isset( $fields['scope'] ) ? (string) $fields['scope'] : '',
				isset( $fields['data'] ) ? (string) $fields['data'] : '',
				isset( $fields['expires'] ) ? (int) $fields['expires'] : 0
			)
		);
		return 1 === $rows;
	}

	/**
	 * A row by kind and hash, whatever its state.
	 *
	 * @param string $kind Kind.
	 * @param string $hash Hash.
	 * @return array|null
	 */
	public static function find( $kind, $hash ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE hash = %s AND kind = %s', self::table(), $hash, $kind ), ARRAY_A );
		return is_array( $row ) ? $row : null;
	}

	/**
	 * A row that is unused and not expired.
	 *
	 * @param string $kind Kind.
	 * @param string $hash Hash.
	 * @return array|null
	 */
	public static function live( $kind, $hash ) {
		$row = self::find( $kind, $hash );
		if ( null === $row || 0 !== (int) $row['used'] || (int) $row['expires'] <= time() ) {
			return null;
		}
		return $row;
	}

	/**
	 * Uses an authorization code: one statement marks it used, and only the
	 * caller whose statement changed the row gets it back.
	 *
	 * The used row is KEPT for $keep more seconds (the same statement moves
	 * its expiry), so the clean-up does not erase the evidence: a second
	 * presentation within that time is recognised as a replay and ends what
	 * the first one was given (RFC 6749 section 4.1.2). A used code is never
	 * "live" again: used > 0.
	 *
	 * Only the client the code was issued to can use it (0.7.1): another
	 * client's attempt changes nothing, and the code still works for its own.
	 *
	 * @param string $hash   Hash of the code.
	 * @param string $client Hash of the client id presenting it.
	 * @param int    $keep   Seconds a used code is remembered.
	 * @return array|null
	 */
	public static function take_code( $hash, $client, $keep ) {
		global $wpdb;
		$now = time();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->query( $wpdb->prepare( "UPDATE %i SET used = %d, expires = %d WHERE hash = %s AND kind = 'code' AND client = %s AND used = 0 AND expires > %d", self::table(), $now, $now + max( 0, (int) $keep ), $hash, (string) $client, $now ) );
		return 1 === $rows ? self::find( 'code', $hash ) : null;
	}

	/**
	 * Rotates a refresh token: one statement marks it used and keeps the row
	 * for $keep more seconds (so a second presentation is recognised).
	 *
	 * @param string $hash   Hash of the refresh token.
	 * @param string $client Hash of the client id it must belong to.
	 * @param int    $keep   Seconds a used token is remembered.
	 * @return array|null The row as it was issued, or null when this caller did not win it.
	 */
	public static function rotate( $hash, $client, $keep ) {
		global $wpdb;
		$now = time();
		$row = self::find( 'refresh', $hash );
		if ( null === $row ) {
			return null;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->query(
			$wpdb->prepare(
				"UPDATE %i SET used = %d, expires = LEAST(expires, %d) WHERE hash = %s AND kind = 'refresh' AND client = %s AND used = 0 AND expires > %d",
				self::table(),
				$now,
				$now + (int) $keep,
				$hash,
				$client,
				$now
			)
		);
		return 1 === $rows ? $row : null;
	}

	/**
	 * How a remembered consent is named: one per person, app and resource.
	 *
	 * @param int    $user_id  WordPress user id.
	 * @param string $client   Hash of the client id.
	 * @param string $resource The resource.
	 * @return string SHA-256 hex.
	 */
	public static function consent_hash( $user_id, $client, $resource ) {
		return hash( 'sha256', 'consent|' . (int) $user_id . '|' . $client . '|' . $resource );
	}

	/**
	 * Writes a row in place of whatever has that hash.
	 *
	 * @param string $kind   Kind.
	 * @param string $hash   Hash.
	 * @param array  $fields As put().
	 * @return bool
	 */
	public static function replace( $kind, $hash, $fields ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE hash = %s', self::table(), $hash ) );
		return self::put( $kind, $hash, $fields );
	}

	/**
	 * Moves a row's expiry.
	 *
	 * @param string $hash    Hash.
	 * @param int    $expires New expiry (unix seconds).
	 */
	public static function touch( $hash, $expires ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query( $wpdb->prepare( 'UPDATE %i SET expires = %d WHERE hash = %s', self::table(), (int) $expires, $hash ) );
	}

	/**
	 * Ends what one person granted one app: every row, or only one kind.
	 *
	 * @param int    $user_id WordPress user id.
	 * @param string $client  Hash of the client id.
	 * @param string $kind    A kind, or '' for all of them.
	 */
	public static function delete_user_client( $user_id, $client, $kind = '' ) {
		global $wpdb;
		$user_id = (int) $user_id;
		if ( $user_id <= 0 || ! is_string( $client ) || '' === $client || ! self::installed() ) {
			return;
		}
		if ( '' === $kind ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE user_id = %d AND client = %s', self::table(), $user_id, $client ) );
			return;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE user_id = %d AND client = %s AND kind = %s', self::table(), $user_id, $client, $kind ) );
	}

	/**
	 * The consents a person has standing.
	 *
	 * @param int $user_id WordPress user id.
	 * @return array[]
	 */
	public static function consents_of( $user_id ) {
		global $wpdb;
		$user_id = (int) $user_id;
		if ( $user_id <= 0 || ! self::installed() ) {
			return array();
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE user_id = %d AND kind = 'consent' AND expires > %d ORDER BY id", self::table(), $user_id, time() ), ARRAY_A );
		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Ends a grant: its code, access tokens and refresh tokens.
	 *
	 * @param string $family Family id.
	 */
	public static function delete_family( $family ) {
		global $wpdb;
		if ( ! is_string( $family ) || '' === $family ) {
			return;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE family = %s', self::table(), $family ) );
	}

	/**
	 * How many rows name a person, whatever their state.
	 *
	 * @param int $user_id WordPress user id.
	 * @return int
	 */
	public static function count_user( $user_id ) {
		global $wpdb;
		$user_id = (int) $user_id;
		if ( $user_id <= 0 || ! self::installed() ) {
			return 0;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE user_id = %d', self::table(), $user_id ) );
	}

	/**
	 * Ends everything a person granted.
	 *
	 * @param int $user_id WordPress user id.
	 */
	public static function delete_user( $user_id ) {
		global $wpdb;
		$user_id = (int) $user_id;
		if ( $user_id <= 0 || ! self::installed() ) {
			return;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE user_id = %d', self::table(), $user_id ) );
	}

	/**
	 * Ends everything of every client that is not in the list.
	 *
	 * @param string[] $keep Hashes of the client ids that stay.
	 */
	public static function delete_clients_except( $keep ) {
		global $wpdb;
		if ( ! self::installed() ) {
			return;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$clients = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT client FROM %i WHERE client <> ''", self::table() ) );
		foreach ( (array) $clients as $client ) {
			if ( in_array( $client, (array) $keep, true ) ) {
				continue;
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE client = %s', self::table(), $client ) );
		}
	}

	/**
	 * Ends every grant: every code, token and remembered consent. The request
	 * ids and rate-limit counters stay (they are not grants, and forgetting a
	 * request id would let that signed request be accepted again).
	 */
	public static function delete_all() {
		global $wpdb;
		if ( ! self::installed() ) {
			return;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE id > %d AND kind NOT IN ('rid', 'rl')", self::table(), 0 ) );
	}

	/**
	 * Takes a key that may be used once while it lives ($expires): one
	 * INSERT IGNORE on the unique hash, or, when the row is there but has
	 * expired (the clean-up has not run yet), one UPDATE that renews only an
	 * expired row. Of two requests racing for the same key, one wins.
	 *
	 * @param string $kind    rid.
	 * @param string $hash    SHA-256 hex of the key.
	 * @param int    $expires Until when it counts as used (unix seconds).
	 * @return bool|null True for the first use, false when it was used, null on a database error.
	 */
	public static function once( $kind, $hash, $expires ) {
		global $wpdb;
		$now = time();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO %i (kind, hash, expires, used) VALUES (%s, %s, %d, %d)', self::table(), $kind, $hash, (int) $expires, $now ) );
		if ( false === $rows ) {
			return null;
		}
		if ( 1 === $rows ) {
			return true;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->query( $wpdb->prepare( 'UPDATE %i SET expires = %d, used = %d WHERE hash = %s AND kind = %s AND expires <= %d', self::table(), (int) $expires, $now, $hash, $kind, $now ) );
		if ( false === $rows ) {
			return null;
		}
		return 1 === $rows;
	}

	/**
	 * Counts one hit on a rate-limit counter and returns the count in this
	 * window, the hit included. The raise is ONE statement: a window that has
	 * ended starts again at 1, otherwise the count goes up by one. Two hits at
	 * the same moment are both counted, so no more than the limit can ever
	 * see a count within it.
	 *
	 * @param string $hash   SHA-256 hex naming the counter.
	 * @param int    $window Window length in seconds, from the first hit.
	 * @return int|null The count, or null on a database error.
	 */
	public static function count_hit( $hash, $window ) {
		global $wpdb;
		$now   = time();
		$reset = $now + max( 1, (int) $window );
		// The assignments run left to right and `used` is set first, so both read the row's OLD expiry. LAST_INSERT_ID(expr)
		// hands THIS statement's count back on this connection: a SELECT afterwards could already see the next request's
		// hit, and two requests at the limit would then both be refused.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->query( $wpdb->prepare( "INSERT INTO %i (kind, hash, expires, used) VALUES ('rl', %s, %d, 1) ON DUPLICATE KEY UPDATE used = LAST_INSERT_ID(IF(expires <= %d, 1, used + 1)), expires = IF(expires <= %d, %d, expires)", self::table(), $hash, $reset, $now, $now, $reset ) );
		if ( false === $rows ) {
			return null;
		}
		if ( 1 === $rows ) {
			return 1; // a new counter: this is its first hit
		}
		if ( 2 === $rows ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$mine = $wpdb->get_var( 'SELECT LAST_INSERT_ID()' );
			if ( null !== $mine && (int) $mine > 0 ) {
				return (int) $mine;
			}
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$used = $wpdb->get_var( $wpdb->prepare( "SELECT used FROM %i WHERE hash = %s AND kind = 'rl'", self::table(), $hash ) );
		return null === $used ? null : (int) $used;
	}

	/**
	 * A rate-limit counter's count in its current window, without counting.
	 *
	 * @param string $hash SHA-256 hex naming the counter.
	 * @return int 0 when there is none or its window has ended.
	 */
	public static function hits( $hash ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$used = $wpdb->get_var( $wpdb->prepare( "SELECT used FROM %i WHERE hash = %s AND kind = 'rl' AND expires > %d", self::table(), $hash, time() ) );
		return null === $used ? 0 : (int) $used;
	}

	/**
	 * Deletes expired request ids and rate-limit counters. They are made
	 * whether or not sign-in is on (when the hourly clean-up does not run),
	 * so the code that makes them calls this now and then.
	 */
	public static function gc_counters() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE kind IN ('rid', 'rl') AND expires < %d", self::table(), time() ) );
	}

	/**
	 * Deletes expired rows.
	 */
	public static function gc() {
		global $wpdb;
		if ( ! self::installed() ) {
			return;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE expires < %d', self::table(), time() ) );
	}
}
