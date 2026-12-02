<?php
/**
 * ES256 (ECDSA P-256 with SHA-256) verification of a compact JWS, with PHP's
 * openssl only. Used for one thing: the connected app's client assertion at
 * the token and revocation endpoints (RFC 7523, private_key_jwt).
 *
 * Two conversions are needed, because openssl speaks ASN.1 and JOSE does not:
 *
 *   - the key: a JWK carries the public point as x and y (32 bytes each).
 *     openssl wants a SubjectPublicKeyInfo. For P-256 that is a fixed 26-byte
 *     prefix (the algorithm ecPublicKey and the curve prime256v1), then the
 *     uncompressed point 0x04 || x || y.
 *   - the signature: JOSE carries r || s (64 bytes, RFC 7518 section 3.4).
 *     openssl wants DER: SEQUENCE { INTEGER r, INTEGER s }, each integer
 *     without leading zero bytes, and with one zero byte in front when its
 *     first bit is set (so it is not read as negative).
 *
 * Nothing here signs: the site holds no key.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * JOSE helpers.
 */
class Vibresa_Signin_Jose {

	/**
	 * SubjectPublicKeyInfo header for an uncompressed P-256 point, in hex:
	 * SEQUENCE(89) { SEQUENCE(19) { OID 1.2.840.10045.2.1, OID 1.2.840.10045.3.1.7 }, BIT STRING(66) 00 ... }.
	 */
	const SPKI_P256_PREFIX = '3059301306072a8648ce3d020106082a8648ce3d030107034200';

	/**
	 * Longest compact JWS read.
	 */
	const MAX_JWT = 8192;

	/**
	 * Base64url to bytes. False for anything that is not base64url.
	 *
	 * @param mixed $text Text.
	 * @return string|false
	 */
	public static function b64url_decode( $text ) {
		if ( ! is_string( $text ) || '' === $text || ! preg_match( '/^[A-Za-z0-9_-]+$/', $text ) ) {
			return false;
		}
		$rest = strlen( $text ) % 4;
		if ( 1 === $rest ) {
			return false;
		}
		if ( $rest ) {
			$text .= str_repeat( '=', 4 - $rest );
		}
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- JOSE encoding (RFC 7515), not obfuscation.
		return base64_decode( strtr( $text, '-_', '+/' ), true );
	}

	/**
	 * Bytes to base64url, no padding.
	 *
	 * @param string $bytes Bytes.
	 * @return string
	 */
	public static function b64url_encode( $bytes ) {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- JOSE encoding (RFC 7515), not obfuscation.
		return rtrim( strtr( base64_encode( (string) $bytes ), '+/', '-_' ), '=' );
	}

	/**
	 * A JWK as a public P-256 signature key this class can use, or null.
	 * Kept as text (x and y stay base64url) so it can be cached in a transient.
	 *
	 * @param mixed $jwk One member of a JWK set.
	 * @return array|null kid (may be ''), x, y.
	 */
	public static function public_key( $jwk ) {
		if ( ! is_array( $jwk ) || isset( $jwk['d'] ) ) {
			return null;
		}
		if ( ! isset( $jwk['kty'], $jwk['crv'], $jwk['x'], $jwk['y'] ) || 'EC' !== $jwk['kty'] || 'P-256' !== $jwk['crv'] ) {
			return null;
		}
		if ( isset( $jwk['use'] ) && 'sig' !== $jwk['use'] ) {
			return null;
		}
		if ( isset( $jwk['alg'] ) && 'ES256' !== $jwk['alg'] ) {
			return null;
		}
		$x = self::b64url_decode( $jwk['x'] );
		$y = self::b64url_decode( $jwk['y'] );
		if ( false === $x || false === $y || 32 !== strlen( $x ) || 32 !== strlen( $y ) ) {
			return null;
		}
		$kid = ( isset( $jwk['kid'] ) && is_string( $jwk['kid'] ) && strlen( $jwk['kid'] ) <= 256 ) ? $jwk['kid'] : '';
		return array(
			'kid' => $kid,
			'x'   => $jwk['x'],
			'y'   => $jwk['y'],
		);
	}

	/**
	 * Splits a compact JWS. Nothing is verified here.
	 *
	 * @param mixed $jwt The token.
	 * @return array|null header, claims, input (what was signed), signature (raw bytes).
	 */
	public static function parse( $jwt ) {
		if ( ! is_string( $jwt ) || strlen( $jwt ) > self::MAX_JWT ) {
			return null;
		}
		$parts = explode( '.', $jwt );
		if ( 3 !== count( $parts ) ) {
			return null;
		}
		$head = self::b64url_decode( $parts[0] );
		$body = self::b64url_decode( $parts[1] );
		$sig  = self::b64url_decode( $parts[2] );
		if ( false === $head || false === $body || false === $sig ) {
			return null;
		}
		$header = json_decode( $head, true );
		$claims = json_decode( $body, true );
		if ( ! is_array( $header ) || ! is_array( $claims ) ) {
			return null;
		}
		return array(
			'header'    => $header,
			'claims'    => $claims,
			'input'     => $parts[0] . '.' . $parts[1],
			'signature' => $sig,
		);
	}

	/**
	 * A raw r || s signature as DER, or false when it cannot be one.
	 *
	 * @param string $raw 64 bytes.
	 * @return string|false
	 */
	public static function raw_to_der( $raw ) {
		if ( ! is_string( $raw ) || 64 !== strlen( $raw ) ) {
			return false;
		}
		$ints = array();
		foreach ( array( substr( $raw, 0, 32 ), substr( $raw, 32, 32 ) ) as $int ) {
			$int = ltrim( $int, "\x00" );
			if ( '' === $int ) {
				// r or s of zero is never a valid signature.
				return false;
			}
			if ( ord( $int[0] ) & 0x80 ) {
				$int = "\x00" . $int;
			}
			$ints[] = "\x02" . chr( strlen( $int ) ) . $int;
		}
		$body = $ints[0] . $ints[1];
		// At most 2 * (2 + 33) = 70 bytes, so the length fits one byte.
		return "\x30" . chr( strlen( $body ) ) . $body;
	}

	/**
	 * Whether an ES256 signature over $input verifies under the key.
	 *
	 * @param string $input     The signing input (header.payload).
	 * @param string $signature Raw r || s.
	 * @param array  $key       From public_key().
	 * @return bool
	 */
	public static function verify_es256( $input, $signature, $key ) {
		if ( ! function_exists( 'openssl_verify' ) || ! function_exists( 'openssl_pkey_get_public' ) ) {
			return false;
		}
		if ( ! is_array( $key ) || ! isset( $key['x'], $key['y'] ) ) {
			return false;
		}
		$x = self::b64url_decode( $key['x'] );
		$y = self::b64url_decode( $key['y'] );
		if ( false === $x || false === $y || 32 !== strlen( $x ) || 32 !== strlen( $y ) ) {
			return false;
		}
		$der = self::raw_to_der( $signature );
		if ( false === $der ) {
			return false;
		}
		$spki = hex2bin( self::SPKI_P256_PREFIX ) . "\x04" . $x . $y;
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- PEM armour for openssl.
		$pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split( base64_encode( $spki ), 64, "\n" ) . "-----END PUBLIC KEY-----\n";
		// openssl refuses a point that is not on the curve.
		$public = openssl_pkey_get_public( $pem );
		if ( false === $public ) {
			return false;
		}
		return 1 === openssl_verify( (string) $input, $der, $public, OPENSSL_ALGO_SHA256 );
	}
}
