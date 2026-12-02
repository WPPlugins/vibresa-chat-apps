<?php
/**
 * Settings > ChatGPT & Claude.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * Admin page.
 */
class Vibresa_Admin {

	const PAGE = 'vibresa-chat-apps';

	/**
	 * Hooks.
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'register_settings' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( VIBRESA_CHAT_APPS_FILE ), array( __CLASS__, 'action_links' ) );
		add_action( 'admin_notices', array( __CLASS__, 'clients_notice' ) );
		add_action( 'admin_post_vibresa_signin_clients_seen', array( __CLASS__, 'handle_clients_seen' ) );
	}

	/**
	 * The notice every administrator sees after Vibresa changed which apps
	 * may sign customers in, until one of them dismisses it (0.7.1). It names
	 * the apps by host, added and removed.
	 */
	public static function clients_notice() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$note = get_option( Vibresa_Signin_Clients::NOTICE, array() );
		if ( ! is_array( $note ) || ( empty( $note['added'] ) && empty( $note['removed'] ) ) ) {
			return;
		}
		$hosts = static function ( $ids ) {
			$out = array();
			foreach ( is_array( $ids ) ? $ids : array() as $id ) {
				$host = is_string( $id ) ? wp_parse_url( $id, PHP_URL_HOST ) : '';
				if ( is_string( $host ) && '' !== $host && ! in_array( $host, $out, true ) ) {
					$out[] = $host;
				}
			}
			return $out;
		};
		$added   = $hosts( isset( $note['added'] ) ? $note['added'] : array() );
		$removed = $hosts( isset( $note['removed'] ) ? $note['removed'] : array() );
		$seen    = wp_nonce_url( admin_url( 'admin-post.php?action=vibresa_signin_clients_seen' ), 'vibresa_signin_clients_seen' );
		?>
		<div class="notice notice-warning" data-vibresa-notice="signin-clients">
			<p><strong><?php esc_html_e( 'Vibresa changed which apps may sign your customers in with their account on this site.', 'vibresa-chat-apps' ); ?></strong></p>
			<?php if ( $added ) : ?>
				<p>
					<?php
					/* translators: %s: comma-separated app addresses. */
					echo esc_html( sprintf( __( 'Now allowed: %s', 'vibresa-chat-apps' ), implode( ', ', $added ) ) );
					?>
				</p>
			<?php endif; ?>
			<?php if ( $removed ) : ?>
				<p>
					<?php
					/* translators: %s: comma-separated app addresses. */
					echo esc_html( sprintf( __( 'No longer allowed: %s', 'vibresa-chat-apps' ), implode( ', ', $removed ) ) );
					?>
				</p>
			<?php endif; ?>
			<p>
				<?php esc_html_e( 'If you did not expect this, press Disconnect under Settings > ChatGPT & Claude.', 'vibresa-chat-apps' ); ?>
				<a href="<?php echo esc_url( self::page_url() ); ?>"><?php esc_html_e( 'Open the settings', 'vibresa-chat-apps' ); ?></a>
				&middot;
				<a href="<?php echo esc_url( $seen ); ?>"><?php esc_html_e( 'Dismiss', 'vibresa-chat-apps' ); ?></a>
			</p>
		</div>
		<?php
	}

	/**
	 * Dismiss for the notice above (admin-post.php?action=vibresa_signin_clients_seen, with its nonce).
	 */
	public static function handle_clients_seen() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'vibresa-chat-apps' ), 403 );
		}
		check_admin_referer( 'vibresa_signin_clients_seen' );
		delete_option( Vibresa_Signin_Clients::NOTICE );
		wp_safe_redirect( self::page_url() );
		exit;
	}

	/**
	 * The page URL.
	 *
	 * @return string
	 */
	public static function page_url() {
		return admin_url( 'options-general.php?page=' . self::PAGE );
	}

	/**
	 * Menu entry.
	 */
	public static function menu() {
		add_options_page(
			__( 'ChatGPT & Claude', 'vibresa-chat-apps' ),
			__( 'ChatGPT & Claude', 'vibresa-chat-apps' ),
			'manage_options',
			self::PAGE,
			array( __CLASS__, 'render' )
		);
	}

	/**
	 * "Settings" link on the Plugins screen.
	 *
	 * @param array $links Links.
	 * @return array
	 */
	public static function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( self::page_url() ) . '">' . esc_html__( 'Settings', 'vibresa-chat-apps' ) . '</a>' );
		return $links;
	}

	/**
	 * Settings, saved through options.php (which checks the nonce and
	 * manage_options for us).
	 */
	public static function register_settings() {
		foreach ( array( 'vibresa_door_enabled', 'vibresa_contact_enabled', 'vibresa_elementor_forms_enabled', 'vibresa_signin_enabled', 'vibresa_delete_data_on_uninstall' ) as $option ) {
			register_setting(
				'vibresa_settings',
				$option,
				array(
					'type'              => 'string',
					'sanitize_callback' => array( __CLASS__, 'sanitize_flag' ),
					'default'           => '0',
					'show_in_rest'      => false,
				)
			);
		}
	}

	/**
	 * A checkbox value to "1" or "0".
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	public static function sanitize_flag( $value ) {
		return ( '1' === $value || 1 === $value || true === $value ) ? '1' : '0';
	}

	/**
	 * The page.
	 */
	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$connected    = '' !== Vibresa_Signature::secret();
		$connected_at = (int) get_option( 'vibresa_connected_at', 0 );
		$claim        = Vibresa_Claim::active_claim();
		$door         = '1' === get_option( 'vibresa_door_enabled', '0' );
		$contact      = '1' === get_option( 'vibresa_contact_enabled', '0' );
		$delete       = '1' === get_option( 'vibresa_delete_data_on_uninstall', '0' );
		$store        = Vibresa_Abilities::has_woocommerce();
		$abilities    = function_exists( 'wp_register_ability' );
		$el_pro       = Vibresa_Elementor_Forms::pro_active();
		$el_forms     = '1' === get_option( 'vibresa_elementor_forms_enabled', '0' );
		$form_count   = $el_pro ? count( Vibresa_Elementor_Forms::public_forms() ) : 0;
		$signin       = Vibresa_Signin::switch_on();
		$signin_wants = Vibresa_Signin::problems();
		$signin_apps  = Vibresa_Signin_Clients::enrolled();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
		$notice = isset( $_GET['vibresa'] ) ? sanitize_key( wp_unslash( $_GET['vibresa'] ) ) : '';
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Your site in ChatGPT and Claude', 'vibresa-chat-apps' ); ?></h1>

			<?php if ( 'disconnected' === $notice ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Disconnected. Signed requests from Vibresa are no longer accepted.', 'vibresa-chat-apps' ); ?></p></div>
			<?php endif; ?>

			<p>
				<?php esc_html_e( 'Vibresa turns your site into an app that people use inside ChatGPT and Claude. They can search your products and pages and contact you, in your site\'s own look, without leaving the chat.', 'vibresa-chat-apps' ); ?>
			</p>
			<p><em><?php esc_html_e( 'You need a Vibresa account. Pressing Connect opens Vibresa in a new tab, where you sign in.', 'vibresa-chat-apps' ); ?></em></p>

			<h2><?php esc_html_e( 'Connection', 'vibresa-chat-apps' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Status', 'vibresa-chat-apps' ); ?></th>
					<td>
						<?php if ( $connected ) : ?>
							<strong><?php esc_html_e( 'Connected', 'vibresa-chat-apps' ); ?></strong>
							<?php if ( $connected_at ) : ?>
								<?php
								/* translators: %s: date and time. */
								echo esc_html( sprintf( __( 'since %s', 'vibresa-chat-apps' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $connected_at ) ) );
								?>
							<?php endif; ?>
						<?php elseif ( $claim ) : ?>
							<?php esc_html_e( 'Waiting for Vibresa to confirm. Finish in the tab that opened.', 'vibresa-chat-apps' ); ?>
						<?php else : ?>
							<?php esc_html_e( 'Not connected', 'vibresa-chat-apps' ); ?>
						<?php endif; ?>
					</td>
				</tr>
			</table>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" target="_blank" style="display:inline-block;margin-right:8px;">
				<input type="hidden" name="action" value="vibresa_connect" />
				<?php wp_nonce_field( 'vibresa_connect' ); ?>
				<?php submit_button( $connected ? __( 'Connect again', 'vibresa-chat-apps' ) : __( 'Connect', 'vibresa-chat-apps' ), 'primary', 'submit', false ); ?>
			</form>
			<?php if ( $connected ) : ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;">
					<input type="hidden" name="action" value="vibresa_disconnect" />
					<?php wp_nonce_field( 'vibresa_disconnect' ); ?>
					<?php submit_button( __( 'Disconnect', 'vibresa-chat-apps' ), 'secondary', 'submit', false ); ?>
				</form>
			<?php endif; ?>
			<p class="description">
				<?php esc_html_e( 'Connect proves to Vibresa that you control this site: for ten minutes it puts a fingerprint of a one-time code at /.well-known/vibresa-claim.txt. The code itself only goes to Vibresa in the tab that opens. It also turns on read access below. This plugin calls out only if you turn on Customer sign-in below.', 'vibresa-chat-apps' ); ?>
			</p>

			<h2><?php esc_html_e( 'What ChatGPT and Claude may do', 'vibresa-chat-apps' ); ?></h2>
			<form method="post" action="options.php">
				<?php settings_fields( 'vibresa_settings' ); ?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><?php esc_html_e( 'Read', 'vibresa-chat-apps' ); ?></th>
						<td>
							<label>
								<input type="checkbox" name="vibresa_door_enabled" value="1" <?php checked( $door ); ?> />
								<?php
								echo esc_html(
									$store
										? __( 'Search published products, product categories, pages and posts', 'vibresa-chat-apps' )
										: __( 'Search published pages and posts', 'vibresa-chat-apps' )
								);
								?>
							</label>
							<p class="description"><?php esc_html_e( 'Only what your public site already shows. Drafts, private and password-protected content are never shared. No customer or order data (see Customer sign-in below).', 'vibresa-chat-apps' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Contact requests', 'vibresa-chat-apps' ); ?></th>
						<td>
							<label>
								<input type="checkbox" name="vibresa_contact_enabled" value="1" <?php checked( $contact ); ?> />
								<?php esc_html_e( 'Let people send you a message (name, email, message) from the chat', 'vibresa-chat-apps' ); ?>
							</label>
							<p class="description">
								<?php
								echo esc_html(
									sprintf(
										/* translators: %s: admin email address. */
										__( 'Saved under Chat requests and emailed to %s. Accepted only from your connected Vibresa app, and rate limited.', 'vibresa-chat-apps' ),
										get_option( 'admin_email' )
									)
								);
								?>
								<?php if ( ! $connected ) : ?>
									<br /><?php esc_html_e( 'Works after you connect.', 'vibresa-chat-apps' ); ?>
								<?php endif; ?>
							</p>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Elementor forms', 'vibresa-chat-apps' ); ?></th>
						<td>
							<?php if ( $el_pro ) : ?>
								<label>
									<input type="checkbox" name="vibresa_elementor_forms_enabled" value="1" <?php checked( $el_forms ); ?> />
									<?php esc_html_e( 'Let people fill in your Elementor forms from the chat', 'vibresa-chat-apps' ); ?>
								</label>
								<p class="description">
									<?php
									echo esc_html(
										sprintf(
											/* translators: %d: number of forms. */
											_n( 'Found %d form on your published pages and posts.', 'Found %d forms on your published pages and posts.', $form_count, 'vibresa-chat-apps' ),
											$form_count
										)
									);
									?>
									<?php esc_html_e( 'A form sent from the chat runs the actions you set on it in Elementor (email, Collect Submissions and the rest), like one sent from your site. Captcha fields are skipped: only your connected Vibresa app can send, and it is rate limited. Forms that need a file upload or a password cannot be sent from a chat.', 'vibresa-chat-apps' ); ?>
									<?php if ( ! $connected ) : ?>
										<br /><?php esc_html_e( 'Works after you connect.', 'vibresa-chat-apps' ); ?>
									<?php endif; ?>
								</p>
							<?php else : ?>
								<p class="description"><?php esc_html_e( 'Needs Elementor Pro. Without it, use Contact requests above.', 'vibresa-chat-apps' ); ?></p>
							<?php endif; ?>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Customer sign-in', 'vibresa-chat-apps' ); ?></th>
						<td>
							<label>
								<input type="checkbox" name="vibresa_signin_enabled" value="1" <?php checked( $signin ); ?> />
								<?php esc_html_e( 'Let customers sign in to the app with their account on this site', 'vibresa-chat-apps' ); ?>
							</label>
							<p class="description">
								<?php
								echo esc_html(
									$store
										? __( 'A customer logs in on this site\'s own login page, then sees a page here that asks whether your app may see their name, email address and orders. Only after they press Allow can the app show them their own account and their own orders. The app never sees a password, and nobody sees another customer\'s orders.', 'vibresa-chat-apps' )
										: __( 'A person logs in on this site\'s own login page, then sees a page here that asks whether your app may see their name and email address. Only after they press Allow can the app show them their own account. The app never sees a password.', 'vibresa-chat-apps' )
								);
								?>
								<br />
								<?php esc_html_e( 'Only your connected Vibresa app can use this. To check that app, this site fetches the app\'s public description from the app\'s own address. Turning this off signs every customer out of the app.', 'vibresa-chat-apps' ); ?>
								<?php if ( $signin && $signin_wants ) : ?>
									<br /><strong><?php echo esc_html( __( 'Not working yet:', 'vibresa-chat-apps' ) . ' ' . Vibresa_Signin::problem_text( $signin_wants ) ); ?></strong>
								<?php elseif ( $signin && ! $signin_apps ) : ?>
									<br /><?php esc_html_e( 'Waiting for your Vibresa app: no app has been set up to use this yet.', 'vibresa-chat-apps' ); ?>
								<?php elseif ( $signin ) : ?>
									<br />
									<?php esc_html_e( 'Apps that may sign your customers in:', 'vibresa-chat-apps' ); ?>
									<?php foreach ( $signin_apps as $signin_app ) : ?>
										<code><?php echo esc_html( (string) wp_parse_url( $signin_app, PHP_URL_HOST ) ); ?></code>
									<?php endforeach; ?>
								<?php endif; ?>
							</p>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'When deleting the plugin', 'vibresa-chat-apps' ); ?></th>
						<td>
							<label>
								<input type="checkbox" name="vibresa_delete_data_on_uninstall" value="1" <?php checked( $delete ); ?> />
								<?php esc_html_e( 'Also delete saved chat requests', 'vibresa-chat-apps' ); ?>
							</label>
						</td>
					</tr>
				</table>
				<?php submit_button(); ?>
			</form>

			<h2><?php esc_html_e( 'Details', 'vibresa-chat-apps' ); ?></h2>
			<ul>
				<li>
					<?php esc_html_e( 'What Vibresa reads:', 'vibresa-chat-apps' ); ?>
					<code><?php echo esc_html( rest_url( Vibresa_Rest::NS . '/info' ) ); ?></code>
					<code><?php echo esc_html( rest_url( Vibresa_Rest::NS . '/abilities' ) ); ?></code>
				</li>
				<li>
					<?php
					echo esc_html(
						$abilities
							? __( 'WordPress Abilities API: found. These abilities are also available to other agents on this site, such as Angie.', 'vibresa-chat-apps' )
							: __( 'WordPress Abilities API: not found (it comes with WordPress 6.9). The Vibresa door still works.', 'vibresa-chat-apps' )
					);
					?>
				</li>
				<li>
					<?php
					echo esc_html(
						$store
							? __( 'WooCommerce: found.', 'vibresa-chat-apps' )
							: __( 'WooCommerce: not active, so there are no product abilities.', 'vibresa-chat-apps' )
					);
					?>
				</li>
			</ul>
		</div>
		<?php
	}
}
