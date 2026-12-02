<?php
/**
 * The Elementor touch.
 *
 * When Elementor is active:
 * - a dashboard widget "Your site in ChatGPT and Claude" with the status and
 *   a link to the settings page;
 * - a dismissible notice on Elementor's own admin screens until the site is
 *   connected.
 *
 * Both are shown only to users who can manage_options. The editor panel
 * itself is not touched: Elementor's editor UI changes between versions and a
 * broken injection there would hurt the person building their site.
 *
 * Elementor is detected with did_action( 'elementor/loaded' ), the hook
 * Elementor fires when it has loaded.
 *
 * @package VibresaChatApps
 */

defined( 'ABSPATH' ) || exit;

/**
 * Elementor integration.
 */
class Vibresa_Elementor {

	/**
	 * Hooks.
	 */
	public static function init() {
		add_action( 'wp_dashboard_setup', array( __CLASS__, 'dashboard_widget' ) );
		add_action( 'admin_notices', array( __CLASS__, 'elementor_screen_notice' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_notice_script' ) );
		add_action( 'wp_ajax_vibresa_dismiss_notice', array( __CLASS__, 'dismiss_notice' ) );
	}

	/**
	 * Whether Elementor has loaded.
	 *
	 * @return bool
	 */
	public static function active() {
		return did_action( 'elementor/loaded' ) > 0;
	}

	/**
	 * Dashboard widget.
	 */
	public static function dashboard_widget() {
		if ( ! self::active() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		wp_add_dashboard_widget(
			'vibresa_chat_apps',
			__( 'Your Elementor site in ChatGPT and Claude', 'vibresa-chat-apps' ),
			array( __CLASS__, 'render_widget' )
		);
	}

	/**
	 * Dashboard widget body.
	 */
	public static function render_widget() {
		$connected = '' !== Vibresa_Signature::secret();
		echo '<p>' . esc_html__( 'You built your site with Elementor. Vibresa puts it inside ChatGPT and Claude, so people can search, compare and contact you right in the chat.', 'vibresa-chat-apps' ) . '</p>';
		echo '<p><strong>' . esc_html( $connected ? __( 'Connected', 'vibresa-chat-apps' ) : __( 'Not connected yet', 'vibresa-chat-apps' ) ) . '</strong></p>';
		echo '<p><a class="button button-primary" href="' . esc_url( Vibresa_Admin::page_url() ) . '">' . esc_html( $connected ? __( 'Settings', 'vibresa-chat-apps' ) : __( 'Set it up', 'vibresa-chat-apps' ) ) . '</a></p>';
	}

	/**
	 * Whether this admin screen shows the notice: one of Elementor's, to someone
	 * who can act on it, on a site not connected yet, until they dismiss it.
	 *
	 * @return bool
	 */
	private static function notice_applies() {
		if ( ! self::active() || ! current_user_can( 'manage_options' ) ) {
			return false;
		}
		if ( '' !== Vibresa_Signature::secret() || get_user_meta( get_current_user_id(), 'vibresa_notice_dismissed', true ) ) {
			return false;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		return $screen && false !== strpos( (string) $screen->id, 'elementor' );
	}

	/**
	 * The script that remembers the notice's dismissal.
	 */
	public static function enqueue_notice_script() {
		if ( ! self::notice_applies() ) {
			return;
		}
		$script = '( function () {
			var el = document.getElementById( "vibresa-elementor-notice" );
			if ( ! el ) { return; }
			el.addEventListener( "click", function ( e ) {
				if ( ! e.target.classList.contains( "notice-dismiss" ) ) { return; }
				var body = new FormData();
				body.append( "action", "vibresa_dismiss_notice" );
				body.append( "_ajax_nonce", ' . wp_json_encode( wp_create_nonce( 'vibresa_dismiss_notice' ) ) . ' );
				fetch( ' . wp_json_encode( admin_url( 'admin-ajax.php' ) ) . ', { method: "POST", credentials: "same-origin", body: body } );
			} );
		} )();';
		wp_register_script( 'vibresa-elementor-notice', false, array(), VIBRESA_CHAT_APPS_VERSION, true );
		wp_enqueue_script( 'vibresa-elementor-notice' );
		wp_add_inline_script( 'vibresa-elementor-notice', $script );
	}

	/**
	 * Notice on Elementor's admin screens while not connected.
	 */
	public static function elementor_screen_notice() {
		if ( ! self::notice_applies() ) {
			return;
		}
		?>
		<div class="notice notice-info is-dismissible" id="vibresa-elementor-notice">
			<p>
				<?php esc_html_e( 'Put this site inside ChatGPT and Claude, for your customers.', 'vibresa-chat-apps' ); ?>
				<a href="<?php echo esc_url( Vibresa_Admin::page_url() ); ?>"><?php esc_html_e( 'Set it up', 'vibresa-chat-apps' ); ?></a>
			</p>
		</div>
		<?php
	}

	/**
	 * Remembers the dismissal per user.
	 */
	public static function dismiss_notice() {
		check_ajax_referer( 'vibresa_dismiss_notice' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		update_user_meta( get_current_user_id(), 'vibresa_notice_dismissed', 1 );
		wp_send_json_success();
	}
}
