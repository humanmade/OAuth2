<?php
/**
 * First-use site approval screen for a CIMD client.
 *
 * @package WordPress
 * @subpackage JSON API
 */

login_header( __( 'Approve application for this site', 'oauth2' ) );
$metadata = $approval['metadata'];
?>
<style>
	#login {
		box-sizing: border-box;
		width: min( 440px, calc( 100% - 32px ) );
	}
	#oauth2-site-approval {
		display: grid;
		gap: 18px;
		padding: clamp( 18px, 5vw, 26px );
	}
	#oauth2-site-approval h2,
	#oauth2-site-approval h3,
	#oauth2-site-approval p,
	#oauth2-site-approval ul {
		margin: 0;
	}
	#oauth2-site-approval h2 {
		font-size: 20px;
		line-height: 1.3;
	}
	#oauth2-site-approval h3 {
		font-size: 13px;
		line-height: 1.5;
	}
	#oauth2-site-approval .oauth2-app {
		padding: 12px 14px;
		border: 1px solid #dcdcde;
		border-radius: 4px;
		background: #f6f7f7;
	}
	#oauth2-site-approval .oauth2-app-name {
		font-size: 14px;
		font-weight: 600;
	}
	#oauth2-site-approval .oauth2-url {
		display: block;
		margin-top: 4px;
		color: #50575e;
		font-size: 12px;
		overflow-wrap: anywhere;
	}
	#oauth2-site-approval .oauth2-redirects {
		padding-inline-start: 18px;
	}
	#oauth2-site-approval .oauth2-actions {
		display: flex;
		flex-wrap: wrap;
		justify-content: flex-end;
		gap: 8px;
		margin-top: 2px;
		padding-top: 14px;
		border-top: 1px solid #dcdcde;
	}
	#oauth2-site-approval .oauth2-actions .button {
		float: none;
		margin: 0;
	}
</style>
<form id="oauth2-site-approval" method="post">
	<h2><?php esc_html_e( 'Approve this app for the site?', 'oauth2' ); ?></h2>
	<div class="oauth2-app">
		<p class="oauth2-app-name"><?php echo esc_html( $metadata['client_name'] ?? $client_id ); ?></p>
		<span class="oauth2-url"><?php echo esc_html( $client_id ); ?></span>
	</div>
	<p><?php esc_html_e( 'This lets the app ask people on this site to connect. Each person still chooses whether to grant access to their account.', 'oauth2' ); ?></p>
	<div>
		<h3><?php esc_html_e( 'Allowed redirect URLs', 'oauth2' ); ?></h3>
		<ul class="oauth2-redirects">
			<?php foreach ( $metadata['redirect_uris'] as $uri ) : ?>
				<li class="oauth2-url"><?php echo esc_html( $uri ); ?></li>
			<?php endforeach; ?>
		</ul>
	</div>
	<?php wp_nonce_field( $approval['nonce_action'], '_oauth2_site_nonce', false ); ?>
	<div class="oauth2-actions">
		<a class="button button-large" href="<?php echo esc_url( home_url( '/' ) ); ?>"><?php esc_html_e( 'Cancel', 'oauth2' ); ?></a>
		<button type="submit" class="button button-primary button-large"><?php esc_html_e( 'Approve application', 'oauth2' ); ?></button>
	</div>
</form>
<?php login_footer(); ?>
