package com.dsg.nexusmod.oauth.rpc;

/**
 * Constantes do protocolo JSON do plugin OAuth sobre o EventBus.
 */
public final class OAuthRpcProtocol {

	public static final String CAPABILITY = "oauth.session";
	public static final String PROVIDER_ID = "keycloak";

	public static final String ACTION_STATE = "state";
	public static final String ACTION_ACCESS_TOKEN = "accessToken";
	public static final String ACTION_FORCE_REFRESH = "forceRefresh";
	public static final String ACTION_LOGIN = "login";
	public static final String ACTION_LOGIN_PASSWORD = "loginPassword";
	public static final String ACTION_LOGOUT = "logout";

	public static final String NOTIFICATION_TOPIC = "oauth.state.changed";

	public static final String ERROR_NOT_CONFIGURED = "not_configured";
	public static final String ERROR_NOT_AUTHENTICATED = "not_authenticated";
	public static final String ERROR_INVALID_GRANT = "invalid_grant";
	public static final String ERROR_CANCELLED = "cancelled";
	public static final String ERROR_NETWORK = "network_error";
	public static final String ERROR_INVALID_REQUEST = "invalid_request";
	public static final String ERROR_UNSUPPORTED_ACTION = "unsupported_action";
	public static final String ERROR_INTERNAL = "internal_error";

	private OAuthRpcProtocol() {
	}
}
