package com.dsg.nexusmod.oauth;

/**
 * Namespace e chaves persistidas pelo plugin no
 * {@link com.dsg.nexusmod.ui.SettingsService}.
 */
public final class OAuthSettings {

	public static final String NAMESPACE = "oauth-plugin";

	public static final String ISSUER_URL = "issuerUrl";
	public static final String CLIENT_ID = "clientId";
	public static final String CLIENT_SECRET = "clientSecret";
	public static final String LOGIN_MODE = "loginMode";
	public static final String SCOPES = "scopes";
	public static final String PASSWORD_SCOPES = "passwordScopes";
	public static final String REDIRECT_PORT = "redirectPort";
	public static final String REFRESH_SKEW_SECONDS = "refreshSkewSeconds";
	public static final String REMEMBER_SESSION = "rememberSession";
	public static final String LOGOUT_IN_BROWSER = "logoutInBrowser";

	public static final String DEFAULT_ISSUER_URL = "";
	public static final String DEFAULT_CLIENT_ID = "";
	public static final String DEFAULT_CLIENT_SECRET = "";
	public static final String DEFAULT_LOGIN_MODE = "browser";
	public static final String DEFAULT_SCOPES = "openid profile email";
	public static final String DEFAULT_PASSWORD_SCOPES = "";
	public static final String DEFAULT_REDIRECT_PORT = "8765";
	public static final String DEFAULT_REFRESH_SKEW_SECONDS = "30";
	public static final String DEFAULT_REMEMBER_SESSION = "true";
	public static final String DEFAULT_LOGOUT_IN_BROWSER = "false";

	private OAuthSettings() {
	}
}
