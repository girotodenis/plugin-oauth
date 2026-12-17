package com.dsg.nexusmod.oauth;

import java.net.URI;
import java.net.URISyntaxException;

import com.dsg.nexusmod.ui.SettingsService;

/**
 * Configuração efetiva do plugin OAuth, lida do
 * {@link SettingsService} sob o namespace {@link OAuthSettings#NAMESPACE}.
 */
public record OAuthConfig(
		String issuerUrl,
		String clientId,
		String clientSecret,
		OAuthLoginMode loginMode,
		String scopes,
		String passwordScopes,
		int redirectPort,
		int refreshSkewSeconds,
		boolean rememberSession,
		boolean logoutInBrowser) {

	public static final int MIN_PORT = 1024;
	public static final int MAX_PORT = 65535;
	public static final int MIN_REFRESH_SKEW_SECONDS = 0;
	public static final int MAX_REFRESH_SKEW_SECONDS = 600;

	public OAuthConfig {
		issuerUrl = normalizeIssuerUrl(issuerUrl);
		clientId = clientId == null ? "" : clientId.trim();
		clientSecret = clientSecret == null ? "" : clientSecret.trim();
		loginMode = loginMode == null ? OAuthLoginMode.BROWSER : loginMode;
		scopes = scopes == null ? "" : scopes.trim();
		passwordScopes = passwordScopes == null ? "" : passwordScopes.trim();
	}

	@Override
	public String toString() {
		return "OAuthConfig[issuerUrl=" + issuerUrl + ", clientId=" + clientId + ", clientSecret="
				+ (clientSecret.isEmpty() ? "" : "***") + ", loginMode=" + loginMode + ", scopes=" + scopes
				+ ", passwordScopes=" + passwordScopes + ", redirectPort=" + redirectPort
				+ ", refreshSkewSeconds=" + refreshSkewSeconds + ", rememberSession=" + rememberSession
				+ ", logoutInBrowser=" + logoutInBrowser + "]";
	}

	public static OAuthConfig read(SettingsService service) {
		if (service == null) {
			return defaults();
		}
		String namespace = OAuthSettings.NAMESPACE;
		return new OAuthConfig(
				service.get(namespace, OAuthSettings.ISSUER_URL, OAuthSettings.DEFAULT_ISSUER_URL),
				service.get(namespace, OAuthSettings.CLIENT_ID, OAuthSettings.DEFAULT_CLIENT_ID),
				service.get(namespace, OAuthSettings.CLIENT_SECRET, OAuthSettings.DEFAULT_CLIENT_SECRET),
				parseLoginMode(namespace,
						service.get(namespace, OAuthSettings.LOGIN_MODE, OAuthSettings.DEFAULT_LOGIN_MODE)),
				service.get(namespace, OAuthSettings.SCOPES, OAuthSettings.DEFAULT_SCOPES),
				service.get(namespace, OAuthSettings.PASSWORD_SCOPES, OAuthSettings.DEFAULT_PASSWORD_SCOPES),
				parseInt(namespace, OAuthSettings.REDIRECT_PORT,
						service.get(namespace, OAuthSettings.REDIRECT_PORT, OAuthSettings.DEFAULT_REDIRECT_PORT)),
				parseInt(namespace, OAuthSettings.REFRESH_SKEW_SECONDS,
						service.get(namespace, OAuthSettings.REFRESH_SKEW_SECONDS,
								OAuthSettings.DEFAULT_REFRESH_SKEW_SECONDS)),
				service.get(namespace, OAuthSettings.REMEMBER_SESSION, OAuthSettings.DEFAULT_REMEMBER_SESSION)
						.trim().equalsIgnoreCase("true"),
				service.get(namespace, OAuthSettings.LOGOUT_IN_BROWSER, OAuthSettings.DEFAULT_LOGOUT_IN_BROWSER)
						.trim().equalsIgnoreCase("true"));
	}

	public static OAuthConfig defaults() {
		return new OAuthConfig(
				OAuthSettings.DEFAULT_ISSUER_URL,
				OAuthSettings.DEFAULT_CLIENT_ID,
				OAuthSettings.DEFAULT_CLIENT_SECRET,
				OAuthLoginMode.parse(OAuthSettings.DEFAULT_LOGIN_MODE),
				OAuthSettings.DEFAULT_SCOPES,
				OAuthSettings.DEFAULT_PASSWORD_SCOPES,
				Integer.parseInt(OAuthSettings.DEFAULT_REDIRECT_PORT),
				Integer.parseInt(OAuthSettings.DEFAULT_REFRESH_SKEW_SECONDS),
				Boolean.parseBoolean(OAuthSettings.DEFAULT_REMEMBER_SESSION),
				Boolean.parseBoolean(OAuthSettings.DEFAULT_LOGOUT_IN_BROWSER));
	}

	/**
	 * Valida a configuração e retorna esta instância.
	 *
	 * @throws IllegalArgumentException se algum campo estiver inválido
	 */
	public OAuthConfig validate() {
		validateIssuerUrl(issuerUrl);
		if (clientId.isBlank()) {
			throw new IllegalArgumentException("clientId não pode ser vazio");
		}
		if (redirectPort < MIN_PORT || redirectPort > MAX_PORT) {
			throw new IllegalArgumentException(
					"redirectPort deve estar entre " + MIN_PORT + " e " + MAX_PORT + ": " + redirectPort);
		}
		if (refreshSkewSeconds < MIN_REFRESH_SKEW_SECONDS || refreshSkewSeconds > MAX_REFRESH_SKEW_SECONDS) {
			throw new IllegalArgumentException("refreshSkewSeconds deve estar entre " + MIN_REFRESH_SKEW_SECONDS
					+ " e " + MAX_REFRESH_SKEW_SECONDS + ": " + refreshSkewSeconds);
		}
		if (scopes.isBlank()) {
			throw new IllegalArgumentException("scopes não pode ser vazio");
		}
		return this;
	}

	public boolean isConfigured() {
		if (clientId.isBlank()) {
			return false;
		}
		try {
			validateIssuerUrl(issuerUrl);
			return true;
		} catch (IllegalArgumentException e) {
			return false;
		}
	}

	private static void validateIssuerUrl(String value) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException("issuerUrl não pode ser vazio");
		}
		URI uri;
		try {
			uri = new URI(value);
		} catch (URISyntaxException e) {
			throw new IllegalArgumentException("issuerUrl inválido: " + value, e);
		}
		String scheme = uri.getScheme();
		if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
			throw new IllegalArgumentException("issuerUrl deve usar esquema http ou https: " + value);
		}
		if (uri.getHost() == null || uri.getHost().isBlank()) {
			throw new IllegalArgumentException("issuerUrl deve conter host: " + value);
		}
	}

	private static String normalizeIssuerUrl(String value) {
		if (value == null) {
			return "";
		}
		String trimmed = value.trim();
		while (trimmed.endsWith("/")) {
			trimmed = trimmed.substring(0, trimmed.length() - 1);
		}
		return trimmed;
	}

	private static int parseInt(String namespace, String key, String value) {
		try {
			return Integer.parseInt(value.trim());
		} catch (NumberFormatException e) {
			throw new IllegalArgumentException(
					"Valor numérico inválido para " + namespace + "." + key + ": " + value, e);
		}
	}

	private static OAuthLoginMode parseLoginMode(String namespace, String value) {
		try {
			return OAuthLoginMode.parse(value);
		} catch (IllegalArgumentException e) {
			throw new IllegalArgumentException(
					"Valor inválido para " + namespace + "." + OAuthSettings.LOGIN_MODE + ": " + value, e);
		}
	}
}
