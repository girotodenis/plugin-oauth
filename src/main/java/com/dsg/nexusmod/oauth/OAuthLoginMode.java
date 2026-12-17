package com.dsg.nexusmod.oauth;

/**
 * Modo de login suportado pelo plugin: Authorization Code + PKCE no navegador
 * ou Resource Owner Password Credentials ({@code grant_type=password}) sem
 * navegador.
 */
public enum OAuthLoginMode {

	BROWSER("browser"),
	PASSWORD("password");

	private final String value;

	OAuthLoginMode(String value) {
		this.value = value;
	}

	public String value() {
		return value;
	}

	public static OAuthLoginMode parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return BROWSER;
		}
		return switch (raw.trim().toLowerCase()) {
			case "browser", "pkce", "authorization_code" -> BROWSER;
			case "password", "grant_type_password", "direct_access_grants" -> PASSWORD;
			default -> throw new IllegalArgumentException(
					"loginMode inválido: " + raw + " (use browser ou password)");
		};
	}
}
