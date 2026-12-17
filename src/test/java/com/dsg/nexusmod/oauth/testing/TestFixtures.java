package com.dsg.nexusmod.oauth.testing;

import java.time.Instant;

import com.dsg.nexusmod.oauth.OAuthConfig;
import com.dsg.nexusmod.oauth.OAuthLoginMode;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.oidc.OidcMetadata;
import com.dsg.nexusmod.oauth.pkce.PkceResult;
import com.dsg.nexusmod.oauth.session.SessionSnapshot;
import com.dsg.nexusmod.oauth.token.TokenResponse;

public final class TestFixtures {

	public static final String ISSUER = "https://keycloak.example.com/realms/nexus";

	private TestFixtures() {
	}

	public static OAuthConfig config() {
		return config(ISSUER, true, 30);
	}

	public static OAuthConfig config(String issuer) {
		return config(issuer, true, 30);
	}

	public static OAuthConfig config(String issuer, boolean rememberSession, int refreshSkewSeconds) {
		return new OAuthConfig(issuer, "nexusmod-app", "", OAuthLoginMode.BROWSER, "openid profile email", "", 8765,
				refreshSkewSeconds, rememberSession, false);
	}

	public static OAuthUser user() {
		return new OAuthUser("sub-1", "Usuário Teste", "usuario@example.com");
	}

	public static SessionSnapshot snapshot(Instant expiresAt) {
		return new SessionSnapshot("access-1", "Bearer", expiresAt, java.util.List.of("openid", "profile", "email"),
				"refresh-1", "id-1", user());
	}

	public static TokenResponse tokenResponse(String accessToken, String refreshToken, String idToken, Instant expiresAt,
			String scope) {
		return new TokenResponse("Bearer", accessToken, refreshToken, idToken, 300, scope, expiresAt);
	}

	public static PkceResult pkceResult(OidcMetadata metadata, String accessToken, String refreshToken, String idToken,
			Instant expiresAt, String scope, String nonce) {
		return new PkceResult(tokenResponse(accessToken, refreshToken, idToken, expiresAt, scope), nonce, metadata);
	}
}
