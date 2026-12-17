package com.dsg.nexusmod.oauth.session;

import java.time.Instant;
import java.util.List;

import com.dsg.nexusmod.oauth.model.OAuthUser;

/**
 * Snapshot imutável da sessão OAuth: tokens e dados públicos do usuário.
 */
public record SessionSnapshot(
		String accessToken,
		String tokenType,
		Instant expiresAt,
		List<String> scopes,
		String refreshToken,
		String idToken,
		OAuthUser user) {

	public SessionSnapshot {
		if (accessToken == null || accessToken.isBlank()) {
			throw new IllegalArgumentException("accessToken não pode ser vazio");
		}
		tokenType = tokenType == null || tokenType.isBlank() ? "Bearer" : tokenType;
		if (expiresAt == null) {
			throw new IllegalArgumentException("expiresAt não pode ser nulo");
		}
		scopes = scopes == null ? List.of() : List.copyOf(scopes);
	}

	public boolean hasRefreshToken() {
		return refreshToken != null && !refreshToken.isBlank();
	}
}
