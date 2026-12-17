package com.dsg.nexusmod.oauth.token;

import java.time.Instant;

/**
 * Resposta de token do endpoint OAuth/OIDC.
 */
public record TokenResponse(
		String tokenType,
		String accessToken,
		String refreshToken,
		String idToken,
		long expiresInSeconds,
		String scope,
		Instant expiresAt) {

	public TokenResponse {
		if (tokenType == null || tokenType.isBlank()) {
			tokenType = "Bearer";
		}
		if (accessToken == null || accessToken.isBlank()) {
			throw new IllegalArgumentException("accessToken não pode ser vazio");
		}
		if (expiresInSeconds < 0) {
			throw new IllegalArgumentException("expiresInSeconds não pode ser negativo");
		}
		if (expiresAt == null) {
			throw new IllegalArgumentException("expiresAt não pode ser nulo");
		}
	}
}
