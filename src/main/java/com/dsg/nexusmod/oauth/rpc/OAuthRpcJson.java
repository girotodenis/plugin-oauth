package com.dsg.nexusmod.oauth.rpc;

import java.time.format.DateTimeFormatter;
import java.util.List;

import com.dsg.nexusmod.json.JsonArray;
import com.dsg.nexusmod.json.JsonNull;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.session.SessionSnapshot;
import com.dsg.nexusmod.oauth.session.SessionState;

/**
 * Monta os payloads {@link JsonObject} imutáveis do protocolo OAuth, sem
 * parser/escritor textual de JSON.
 */
public final class OAuthRpcJson {

	private OAuthRpcJson() {
	}

	public static JsonObject statePayload(SessionState state, OAuthUser user) {
		SessionState effective = state == null ? SessionState.UNAUTHENTICATED : state;
		JsonObject.Builder builder = JsonObject.builder()
				.put("providerId", OAuthRpcProtocol.PROVIDER_ID)
				.put("state", effective.name());
		if (user == null) {
			builder.put("user", JsonNull.INSTANCE);
		} else {
			JsonObject userObject = JsonObject.builder()
					.put("subject", user.subject())
					.put("displayName", user.displayName())
					.put("email", user.email())
					.build();
			builder.put("user", userObject);
		}
		return builder.build();
	}

	public static JsonObject tokenPayload(SessionSnapshot snapshot) {
		if (snapshot == null) {
			throw new IllegalArgumentException("snapshot não pode ser nulo");
		}
		List<String> scopes = snapshot.scopes();
		JsonArray scopeArray = JsonArray.ofStrings(scopes == null ? List.of() : scopes);
		return JsonObject.builder()
				.put("providerId", OAuthRpcProtocol.PROVIDER_ID)
				.put("tokenType", snapshot.tokenType())
				.put("accessToken", snapshot.accessToken())
				.put("expiresAt", DateTimeFormatter.ISO_INSTANT.format(snapshot.expiresAt()))
				.put("scopes", scopeArray)
				.build();
	}

	/**
	 * Valida {@code providerId} no payload: ausente ou igual a {@code keycloak}
	 * é aceito; valor divergente ou de tipo inválido lança
	 * {@link OAuthException} com erro {@code invalid_request}.
	 */
	public static void validateProviderId(JsonObject payload) {
		if (payload == null || payload.isEmpty() || !payload.contains("providerId")) {
			return;
		}
		String providerId = payload.getString("providerId")
				.orElseThrow(() -> new OAuthException(OAuthRpcProtocol.ERROR_INVALID_REQUEST,
						"providerId deve ser uma string"));
		if (!OAuthRpcProtocol.PROVIDER_ID.equals(providerId)) {
			throw new OAuthException(OAuthRpcProtocol.ERROR_INVALID_REQUEST,
					"providerId não suportado: " + providerId);
		}
	}
}
