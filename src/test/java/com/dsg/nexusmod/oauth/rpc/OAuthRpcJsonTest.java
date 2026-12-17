package com.dsg.nexusmod.oauth.rpc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.json.JsonArray;
import com.dsg.nexusmod.json.JsonNull;
import com.dsg.nexusmod.json.JsonNumber;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.json.JsonString;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.session.SessionSnapshot;
import com.dsg.nexusmod.oauth.session.SessionState;
import com.dsg.nexusmod.oauth.testing.TestFixtures;

class OAuthRpcJsonTest {

	@Test
	void statePayloadWithUserBuildsObjectAndNullUserBecomesJsonNull() {
		JsonObject withoutUser = OAuthRpcJson.statePayload(SessionState.UNAUTHENTICATED, null);
		assertEquals(OAuthRpcProtocol.PROVIDER_ID, withoutUser.getString("providerId").orElseThrow());
		assertEquals("UNAUTHENTICATED", withoutUser.getString("state").orElseThrow());
		assertTrue(withoutUser.contains("user"));
		assertInstanceOf(JsonNull.class, withoutUser.get("user"));

		JsonObject withUser = OAuthRpcJson.statePayload(SessionState.AUTHENTICATED, TestFixtures.user());
		JsonObject user = withUser.getObject("user").orElseThrow();
		assertEquals("sub-1", user.getString("subject").orElseThrow());
		assertEquals("Usuário Teste", user.getString("displayName").orElseThrow());
		assertEquals("usuario@example.com", user.getString("email").orElseThrow());
	}

	@Test
	void tokenPayloadContainsIsoExpiresAtAndScopesArray() {
		SessionSnapshot snapshot = new SessionSnapshot("access-1", "Bearer",
				Instant.parse("2026-12-17T13:00:00Z"), List.of("openid", "profile", "email"), "refresh-1", "id-1",
				TestFixtures.user());

		JsonObject payload = OAuthRpcJson.tokenPayload(snapshot);

		assertEquals("keycloak", payload.getString("providerId").orElseThrow());
		assertEquals("Bearer", payload.getString("tokenType").orElseThrow());
		assertEquals("access-1", payload.getString("accessToken").orElseThrow());
		assertEquals("2026-12-17T13:00:00Z", payload.getString("expiresAt").orElseThrow());
		assertFalse(payload.contains("refreshToken"));
		JsonArray scopes = payload.getArray("scopes").orElseThrow();
		assertEquals(List.of("openid", "profile", "email"),
				scopes.values().stream().map(value -> ((JsonString) value).value()).toList());
	}

	@Test
	void validateProviderIdAcceptsAbsentNullOrKeycloakAndRejectsDivergentOrInvalidType() {
		OAuthRpcJson.validateProviderId(null);
		OAuthRpcJson.validateProviderId(JsonObject.empty());
		OAuthRpcJson.validateProviderId(JsonObject.builder().put("providerId", "keycloak").build());

		OAuthException divergent = assertThrows(OAuthException.class,
				() -> OAuthRpcJson.validateProviderId(JsonObject.builder().put("providerId", "outro").build()));
		assertEquals("invalid_request", divergent.error());

		JsonObject invalidType = JsonObject.builder().put("providerId", new JsonNumber(BigDecimal.ONE)).build();
		OAuthException typed = assertThrows(OAuthException.class, () -> OAuthRpcJson.validateProviderId(invalidType));
		assertEquals("invalid_request", typed.error());
	}
}
