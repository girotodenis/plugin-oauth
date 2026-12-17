package com.dsg.nexusmod.oauth.token;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.json.JsonArray;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.oauth.json.Json;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.oidc.OAuthException;

class IdTokenValidatorTest {

	private static final Instant NOW = Instant.parse("2026-12-17T12:00:00Z");
	private static final String ISSUER = "https://keycloak.exemplo.com/realms/meu-realm";
	private static final String CLIENT_ID = "nexusmod-app";

	private final IdTokenValidator validator = new IdTokenValidator(Clock.fixed(NOW, ZoneOffset.UTC),
			Duration.ofSeconds(60));

	@Test
	void validatesAndExtractsUserWithName() {
		JsonObject claims = baseClaims()
				.put("name", "Maria da Silva")
				.put("preferred_username", "maria")
				.put("email", "maria@exemplo.com")
				.put("nonce", "n-1")
				.build();

		OAuthUser user = validator.validate(jwt(claims), ISSUER, CLIENT_ID, "n-1");

		assertEquals("sub-1", user.subject());
		assertEquals("Maria da Silva", user.displayName());
		assertEquals("maria@exemplo.com", user.email());
	}

	@Test
	void displayNameFallsBackThroughPreferredUsernameEmailAndSub() {
		JsonObject emailAndPreferred = baseClaims().put("preferred_username", "maria").put("email", "m@x").build();
		assertEquals("maria", validator.validate(jwt(emailAndPreferred), ISSUER, CLIENT_ID, null).displayName());

		JsonObject onlyEmail = baseClaims().put("email", "m@x").build();
		assertEquals("m@x", validator.validate(jwt(onlyEmail), ISSUER, CLIENT_ID, null).displayName());

		JsonObject bare = baseClaims().build();
		OAuthUser user = validator.validate(jwt(bare), ISSUER, CLIENT_ID, null);
		assertEquals("sub-1", user.displayName());
		assertNull(user.email());
	}

	@Test
	void acceptsAudienceAsStringOrArrayAndIssuerWithoutTrailingSlash() {
		JsonObject stringAud = baseClaims().put("aud", CLIENT_ID).build();
		assertEquals("sub-1", validator.validate(jwt(stringAud), ISSUER + "/", CLIENT_ID, null).subject());

		JsonObject arrayAud = baseClaims()
				.put("aud", JsonArray.ofStrings(java.util.List.of("outro-cliente", CLIENT_ID)))
				.build();
		assertEquals("sub-1", validator.validate(jwt(arrayAud), ISSUER, CLIENT_ID, null).subject());
	}

	@Test
	void rejectsIssuerMismatch() {
		OAuthException error = assertThrows(OAuthException.class,
				() -> validator.validate(jwt(baseClaims().put("iss", "https://outro/realms/x").build()), ISSUER,
						CLIENT_ID, null));
		assertTrue(error.getMessage().contains("issuer"));
	}

	@Test
	void rejectsAudienceWithoutClientId() {
		OAuthException error = assertThrows(OAuthException.class,
				() -> validator.validate(jwt(baseClaims().put("aud", "outro").build()), ISSUER, CLIENT_ID, null));
		assertTrue(error.getMessage().contains("aud"));
	}

	@Test
	void rejectsExpiredTokenButAcceptsWithinClockSkew() {
		long expired = NOW.minusSeconds(30).getEpochSecond();
		JsonObject withinSkew = baseClaims().put("exp", new java.math.BigDecimal(expired)).build();
		assertEquals("sub-1", validator.validate(jwt(withinSkew), ISSUER, CLIENT_ID, null).subject());

		long tooOld = NOW.minusSeconds(61).getEpochSecond();
		JsonObject expiredObject = baseClaims().put("exp", new java.math.BigDecimal(tooOld)).build();
		OAuthException error = assertThrows(OAuthException.class,
				() -> validator.validate(jwt(expiredObject), ISSUER, CLIENT_ID, null));
		assertTrue(error.getMessage().contains("expirado"));
	}

	@Test
	void rejectsMissingExp() {
		JsonObject claims = baseClaims().build();
		JsonObject withoutExp = JsonObject.builder()
				.put("iss", claims.getString("iss").orElseThrow())
				.put("aud", claims.getString("aud").orElseThrow())
				.put("sub", "sub-1")
				.build();
		OAuthException error = assertThrows(OAuthException.class,
				() -> validator.validate(jwt(withoutExp), ISSUER, CLIENT_ID, null));
		assertTrue(error.getMessage().contains("exp"));
	}

	@Test
	void validatesNonce() {
		JsonObject claims = baseClaims().put("nonce", "n-1").build();
		assertEquals("sub-1", validator.validate(jwt(claims), ISSUER, CLIENT_ID, "n-1").subject());

		OAuthException mismatch = assertThrows(OAuthException.class,
				() -> validator.validate(jwt(claims), ISSUER, CLIENT_ID, "outro"));
		assertTrue(mismatch.getMessage().contains("nonce"));

		JsonObject withoutNonce = baseClaims().build();
		OAuthException missing = assertThrows(OAuthException.class,
				() -> validator.validate(jwt(withoutNonce), ISSUER, CLIENT_ID, "n-1"));
		assertTrue(missing.getMessage().contains("nonce"));
	}

	@Test
	void rejectsMalformedTokens() {
		assertThrows(OAuthException.class, () -> validator.validate(null, ISSUER, CLIENT_ID, null));
		assertThrows(OAuthException.class, () -> validator.validate("apenas-uma-parte", ISSUER, CLIENT_ID, null));
		assertThrows(OAuthException.class, () -> validator.validate("a.b", ISSUER, CLIENT_ID, null));
		assertThrows(OAuthException.class, () -> validator.validate("a.!!!.c", ISSUER, CLIENT_ID, null));
		String notJson = encode("nao-e-json");
		assertThrows(OAuthException.class, () -> validator.validate("h." + notJson + ".s", ISSUER, CLIENT_ID, null));
		String arrayPayload = encode("[]");
		assertThrows(OAuthException.class,
				() -> validator.validate("h." + arrayPayload + ".s", ISSUER, CLIENT_ID, null));
	}

	private static JsonObject.Builder baseClaims() {
		return JsonObject.builder()
				.put("iss", ISSUER)
				.put("aud", CLIENT_ID)
				.put("sub", "sub-1")
				.put("exp", new java.math.BigDecimal(NOW.plusSeconds(300).getEpochSecond()));
	}

	private static String jwt(JsonObject claims) {
		String header = encode("{\"alg\":\"none\",\"typ\":\"JWT\"}");
		String payload = encode(Json.write(claims));
		return header + "." + payload + ".assinatura";
	}

	private static String encode(String value) {
		return Base64.getUrlEncoder().withoutPadding()
				.encodeToString(value.getBytes(StandardCharsets.UTF_8));
	}
}
