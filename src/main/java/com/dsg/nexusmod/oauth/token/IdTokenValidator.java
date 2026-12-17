package com.dsg.nexusmod.oauth.token;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Objects;

import com.dsg.nexusmod.json.JsonArray;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.json.JsonValue;
import com.dsg.nexusmod.oauth.json.Json;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.oidc.OAuthException;

/**
 * Valida as claims do {@code id_token} e extrai o usuário.
 *
 * <p><strong>Decisão de segurança:</strong> a assinatura do JWT não é
 * verificada aqui. O {@code id_token} é obtido diretamente do endpoint de
 * token do provedor por TLS (troca de code ou refresh) — nunca de terceiros —
 * e o Authorization Code + PKCE é vinculado ao {@code nonce} e ao
 * {@code state} gerados pelo próprio cliente. Por isso avalia-se apenas a
 * consistência das claims ({@code iss}, {@code aud}, {@code exp},
 * {@code nonce}) antes de aceitar a identidade.</p>
 */
public class IdTokenValidator {

	public static final Duration DEFAULT_CLOCK_SKEW = Duration.ofSeconds(60);

	private final Clock clock;
	private final Duration clockSkew;

	public IdTokenValidator() {
		this(Clock.systemUTC(), DEFAULT_CLOCK_SKEW);
	}

	public IdTokenValidator(Clock clock, Duration clockSkew) {
		this.clock = Objects.requireNonNull(clock, "clock");
		this.clockSkew = clockSkew == null ? Duration.ZERO : clockSkew;
	}

	/**
	 * Valida o {@code id_token} e retorna o usuário.
	 *
	 * @param idToken         JWT retornado pelo endpoint de token
	 * @param expectedIssuer  issuer configurado (barra final ignorada)
	 * @param expectedClientId client id que deve constar em {@code aud}
	 * @param expectedNonce   nonce enviado na autorização (pode ser nulo)
	 * @return usuário extraído das claims
	 * @throws OAuthException se o token for inválido
	 */
	public OAuthUser validate(String idToken, String expectedIssuer, String expectedClientId, String expectedNonce) {
		if (idToken == null || idToken.isBlank()) {
			throw invalid("id_token ausente");
		}
		if (expectedIssuer == null || expectedIssuer.isBlank()) {
			throw invalid("issuer esperado não informado");
		}
		if (expectedClientId == null || expectedClientId.isBlank()) {
			throw invalid("clientId esperado não informado");
		}
		JsonObject claims = parseClaims(idToken);

		String issuer = claims.getString("iss").filter(s -> !s.isBlank())
				.orElseThrow(() -> invalid("id_token sem claim iss"));
		if (!normalize(issuer).equals(normalize(expectedIssuer))) {
			throw invalid("issuer do id_token não corresponde ao configurado");
		}

		if (!audienceContains(claims, expectedClientId)) {
			throw invalid("aud do id_token não inclui o clientId");
		}

		BigDecimal expValue = claims.getNumber("exp").orElseThrow(() -> invalid("id_token sem claim exp"));
		long expSeconds;
		try {
			expSeconds = expValue.longValueExact();
		} catch (ArithmeticException e) {
			throw invalid("claim exp inválida");
		}
		Instant expiresAt = Instant.ofEpochSecond(expSeconds);
		if (!expiresAt.plus(clockSkew).isAfter(clock.instant())) {
			throw invalid("id_token expirado");
		}

		if (expectedNonce != null) {
			String tokenNonce = claims.getString("nonce").orElse(null);
			if (!expectedNonce.equals(tokenNonce)) {
				throw invalid("nonce do id_token não corresponde ao enviado");
			}
		}

		String subject = claims.getString("sub").filter(s -> !s.isBlank())
				.orElseThrow(() -> invalid("id_token sem claim sub"));
		String email = claims.getString("email").filter(s -> !s.isBlank()).orElse(null);
		String displayName = firstNonBlank(
				claims.getString("name").orElse(null),
				claims.getString("preferred_username").orElse(null),
				email,
				subject);
		return new OAuthUser(subject, displayName, email);
	}

	private static JsonObject parseClaims(String idToken) {
		String[] parts = idToken.split("\\.", -1);
		if (parts.length != 3 || parts[1].isEmpty()) {
			throw invalid("id_token não é um JWT válido");
		}
		byte[] payload;
		try {
			payload = Base64.getUrlDecoder().decode(parts[1]);
		} catch (IllegalArgumentException e) {
			throw invalid("payload do id_token não é base64url válido");
		}
		try {
			JsonValue value = Json.parse(new String(payload, StandardCharsets.UTF_8));
			if (!(value instanceof JsonObject object)) {
				throw invalid("payload do id_token não é um objeto JSON");
			}
			return object;
		} catch (IllegalArgumentException e) {
			throw invalid("payload do id_token contém JSON inválido");
		}
	}

	private static boolean audienceContains(JsonObject claims, String expectedClientId) {
		JsonValue aud = claims.get("aud");
		if (aud == null) {
			return false;
		}
		if (aud instanceof com.dsg.nexusmod.json.JsonString string) {
			return expectedClientId.equals(string.value());
		}
		if (aud instanceof JsonArray array) {
			List<JsonValue> values = array.values();
			for (JsonValue value : values) {
				if (value instanceof com.dsg.nexusmod.json.JsonString string
						&& expectedClientId.equals(string.value())) {
					return true;
				}
			}
		}
		return false;
	}

	private static String firstNonBlank(String... candidates) {
		for (String candidate : candidates) {
			if (candidate != null && !candidate.isBlank()) {
				return candidate;
			}
		}
		return null;
	}

	private static String normalize(String value) {
		String result = value == null ? "" : value.trim();
		while (result.endsWith("/")) {
			result = result.substring(0, result.length() - 1);
		}
		return result;
	}

	private static OAuthException invalid(String message) {
		return new OAuthException("invalid_grant", message);
	}
}
