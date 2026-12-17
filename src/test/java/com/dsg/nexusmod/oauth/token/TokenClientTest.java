package com.dsg.nexusmod.oauth.token;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.oauth.StubHttpServer;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.oidc.OidcMetadata;
import com.sun.net.httpserver.HttpExchange;

class TokenClientTest {

	private static final Instant NOW = Instant.parse("2026-12-17T12:00:00Z");
	private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

	@Test
	void exchangesCodeWithPkceAndNoClientSecret() throws Exception {
		AtomicReference<Map<String, String>> receivedForm = new AtomicReference<>();
		AtomicReference<String> contentType = new AtomicReference<>();
		AtomicReference<String> method = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			method.set(exchange.getRequestMethod());
			contentType.set(exchange.getRequestHeaders().getFirst("Content-Type"));
			receivedForm.set(parseForm(exchange));
			respond(exchange, 200, """
					{
					  "access_token": "access-1",
					  "refresh_token": "refresh-1",
					  "id_token": "id-1",
					  "token_type": "Bearer",
					  "expires_in": 300,
					  "scope": "openid profile email"
					}
					""");
		})) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);

			TokenResponse response = client.exchangeCode(metadata(server.baseUrl()), "nexusmod-app",
					"http://127.0.0.1:8765/callback", "the-code", "the-verifier");

			assertEquals("POST", method.get());
			assertTrue(contentType.get().startsWith("application/x-www-form-urlencoded"));
			Map<String, String> form = receivedForm.get();
			assertEquals("authorization_code", form.get("grant_type"));
			assertEquals("nexusmod-app", form.get("client_id"));
			assertEquals("http://127.0.0.1:8765/callback", form.get("redirect_uri"));
			assertEquals("the-code", form.get("code"));
			assertEquals("the-verifier", form.get("code_verifier"));
			assertFalse(form.containsKey("client_secret"));

			assertEquals("Bearer", response.tokenType());
			assertEquals("access-1", response.accessToken());
			assertEquals("refresh-1", response.refreshToken());
			assertEquals("id-1", response.idToken());
			assertEquals(300, response.expiresInSeconds());
			assertEquals("openid profile email", response.scope());
			assertEquals(NOW.plusSeconds(300), response.expiresAt());
		}
	}

	@Test
	void passwordGrantSendsCredentialsAndOptionalClientSecret() throws Exception {
		AtomicReference<Map<String, String>> receivedForm = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			receivedForm.set(parseForm(exchange));
			respond(exchange, 200, """
					{
					  "access_token": "access-pw",
					  "refresh_token": "refresh-pw",
					  "id_token": "id-pw",
					  "token_type": "Bearer",
					  "expires_in": 300,
					  "scope": "openid profile email"
					}
					""");
		})) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);

			TokenResponse response = client.passwordGrant(metadata(server.baseUrl()), "nexusmod-app", "segredo",
					"openid profile email", "denis", "senha-teste");

			Map<String, String> form = receivedForm.get();
			assertEquals("password", form.get("grant_type"));
			assertEquals("nexusmod-app", form.get("client_id"));
			assertEquals("segredo", form.get("client_secret"));
			assertEquals("denis", form.get("username"));
			assertEquals("senha-teste", form.get("password"));
			assertEquals("openid profile email", form.get("scope"));
			assertEquals("access-pw", response.accessToken());
			assertEquals("refresh-pw", response.refreshToken());
		}
	}

	@Test
	void passwordGrantMapsInvalidGrant() throws Exception {
		try (StubHttpServer server = new StubHttpServer(exchange -> respond(exchange, 401,
				"{\"error\":\"invalid_grant\",\"error_description\":\"Invalid user credentials\"}"))) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);

			OAuthException error = assertThrows(OAuthException.class,
					() -> client.passwordGrant(metadata(server.baseUrl()), "app", null, "openid", "user", "bad"));

			assertEquals("invalid_grant", error.error());
			assertEquals("Invalid user credentials", error.getMessage());
		}
	}

	@Test
	void fetchUserInfoReadsIdentityFromEndpoint() throws Exception {
		AtomicReference<String> authorization = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
			respond(exchange, 200,
					"{\"sub\":\"sub-9\",\"name\":\"Maria\",\"email\":\"maria@example.com\"}");
		})) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);
			OidcMetadata metadata = new OidcMetadata(server.baseUrl(), URI.create(server.baseUrl() + "/auth"),
					URI.create(server.baseUrl() + "/token"), null, null,
					URI.create(server.baseUrl() + "/userinfo"));

			var user = client.fetchUserInfo(metadata, "access-9");

			assertEquals("Bearer access-9", authorization.get());
			assertEquals("sub-9", user.subject());
			assertEquals("Maria", user.displayName());
			assertEquals("maria@example.com", user.email());
		}
	}

	@Test
	void refreshAllowsAbsentRefreshTokenAndDefaultsTokenType() throws Exception {
		AtomicReference<Map<String, String>> receivedForm = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			receivedForm.set(parseForm(exchange));
			respond(exchange, 200, "{\"access_token\":\"access-2\",\"expires_in\":60}");
		})) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);

			TokenResponse response = client.refresh(metadata(server.baseUrl()), "nexusmod-app", "refresh-1");

			assertEquals("refresh_token", receivedForm.get().get("grant_type"));
			assertEquals("nexusmod-app", receivedForm.get().get("client_id"));
			assertEquals("refresh-1", receivedForm.get().get("refresh_token"));
			assertFalse(receivedForm.get().containsKey("client_secret"));
			assertEquals("Bearer", response.tokenType());
			assertNull(response.refreshToken());
			assertNull(response.idToken());
			assertNull(response.scope());
			assertEquals(NOW.plusSeconds(60), response.expiresAt());
		}
	}

	@Test
	void mapsInvalidGrant() throws Exception {
		try (StubHttpServer server = new StubHttpServer(exchange -> respond(exchange, 400,
				"{\"error\":\"invalid_grant\",\"error_description\":\"Refresh token expired\"}"))) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);

			OAuthException error = assertThrows(OAuthException.class,
					() -> client.refresh(metadata(server.baseUrl()), "app", "expired"));

			assertEquals("invalid_grant", error.error());
			assertEquals(400, error.status());
			assertEquals("Refresh token expired", error.getMessage());
		}
	}

	@Test
	void mapsServerErrorWithoutJsonBodyToNetworkError() throws Exception {
		try (StubHttpServer server = new StubHttpServer(exchange -> respond(exchange, 503, "indisponível"))) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);

			OAuthException error = assertThrows(OAuthException.class,
					() -> client.refresh(metadata(server.baseUrl()), "app", "refresh"));

			assertEquals("network_error", error.error());
			assertEquals(503, error.status());
		}
	}

	@Test
	void mapsClientErrorWithoutJsonBodyToInvalidRequest() throws Exception {
		try (StubHttpServer server = new StubHttpServer(exchange -> respond(exchange, 400, "bad"))) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);

			OAuthException error = assertThrows(OAuthException.class,
					() -> client.refresh(metadata(server.baseUrl()), "app", "refresh"));

			assertEquals("invalid_request", error.error());
			assertEquals(400, error.status());
		}
	}

	@Test
	void rejectsResponseWithoutAccessTokenOrExpiresIn() throws Exception {
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			String body = exchange.getRequestURI().getPath().endsWith("/no-exp")
					? "{\"access_token\":\"a\"}"
					: "{\"expires_in\":60}";
			respond(exchange, 200, body);
		})) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);

			OAuthException withoutExpires = assertThrows(OAuthException.class, () -> client.refresh(
					metadata(server.baseUrl(), "/no-exp"), "app", "refresh"));
			OAuthException withoutAccess = assertThrows(OAuthException.class, () -> client.refresh(
					metadata(server.baseUrl(), "/no-access"), "app", "refresh"));

			assertEquals("invalid_request", withoutExpires.error());
			assertTrue(withoutExpires.getMessage().contains("expires_in"));
			assertEquals("invalid_request", withoutAccess.error());
			assertTrue(withoutAccess.getMessage().contains("access_token"));
		}
	}

	@Test
	void rejectsMissingTokenEndpoint() {
		TokenClient client = new TokenClient(httpClient(), CLOCK);
		OidcMetadata metadata = new OidcMetadata("https://issuer", URI.create("https://issuer/auth"), null, null, null,
				null);

		OAuthException error = assertThrows(OAuthException.class,
				() -> client.exchangeCode(metadata, "app", "http://127.0.0.1/callback", "code", "verifier"));

		assertEquals("invalid_request", error.error());
	}

	@Test
	void revokePostsTokenBestEffort() throws Exception {
		AtomicReference<Map<String, String>> form = new AtomicReference<>();
		AtomicReference<String> path = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			path.set(exchange.getRequestURI().getPath());
			form.set(parseForm(exchange));
			respond(exchange, 200, "");
		})) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);

			client.revoke(withRevocation(server.baseUrl()), "app", "refresh-1", "refresh_token");

			assertEquals("/revoke", path.get());
			assertEquals("refresh-1", form.get().get("token"));
			assertEquals("refresh_token", form.get().get("token_type_hint"));
			assertEquals("app", form.get().get("client_id"));
		}
	}

	@Test
	void revokeSwallowsFailuresAndSkipsWithoutEndpoint() throws Exception {
		try (StubHttpServer server = new StubHttpServer(exchange -> respond(exchange, 500, "erro"))) {
			TokenClient client = new TokenClient(httpClient(), CLOCK);

			client.revoke(withRevocation(server.baseUrl()), "app", "token", "refresh_token");
			client.revoke(metadata(server.baseUrl()), "app", "token", "refresh_token");
			client.revoke(withRevocation(server.baseUrl()), "app", " ", "refresh_token");
		}
	}

	@Test
	void mapsNetworkFailure() throws Exception {
		String baseUrl;
		try (StubHttpServer server = new StubHttpServer(exchange -> respond(exchange, 200, "{}"))) {
			baseUrl = server.baseUrl();
		}
		TokenClient client = new TokenClient(httpClient(), CLOCK);

		OAuthException error = assertThrows(OAuthException.class,
				() -> client.refresh(metadata(baseUrl), "app", "refresh"));

		assertEquals("network_error", error.error());
		assertNotNull(error.getCause());
	}

	private static java.net.http.HttpClient httpClient() {
		return java.net.http.HttpClient.newBuilder()
				.connectTimeout(java.time.Duration.ofSeconds(2))
				.build();
	}

	private static OidcMetadata metadata(String baseUrl) {
		return metadata(baseUrl, "/token");
	}

	private static OidcMetadata metadata(String baseUrl, String tokenPath) {
		return new OidcMetadata(baseUrl, URI.create(baseUrl + "/auth"), URI.create(baseUrl + tokenPath), null, null,
				null);
	}

	private static OidcMetadata withRevocation(String baseUrl) {
		return new OidcMetadata(baseUrl, URI.create(baseUrl + "/auth"), URI.create(baseUrl + "/token"),
				URI.create(baseUrl + "/revoke"), null, null);
	}

	private static Map<String, String> parseForm(HttpExchange exchange) throws IOException {
		String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
		Map<String, String> form = new LinkedHashMap<>();
		if (body.isEmpty()) {
			return form;
		}
		for (String pair : body.split("&")) {
			int index = pair.indexOf('=');
			String key = URLDecoder.decode(index >= 0 ? pair.substring(0, index) : pair, StandardCharsets.UTF_8);
			String value = URLDecoder.decode(index >= 0 ? pair.substring(index + 1) : "", StandardCharsets.UTF_8);
			form.put(key, value);
		}
		return form;
	}

	private static void respond(HttpExchange exchange, int status, String body) throws IOException {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().set("Content-Type", "application/json");
		exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
		if (bytes.length > 0) {
			try (OutputStream out = exchange.getResponseBody()) {
				out.write(bytes);
			}
		}
	}
}
