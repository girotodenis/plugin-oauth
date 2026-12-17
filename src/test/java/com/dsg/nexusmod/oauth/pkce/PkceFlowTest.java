package com.dsg.nexusmod.oauth.pkce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.oauth.OAuthConfig;
import com.dsg.nexusmod.oauth.OAuthLoginMode;
import com.dsg.nexusmod.oauth.StubHttpServer;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.oidc.OidcDiscovery;
import com.dsg.nexusmod.oauth.token.TokenClient;
import com.sun.net.httpserver.HttpExchange;

class PkceFlowTest {

	private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();

	@Test
	void completesLoginAndSendsPkceParameters() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		AtomicInteger tokenCalls = new AtomicInteger();
		AtomicReference<Map<String, String>> tokenForm = new AtomicReference<>();
		AtomicReference<Integer> tokenStatus = new AtomicReference<>(200);
		AtomicReference<String> tokenBody = new AtomicReference<>("""
				{
				  "access_token": "access-1",
				  "refresh_token": "refresh-1",
				  "id_token": "id-1",
				  "token_type": "Bearer",
				  "expires_in": 300,
				  "scope": "openid profile email"
				}
				""");

		try (StubHttpServer server = new StubHttpServer(exchange -> handleServer(exchange, baseUrl, tokenCalls,
				tokenForm, tokenStatus, tokenBody))) {
			baseUrl.set(server.baseUrl());
			AtomicReference<URI> authorizationUri = new AtomicReference<>();
			BrowserLauncher browser = uri -> {
				authorizationUri.set(uri);
				sendCallback(uri, "test-code", null, null);
			};
			PkceFlow flow = new PkceFlow(new OidcDiscovery(), new TokenClient(), browser);
			int port = StubHttpServer.freePort();

			PkceResult result = flow.login(config(server.baseUrl() + "/realms/test", port)).get(10, TimeUnit.SECONDS);

			Map<String, String> query = parseQuery(authorizationUri.get().getRawQuery());
			assertEquals("code", query.get("response_type"));
			assertEquals("nexusmod-app", query.get("client_id"));
			assertEquals("http://127.0.0.1:" + port + "/callback", query.get("redirect_uri"));
			assertEquals("openid profile email", query.get("scope"));
			assertNotNull(query.get("state"));
			assertNotNull(query.get("nonce"));
			assertEquals("S256", query.get("code_challenge_method"));
			assertNotNull(query.get("code_challenge"));
			assertFalse(query.containsKey("client_secret"));

			assertEquals(1, tokenCalls.get());
			Map<String, String> form = tokenForm.get();
			assertEquals("authorization_code", form.get("grant_type"));
			assertEquals("test-code", form.get("code"));
			assertEquals("http://127.0.0.1:" + port + "/callback", form.get("redirect_uri"));
			assertEquals("nexusmod-app", form.get("client_id"));
			assertFalse(form.containsKey("client_secret"));
			assertEquals(query.get("code_challenge"), Pkce.challengeS256(form.get("code_verifier")));

			assertEquals("access-1", result.tokens().accessToken());
			assertEquals("refresh-1", result.tokens().refreshToken());
			assertEquals(query.get("nonce"), result.nonce());
			assertEquals(server.baseUrl() + "/realms/test", result.metadata().issuer());
		}
	}

	@Test
	void rejectsStateMismatchWithoutCallingTokenEndpoint() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		AtomicInteger tokenCalls = new AtomicInteger();
		try (StubHttpServer server = new StubHttpServer(exchange -> handleServer(exchange, baseUrl, tokenCalls,
				new AtomicReference<>(), new AtomicReference<>(200), new AtomicReference<>("{}")))) {
			baseUrl.set(server.baseUrl());
			BrowserLauncher browser = uri -> sendCallback(uri, "test-code", "wrong-state", null);
			PkceFlow flow = new PkceFlow(new OidcDiscovery(), new TokenClient(), browser);

			OAuthException error = joinFailure(
					flow.login(config(server.baseUrl() + "/realms/test", StubHttpServer.freePort())));

			assertEquals("invalid_request", error.error());
			assertTrue(error.getMessage().contains("state"));
			assertEquals(0, tokenCalls.get());
		}
	}

	@Test
	void mapsAccessDeniedToCancelled() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		AtomicInteger tokenCalls = new AtomicInteger();
		try (StubHttpServer server = new StubHttpServer(exchange -> handleServer(exchange, baseUrl, tokenCalls,
				new AtomicReference<>(), new AtomicReference<>(200), new AtomicReference<>("{}")))) {
			baseUrl.set(server.baseUrl());
			BrowserLauncher browser = uri -> sendCallback(uri, null, null, "access_denied");
			PkceFlow flow = new PkceFlow(new OidcDiscovery(), new TokenClient(), browser);

			OAuthException error = joinFailure(
					flow.login(config(server.baseUrl() + "/realms/test", StubHttpServer.freePort())));

			assertEquals("cancelled", error.error());
			assertEquals(0, tokenCalls.get());
		}
	}

	@Test
	void propagatesTokenEndpointInvalidGrant() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		AtomicInteger tokenCalls = new AtomicInteger();
		AtomicReference<String> tokenBody = new AtomicReference<>(
				"{\"error\":\"invalid_grant\",\"error_description\":\"Code expired\"}");
		try (StubHttpServer server = new StubHttpServer(exchange -> handleServer(exchange, baseUrl, tokenCalls,
				new AtomicReference<>(), new AtomicReference<>(400), tokenBody))) {
			baseUrl.set(server.baseUrl());
			BrowserLauncher browser = uri -> sendCallback(uri, "test-code", null, null);
			PkceFlow flow = new PkceFlow(new OidcDiscovery(), new TokenClient(), browser);

			OAuthException error = joinFailure(
					flow.login(config(server.baseUrl() + "/realms/test", StubHttpServer.freePort())));

			assertEquals("invalid_grant", error.error());
			assertEquals(400, error.status());
			assertEquals(1, tokenCalls.get());
		}
	}

	@Test
	void timeoutCancelsWaiting() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		AtomicInteger tokenCalls = new AtomicInteger();
		try (StubHttpServer server = new StubHttpServer(exchange -> handleServer(exchange, baseUrl, tokenCalls,
				new AtomicReference<>(), new AtomicReference<>(200), new AtomicReference<>("{}")))) {
			baseUrl.set(server.baseUrl());
			int port = StubHttpServer.freePort();
			CountDownLatch opened = new CountDownLatch(1);
			BrowserLauncher browser = uri -> opened.countDown();
			PkceFlow flow = new PkceFlow(new OidcDiscovery(), new TokenClient(), browser);

			OAuthException error = joinFailure(flow.login(config(server.baseUrl() + "/realms/test", port),
					Duration.ofMillis(250)));

			assertEquals("cancelled", error.error());
			assertEquals(0, tokenCalls.get());
			assertTrue(opened.await(5, TimeUnit.SECONDS));
			awaitPortReleased(port);
		}
	}

	@Test
	void cancellingFutureClosesLoopback() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		AtomicInteger tokenCalls = new AtomicInteger();
		try (StubHttpServer server = new StubHttpServer(exchange -> handleServer(exchange, baseUrl, tokenCalls,
				new AtomicReference<>(), new AtomicReference<>(200), new AtomicReference<>("{}")))) {
			baseUrl.set(server.baseUrl());
			int port = StubHttpServer.freePort();
			CountDownLatch opened = new CountDownLatch(1);
			BrowserLauncher browser = uri -> opened.countDown();
			PkceFlow flow = new PkceFlow(new OidcDiscovery(), new TokenClient(), browser);

			CompletableFuture<PkceResult> future = flow.login(config(server.baseUrl() + "/realms/test", port));
			assertTrue(opened.await(5, TimeUnit.SECONDS));

			assertTrue(future.cancel(true));
			assertTrue(future.isCancelled());
			awaitPortReleased(port);
			assertEquals(0, tokenCalls.get());
		}
	}

	@Test
	void browserFailureFailsFlow() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		AtomicInteger tokenCalls = new AtomicInteger();
		try (StubHttpServer server = new StubHttpServer(exchange -> handleServer(exchange, baseUrl, tokenCalls,
				new AtomicReference<>(), new AtomicReference<>(200), new AtomicReference<>("{}")))) {
			baseUrl.set(server.baseUrl());
			int port = StubHttpServer.freePort();
			BrowserLauncher browser = uri -> {
				throw new IllegalStateException("sem navegador");
			};
			PkceFlow flow = new PkceFlow(new OidcDiscovery(), new TokenClient(), browser);

			OAuthException error = joinFailure(flow.login(config(server.baseUrl() + "/realms/test", port)));

			assertEquals("internal_error", error.error());
			assertTrue(error.getMessage().contains("navegador"));
			awaitPortReleased(port);
		}
	}

	@Test
	void rejectsInvalidConfigAndDiscoveryFailure() throws Exception {
		PkceFlow flow = new PkceFlow(new OidcDiscovery(), new TokenClient(), uri -> {
		});
		OAuthConfig invalid = new OAuthConfig("", "app", "", OAuthLoginMode.BROWSER, "openid", "", 8765, 30, true,
				false);

		OAuthException configError = joinFailure(flow.login(invalid));
		assertEquals("invalid_request", configError.error());

		AtomicReference<String> baseUrl = new AtomicReference<>();
		AtomicInteger tokenCalls = new AtomicInteger();
		try (StubHttpServer server = new StubHttpServer(exchange -> handleServer(exchange, baseUrl, tokenCalls,
				new AtomicReference<>(), new AtomicReference<>(200), new AtomicReference<>("{}")))) {
			baseUrl.set(server.baseUrl());
			OAuthException discoveryError = joinFailure(flow
					.login(config(server.baseUrl() + "/realms/inexistente", StubHttpServer.freePort())));
			assertEquals("network_error", discoveryError.error());
			assertEquals(404, discoveryError.status());
		}
	}

	private static OAuthConfig config(String issuer, int port) {
		return new OAuthConfig(issuer, "nexusmod-app", "", OAuthLoginMode.BROWSER, "openid profile email", "", port,
				30, true, false);
	}

	private static void handleServer(HttpExchange exchange, AtomicReference<String> baseUrl, AtomicInteger tokenCalls,
			AtomicReference<Map<String, String>> tokenForm, AtomicReference<Integer> tokenStatus,
			AtomicReference<String> tokenBody) throws IOException {
		String path = exchange.getRequestURI().getPath();
		if (path.startsWith("/realms/inexistente")) {
			respond(exchange, 404, "não encontrado");
			return;
		}
		if (path.endsWith("/.well-known/openid-configuration")) {
			String base = baseUrl.get();
			String issuer = path.substring(0, path.length() - "/.well-known/openid-configuration".length());
			respond(exchange, 200, """
					{
					  "issuer": "%s%s",
					  "authorization_endpoint": "%s/auth",
					  "token_endpoint": "%s/token"
					}
					""".formatted(base, issuer, base, base));
			return;
		}
		if ("/token".equals(path)) {
			tokenCalls.incrementAndGet();
			tokenForm.set(parseForm(exchange));
			respond(exchange, tokenStatus.get(), tokenBody.get());
			return;
		}
		respond(exchange, 404, "não encontrado");
	}

	private static void sendCallback(URI authorizationUri, String code, String stateOverride, String error) {
		try {
			Map<String, String> query = parseQuery(authorizationUri.getRawQuery());
			String redirectUri = query.get("redirect_uri");
			StringBuilder url = new StringBuilder(redirectUri).append('?');
			if (error != null) {
				url.append("error=").append(error).append("&error_description=Negado");
			} else {
				url.append("code=").append(code);
				String state = stateOverride != null ? stateOverride : query.get("state");
				url.append("&state=").append(java.net.URLEncoder.encode(state, StandardCharsets.UTF_8));
			}
			HTTP.send(HttpRequest.newBuilder(URI.create(url.toString())).timeout(Duration.ofSeconds(5)).GET().build(),
					HttpResponse.BodyHandlers.ofString());
		} catch (Exception e) {
			throw new IllegalStateException("falha no navegador fake", e);
		}
	}

	private static Map<String, String> parseQuery(String rawQuery) {
		Map<String, String> params = new LinkedHashMap<>();
		if (rawQuery == null || rawQuery.isEmpty()) {
			return params;
		}
		for (String pair : rawQuery.split("&")) {
			int index = pair.indexOf('=');
			String key = URLDecoder.decode(index >= 0 ? pair.substring(0, index) : pair, StandardCharsets.UTF_8);
			String value = URLDecoder.decode(index >= 0 ? pair.substring(index + 1) : "", StandardCharsets.UTF_8);
			params.put(key, value);
		}
		return params;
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

	private static OAuthException joinFailure(CompletableFuture<?> future) {
		try {
			future.get(10, TimeUnit.SECONDS);
		} catch (java.util.concurrent.ExecutionException e) {
			return assertInstanceOf(OAuthException.class, e.getCause());
		} catch (Exception e) {
			throw new AssertionError("falha inesperada ao aguardar futuro", e);
		}
		throw new AssertionError("o futuro deveria ter falhado");
	}

	private static void awaitPortReleased(int port) throws Exception {
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
		while (System.nanoTime() < deadline) {
			try (ServerSocket socket = new ServerSocket()) {
				socket.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port));
				return;
			} catch (IOException e) {
				Thread.sleep(25);
			}
		}
		throw new IOException("porta não liberada: " + port);
	}
}
