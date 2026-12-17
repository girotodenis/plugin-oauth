package com.dsg.nexusmod.oauth.oidc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.oauth.StubHttpServer;
import com.sun.net.httpserver.HttpExchange;

class OidcDiscoveryTest {

	@Test
	void discoversMetadataAndCachesByIssuer() throws Exception {
		AtomicInteger requests = new AtomicInteger();
		AtomicReference<String> baseUrl = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			requests.incrementAndGet();
			String base = baseUrl.get();
			respond(exchange, 200, """
					{
					  "issuer": "%s/realms/test/",
					  "authorization_endpoint": "%s/auth",
					  "token_endpoint": "%s/token",
					  "revocation_endpoint": "%s/revoke",
					  "end_session_endpoint": "%s/logout",
					  "userinfo_endpoint": "%s/userinfo"
					}
					""".formatted(base, base, base, base, base, base));
		})) {
			baseUrl.set(server.baseUrl());
			OidcDiscovery discovery = new OidcDiscovery();
			String issuer = server.baseUrl() + "/realms/test";

			OidcMetadata metadata = discovery.discover(issuer).join();
			OidcMetadata cached = discovery.discover(issuer + "/").join();

			assertEquals(issuer, metadata.issuer());
			assertEquals(URI.create(server.baseUrl() + "/auth"), metadata.authorizationEndpoint());
			assertEquals(URI.create(server.baseUrl() + "/token"), metadata.tokenEndpoint());
			assertEquals(URI.create(server.baseUrl() + "/revoke"), metadata.revocationEndpoint());
			assertEquals(URI.create(server.baseUrl() + "/logout"), metadata.endSessionEndpoint());
			assertEquals(URI.create(server.baseUrl() + "/userinfo"), metadata.userInfoEndpoint());
			assertEquals(metadata, cached);
			assertEquals(1, requests.get());
		}
	}

	@Test
	void optionalEndpointsAreNullWhenAbsent() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			String base = baseUrl.get();
			respond(exchange, 200, """
					{"issuer":"%s","authorization_endpoint":"%s/auth","token_endpoint":"%s/token"}
					""".formatted(base, base, base));
		})) {
			baseUrl.set(server.baseUrl());
			OidcMetadata metadata = new OidcDiscovery().discover(server.baseUrl()).join();

			assertNull(metadata.revocationEndpoint());
			assertNull(metadata.endSessionEndpoint());
			assertNull(metadata.userInfoEndpoint());
		}
	}

	@Test
	void rejectsMismatchedIssuer() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			String base = baseUrl.get();
			respond(exchange, 200, """
					{"issuer":"https://outro.exemplo/realms/x","authorization_endpoint":"%s/auth","token_endpoint":"%s/token"}
					""".formatted(base, base));
		})) {
			baseUrl.set(server.baseUrl());
			OAuthException error = joinFailure(new OidcDiscovery().discover(server.baseUrl()));

			assertEquals("invalid_request", error.error());
			assertTrue(error.getMessage().contains("issuer"));
		}
	}

	@Test
	void rejectsMissingRequiredEndpoint() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			respond(exchange, 200, """
					{"issuer":"%s","authorization_endpoint":"%s/auth"}
					""".formatted(baseUrl.get(), baseUrl.get()));
		})) {
			baseUrl.set(server.baseUrl());
			OAuthException error = joinFailure(new OidcDiscovery().discover(server.baseUrl()));

			assertEquals("invalid_request", error.error());
			assertTrue(error.getMessage().contains("token_endpoint"));
		}
	}

	@Test
	void mapsHttpError() throws Exception {
		try (StubHttpServer server = new StubHttpServer(exchange -> respond(exchange, 503, "indisponível"))) {
			OAuthException error = joinFailure(new OidcDiscovery().discover(server.baseUrl()));

			assertEquals("network_error", error.error());
			assertEquals(503, error.status());
			assertTrue(error.getMessage().contains("503"));
		}
	}

	@Test
	void mapsInvalidJson() throws Exception {
		AtomicReference<String> baseUrl = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> respond(exchange, 200, "não é json"))) {
			baseUrl.set(server.baseUrl());
			OAuthException error = joinFailure(new OidcDiscovery().discover(server.baseUrl()));

			assertEquals("invalid_request", error.error());
			assertTrue(error.getMessage().contains("inválida") || error.getMessage().contains("inválido"));
		}
	}

	@Test
	void doesNotCacheFailures() throws Exception {
		AtomicInteger requests = new AtomicInteger();
		AtomicReference<String> baseUrl = new AtomicReference<>();
		try (StubHttpServer server = new StubHttpServer(exchange -> {
			if (requests.incrementAndGet() == 1) {
				respond(exchange, 500, "erro");
				return;
			}
			String base = baseUrl.get();
			respond(exchange, 200, """
					{"issuer":"%s","authorization_endpoint":"%s/auth","token_endpoint":"%s/token"}
					""".formatted(base, base, base));
		})) {
			baseUrl.set(server.baseUrl());
			OidcDiscovery discovery = new OidcDiscovery();

			assertThrows(CompletionException.class, () -> discovery.discover(server.baseUrl()).join());
			OidcMetadata metadata = discovery.discover(server.baseUrl()).join();

			assertNotNull(metadata);
			assertEquals(2, requests.get());
		}
	}

	@Test
	void rejectsNonHttpsIssuerExceptLocalhost() {
		OidcDiscovery discovery = new OidcDiscovery();

		OAuthException error = joinFailure(discovery.discover("http://example.com/realms/r"));

		assertEquals("invalid_request", error.error());
		assertTrue(error.getMessage().contains("HTTPS"));
		assertInstanceOf(CompletionException.class,
				assertThrows(CompletionException.class, () -> discovery.discover("ftp://example.com").join()));
		assertThrows(CompletionException.class, () -> discovery.discover(" ").join());
	}

	private static OAuthException joinFailure(java.util.concurrent.CompletableFuture<?> future) {
		CompletionException completion = assertThrows(CompletionException.class, future::join);
		return assertInstanceOf(OAuthException.class, completion.getCause());
	}

	private static void respond(HttpExchange exchange, int status, String body) throws IOException {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().set("Content-Type", "application/json");
		exchange.sendResponseHeaders(status, bytes.length);
		try (OutputStream out = exchange.getResponseBody()) {
			out.write(bytes);
		}
	}
}
