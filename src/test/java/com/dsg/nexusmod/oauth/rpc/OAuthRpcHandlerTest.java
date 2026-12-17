package com.dsg.nexusmod.oauth.rpc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.math.BigDecimal;
import java.net.URI;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.events.Subscription;
import com.dsg.nexusmod.json.JsonArray;
import com.dsg.nexusmod.json.JsonNull;
import com.dsg.nexusmod.json.JsonNumber;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.oauth.OAuthConfig;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.oidc.OidcMetadata;
import com.dsg.nexusmod.oauth.session.OAuthSessionManager;
import com.dsg.nexusmod.oauth.session.SessionSnapshot;
import com.dsg.nexusmod.oauth.testing.FakeEventBus;
import com.dsg.nexusmod.oauth.testing.FakeIdTokenValidator;
import com.dsg.nexusmod.oauth.testing.FakeOidcDiscovery;
import com.dsg.nexusmod.oauth.testing.FakePkceFlow;
import com.dsg.nexusmod.oauth.testing.FakeSessionPersistence;
import com.dsg.nexusmod.oauth.testing.FakeTokenClient;
import com.dsg.nexusmod.oauth.testing.ManualScheduler;
import com.dsg.nexusmod.oauth.testing.TestClock;
import com.dsg.nexusmod.oauth.testing.TestFixtures;
import com.dsg.nexusmod.rpc.PluginRpcRequest;
import com.dsg.nexusmod.rpc.PluginRpcResponse;

class OAuthRpcHandlerTest {

	private TestClock clock;
	private FakeOidcDiscovery discovery;
	private FakePkceFlow pkceFlow;
	private FakeTokenClient tokenClient;
	private FakeIdTokenValidator validator;
	private FakeSessionPersistence persistence;
	private ManualScheduler scheduler;
	private AtomicReference<OAuthConfig> configRef;
	private OAuthSessionManager manager;
	private FakeEventBus bus;
	private OAuthRpcHandler handler;
	private OidcMetadata metadata;

	@BeforeEach
	void setUp() {
		clock = new TestClock(Instant.parse("2026-12-17T12:00:00Z"));
		discovery = new FakeOidcDiscovery();
		metadata = FakeOidcDiscovery.metadata(TestFixtures.ISSUER);
		discovery.setMetadata(metadata);
		pkceFlow = new FakePkceFlow();
		tokenClient = new FakeTokenClient();
		validator = new FakeIdTokenValidator();
		persistence = new FakeSessionPersistence();
		scheduler = new ManualScheduler();
		configRef = new AtomicReference<>(TestFixtures.config());
		manager = new OAuthSessionManager(configRef::get, discovery, pkceFlow, tokenClient, validator, persistence,
				scheduler, clock);
		bus = new FakeEventBus();
		handler = new OAuthRpcHandler(bus, manager);
	}

	@AfterEach
	void tearDown() {
		manager.shutdown();
	}

	@Test
	void stateRespondsImmediatelyWithCurrentStateAndNullUser() throws Exception {
		PluginRpcResponse response = call("state", JsonObject.empty());

		assertTrue(response.success());
		assertEquals(OAuthRpcProtocol.CAPABILITY, response.capability());
		assertEquals("state", response.action());
		JsonObject payload = response.payload();
		assertEquals("keycloak", payload.getString("providerId").orElseThrow());
		assertEquals("UNAUTHENTICATED", payload.getString("state").orElseThrow());
		assertTrue(payload.contains("user"));
		assertInstanceOfJsonNull(payload.get("user"));
	}

	@Test
	void stateReturnsUserObjectWhenAuthenticated() throws Exception {
		authenticate();

		PluginRpcResponse response = call("state", JsonObject.empty());

		JsonObject payload = response.payload();
		assertEquals("AUTHENTICATED", payload.getString("state").orElseThrow());
		JsonObject user = payload.getObject("user").orElseThrow();
		assertEquals("sub-1", user.getString("subject").orElseThrow());
		assertEquals("Usuário Teste", user.getString("displayName").orElseThrow());
		assertEquals("usuario@example.com", user.getString("email").orElseThrow());
	}

	@Test
	void loginReturnsStatePayloadAndAuthenticates() throws Exception {
		pkceFlow.enqueueSuccess(pkceResult("access-1", "refresh-1", "id-1", clock.instant().plusSeconds(300)));

		PluginRpcResponse response = call("login", JsonObject.empty());

		assertTrue(response.success());
		JsonObject payload = response.payload();
		assertEquals("keycloak", payload.getString("providerId").orElseThrow());
		assertEquals("AUTHENTICATED", payload.getString("state").orElseThrow());
		assertNotNull(payload.getObject("user").orElse(null));
		assertEquals("AUTHENTICATED", manager.state().name());
	}

	@Test
	void loginPasswordActionAuthenticatesWithCredentials() throws Exception {
		tokenClient.enqueuePasswordGrantSuccess(TestFixtures.tokenResponse("access-pw", "refresh-pw", "id-pw",
				clock.instant().plusSeconds(300), "openid profile email"));
		JsonObject payload = JsonObject.builder().put("username", "denis").put("password", "senha-teste").build();

		PluginRpcResponse response = call("loginPassword", payload);

		assertTrue(response.success());
		assertEquals("AUTHENTICATED", response.payload().getString("state").orElseThrow());
		assertEquals(1, tokenClient.passwordGrantCalls().size());
		assertEquals("denis", tokenClient.passwordGrantCalls().get(0).username());
		assertEquals(0, pkceFlow.calls().size());
	}

	@Test
	void loginPasswordActionRejectsMissingCredentials() throws Exception {
		PluginRpcResponse response = call("loginPassword", JsonObject.builder().put("username", "denis").build());

		assertFalse(response.success());
		assertEquals("invalid_request", response.errorCode());
		assertTrue(tokenClient.passwordGrantCalls().isEmpty());
	}

	@Test
	void accessTokenReturnsTokenPayload() throws Exception {
		authenticate();

		PluginRpcResponse response = call("accessToken", JsonObject.empty());

		assertTrue(response.success());
		JsonObject payload = response.payload();
		assertEquals("keycloak", payload.getString("providerId").orElseThrow());
		assertEquals("Bearer", payload.getString("tokenType").orElseThrow());
		assertEquals("access-1", payload.getString("accessToken").orElseThrow());
		assertEquals(clock.instant().plusSeconds(300), Instant.parse(payload.getString("expiresAt").orElseThrow()));
		JsonArray scopes = payload.getArray("scopes").orElseThrow();
		assertEquals(3, scopes.size());
		assertFalse(payload.contains("refreshToken"));
		assertEquals(0, tokenClient.refreshCallCount());
	}

	@Test
	void forceRefreshReturnsUpdatedTokenPayload() throws Exception {
		authenticate();
		tokenClient.enqueueRefreshSuccess(TestFixtures.tokenResponse("access-2", "refresh-2", "id-2",
				clock.instant().plusSeconds(400), "openid profile email"));

		PluginRpcResponse response = call("forceRefresh", JsonObject.empty());

		assertTrue(response.success());
		JsonObject payload = response.payload();
		assertEquals("access-2", payload.getString("accessToken").orElseThrow());
		assertEquals(clock.instant().plusSeconds(400), Instant.parse(payload.getString("expiresAt").orElseThrow()));
	}

	@Test
	void logoutReturnsUnauthenticatedStatePayload() throws Exception {
		authenticate();

		PluginRpcResponse response = call("logout", JsonObject.empty());

		assertTrue(response.success());
		assertEquals("UNAUTHENTICATED", response.payload().getString("state").orElseThrow());
		assertInstanceOfJsonNull(response.payload().get("user"));
		assertEquals("UNAUTHENTICATED", manager.state().name());
	}

	@Test
	void errorsAreMappedToProtocolCodes() throws Exception {
		PluginRpcResponse notAuthenticated = call("accessToken", JsonObject.empty());
		assertFalse(notAuthenticated.success());
		assertEquals("not_authenticated", notAuthenticated.errorCode());

		configRef.set(new OAuthConfig("", "", "", com.dsg.nexusmod.oauth.OAuthLoginMode.BROWSER, "", "", 8765, 30,
				true, false));
		PluginRpcResponse notConfigured = call("login", JsonObject.empty());
		assertFalse(notConfigured.success());
		assertEquals("not_configured", notConfigured.errorCode());

		configRef.set(TestFixtures.config());
		pkceFlow.enqueueFailure("cancelled", "Usuário fechou o navegador");
		PluginRpcResponse cancelled = call("login", JsonObject.empty());
		assertFalse(cancelled.success());
		assertEquals("cancelled", cancelled.errorCode());

		pkceFlow.enqueueFailure(new IllegalStateException("falha inesperada"));
		PluginRpcResponse internal = call("login", JsonObject.empty());
		assertFalse(internal.success());
		assertEquals("internal_error", internal.errorCode());

		authenticate();
		tokenClient.enqueueRefreshFailure("invalid_grant", "Sessão expirada");
		PluginRpcResponse invalidGrant = call("forceRefresh", JsonObject.empty());
		assertFalse(invalidGrant.success());
		assertEquals("invalid_grant", invalidGrant.errorCode());

		authenticate();
		tokenClient.enqueueRefreshFailure("network_error", "Sem rede");
		PluginRpcResponse network = call("forceRefresh", JsonObject.empty());
		assertFalse(network.success());
		assertEquals("network_error", network.errorCode());
	}

	@Test
	void cancellationExceptionMapsToCancelled() throws Exception {
		OAuthSessionManager cancelledManager = new OAuthSessionManager(configRef::get, discovery, pkceFlow,
				tokenClient, validator, persistence, scheduler, clock) {
			@Override
			public CompletableFuture<String> accessToken() {
				return CompletableFuture.failedFuture(new CancellationException("cancelado"));
			}
		};
		FakeEventBus localBus = new FakeEventBus();
		OAuthRpcHandler localHandler = new OAuthRpcHandler(localBus, cancelledManager);

		PluginRpcResponse response = call(localHandler, localBus, "accessToken", JsonObject.empty());

		assertFalse(response.success());
		assertEquals("cancelled", response.errorCode());
	}

	@Test
	void unsupportedActionFails() throws Exception {
		PluginRpcResponse response = call("desconhecida", JsonObject.empty());

		assertFalse(response.success());
		assertEquals("unsupported_action", response.errorCode());
	}

	@Test
	void differentCapabilityIsIgnored() {
		handler.handle(new PluginRpcRequest("outra.capability", "state", UUID.randomUUID().toString(),
				JsonObject.empty(), 1000));

		assertTrue(bus.published().isEmpty());
	}

	@Test
	void providerIdValidationAppliesToRequests() throws Exception {
		PluginRpcResponse accepted = call("state", JsonObject.builder().put("providerId", "keycloak").build());
		assertTrue(accepted.success());

		PluginRpcResponse divergent = call("state", JsonObject.builder().put("providerId", "outro").build());
		assertFalse(divergent.success());
		assertEquals("invalid_request", divergent.errorCode());

		JsonObject wrongType = JsonObject.builder().put("providerId", new JsonNumber(BigDecimal.ONE)).build();
		PluginRpcResponse typed = call("state", wrongType);
		assertFalse(typed.success());
		assertEquals("invalid_request", typed.errorCode());
	}

	@Test
	void handleNeverBlocksCallerForAsyncActionAndPublishesOnCompletion() throws Exception {
		CompletableFuture<SessionSnapshot> pending = new CompletableFuture<>();
		OAuthSessionManager asyncManager = new OAuthSessionManager(configRef::get, discovery, pkceFlow, tokenClient,
				validator, persistence, scheduler, clock) {
			@Override
			public CompletableFuture<SessionSnapshot> forceRefresh() {
				return pending;
			}
		};
		FakeEventBus localBus = new FakeEventBus();
		OAuthRpcHandler localHandler = new OAuthRpcHandler(localBus, asyncManager);
		String correlationId = UUID.randomUUID().toString();
		CompletableFuture<PluginRpcResponse> responseFuture = new CompletableFuture<>();
		Subscription subscription = localBus.subscribe(PluginRpcResponse.class, response -> {
			if (correlationId.equals(response.correlationId())) {
				responseFuture.complete(response);
			}
		});

		long start = System.nanoTime();
		localHandler.handle(new PluginRpcRequest(OAuthRpcProtocol.CAPABILITY, "forceRefresh", correlationId,
				JsonObject.empty(), 5000));
		long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

		assertTrue(elapsedMillis < 500, "handle não deve bloquear a thread chamadora");
		assertFalse(responseFuture.isDone());
		SessionSnapshot snapshot = TestFixtures.snapshot(clock.instant().plusSeconds(300));
		pending.complete(snapshot);
		PluginRpcResponse response = responseFuture.get(5, TimeUnit.SECONDS);
		assertTrue(response.success());
		assertEquals("access-1", response.payload().getString("accessToken").orElseThrow());
		subscription.unsubscribe();
	}

	@Test
	void errorMappingCodeForUnknownOAuthErrorIsInternalError() {
		OAuthRpcHandler.ErrorInfo mapped = OAuthRpcHandler.mapError(new OAuthException("algo_novo", "mensagem"));
		assertEquals("internal_error", mapped.code());
		assertEquals("mensagem", mapped.message());
		OAuthRpcHandler.ErrorInfo cancelled = OAuthRpcHandler.mapError(new CancellationException("x"));
		assertEquals("cancelled", cancelled.code());
	}

	@Test
	void payloadPreservesCorrelationAndErrorHasFriendlyMessageWithoutTokens() throws Exception {
		String correlationId = UUID.randomUUID().toString();
		CompletableFuture<PluginRpcResponse> responseFuture = new CompletableFuture<>();
		Subscription subscription = bus.subscribe(PluginRpcResponse.class, response -> {
			if (correlationId.equals(response.correlationId())) {
				responseFuture.complete(response);
			}
		});
		handler.handle(new PluginRpcRequest(OAuthRpcProtocol.CAPABILITY, "accessToken", correlationId,
				JsonObject.empty(), 1000));
		PluginRpcResponse response = responseFuture.get(5, TimeUnit.SECONDS);
		subscription.unsubscribe();

		assertEquals(correlationId, response.correlationId());
		assertFalse(response.success());
		assertNotNull(response.errorMessage());
		assertFalse(response.errorMessage().contains("access-"));
		assertNull(response.payload().get("accessToken"));
	}

	private void authenticate() throws Exception {
		pkceFlow.enqueueSuccess(pkceResult("access-1", "refresh-1", "id-1", clock.instant().plusSeconds(300)));
		manager.login().get(5, TimeUnit.SECONDS);
	}

	private com.dsg.nexusmod.oauth.pkce.PkceResult pkceResult(String accessToken, String refreshToken, String idToken,
			Instant expiresAt) {
		return TestFixtures.pkceResult(metadata, accessToken, refreshToken, idToken, expiresAt,
				"openid profile email", "nonce-1");
	}

	private PluginRpcResponse call(String action, JsonObject payload) throws Exception {
		return call(handler, bus, action, payload);
	}

	private static PluginRpcResponse call(OAuthRpcHandler target, FakeEventBus eventBus, String action,
			JsonObject payload) throws Exception {
		String correlationId = UUID.randomUUID().toString();
		CompletableFuture<PluginRpcResponse> response = new CompletableFuture<>();
		Subscription subscription = eventBus.subscribe(PluginRpcResponse.class, candidate -> {
			if (correlationId.equals(candidate.correlationId())) {
				response.complete(candidate);
			}
		});
		try {
			target.handle(new PluginRpcRequest(OAuthRpcProtocol.CAPABILITY, action, correlationId, payload, 5000));
			return response.get(5, TimeUnit.SECONDS);
		} finally {
			subscription.unsubscribe();
		}
	}

	private static void assertInstanceOfJsonNull(Object value) {
		if (!(value instanceof JsonNull)) {
			fail("Esperava JsonNull, mas era " + value);
		}
	}
}
