package com.dsg.nexusmod.oauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.events.Subscription;
import com.dsg.nexusmod.json.JsonNull;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.oauth.oidc.OidcMetadata;
import com.dsg.nexusmod.oauth.rpc.OAuthRpcProtocol;
import com.dsg.nexusmod.oauth.session.OAuthSessionManager;
import com.dsg.nexusmod.oauth.testing.FakeEventBus;
import com.dsg.nexusmod.oauth.testing.FakeIdTokenValidator;
import com.dsg.nexusmod.oauth.testing.FakeOidcDiscovery;
import com.dsg.nexusmod.oauth.testing.FakePkceFlow;
import com.dsg.nexusmod.oauth.testing.FakeSessionPersistence;
import com.dsg.nexusmod.oauth.testing.FakeTokenClient;
import com.dsg.nexusmod.oauth.testing.ManualScheduler;
import com.dsg.nexusmod.oauth.testing.StubPluginServices;
import com.dsg.nexusmod.oauth.testing.TestClock;
import com.dsg.nexusmod.oauth.testing.TestFixtures;
import com.dsg.nexusmod.rpc.PluginCapabilityChanged;
import com.dsg.nexusmod.rpc.PluginNotification;
import com.dsg.nexusmod.rpc.PluginRpcRequest;
import com.dsg.nexusmod.rpc.PluginRpcResponse;

class OAuthRuntimeTest {

	private TestClock clock;
	private FakePkceFlow pkceFlow;
	private FakeTokenClient tokenClient;
	private FakeSessionPersistence persistence;
	private ManualScheduler scheduler;
	private AtomicReference<OAuthConfig> configRef;
	private OAuthSessionManager manager;
	private FakeEventBus bus;
	private OAuthRuntime runtime;
	private InMemorySettingsService settings;
	private OidcMetadata metadata;

	private void createRuntime() {
		clock = new TestClock(Instant.parse("2026-12-17T12:00:00Z"));
		FakeOidcDiscovery discovery = new FakeOidcDiscovery();
		metadata = FakeOidcDiscovery.metadata(TestFixtures.ISSUER);
		discovery.setMetadata(metadata);
		pkceFlow = new FakePkceFlow();
		tokenClient = new FakeTokenClient();
		FakeIdTokenValidator validator = new FakeIdTokenValidator();
		persistence = new FakeSessionPersistence();
		scheduler = new ManualScheduler();
		configRef = new AtomicReference<>(TestFixtures.config());
		manager = new OAuthSessionManager(configRef::get, discovery, pkceFlow, tokenClient, validator, persistence,
				scheduler, clock);
		bus = new FakeEventBus();
		settings = new InMemorySettingsService();
		StubPluginServices services = new StubPluginServices(settings, bus);
		runtime = new OAuthRuntime(services, configRef::get, manager, scheduler);
	}

	@Test
	void startPublishesCapabilityTrueAndShutdownPublishesFalseIdempotently() throws Exception {
		createRuntime();

		runtime.start();
		runtime.start();

		List<PluginCapabilityChanged> changes = bus.publishedOf(PluginCapabilityChanged.class);
		assertEquals(1, changes.size());
		assertEquals(OAuthRpcProtocol.CAPABILITY, changes.get(0).capability());
		assertEquals(OAuthRpcProtocol.PROVIDER_ID, changes.get(0).providerId());
		assertTrue(changes.get(0).available());
		manager.start().get(5, TimeUnit.SECONDS);

		runtime.shutdown();
		runtime.shutdown();

		List<PluginCapabilityChanged> afterShutdown = bus.publishedOf(PluginCapabilityChanged.class);
		assertEquals(2, afterShutdown.size());
		assertFalse(afterShutdown.get(1).available());
		assertEquals(OAuthRpcProtocol.CAPABILITY, afterShutdown.get(1).capability());
		assertEquals(OAuthRpcProtocol.PROVIDER_ID, afterShutdown.get(1).providerId());
	}

	@Test
	void transitionsPublishPluginNotificationsWithStatePayload() throws Exception {
		createRuntime();
		runtime.start();
		List<PluginNotification> notifications = new CopyOnWriteArrayList<>();
		bus.subscribe(PluginNotification.class, notifications::add);

		pkceFlow.enqueueSuccess(TestFixtures.pkceResult(metadata, "access-1", "refresh-1", "id-1",
				clock.instant().plusSeconds(300), "openid profile email", "nonce-1"));
		PluginRpcResponse loginResponse = callRpc("login", JsonObject.empty());
		assertTrue(loginResponse.success());

		List<String> states = new ArrayList<>();
		for (PluginNotification notification : notifications) {
			assertEquals(OAuthRpcProtocol.NOTIFICATION_TOPIC, notification.topic());
			assertEquals(OAuthRpcProtocol.PROVIDER_ID,
					notification.payload().getString("providerId").orElseThrow());
			states.add(notification.payload().getString("state").orElseThrow());
			JsonObject payload = notification.payload();
			if ("AUTHENTICATING".equals(payload.getString("state").orElseThrow())) {
				assertInstanceOf(JsonNull.class, payload.get("user"));
			}
		}
		assertTrue(states.contains("AUTHENTICATING"));
		assertTrue(states.contains("AUTHENTICATED"));
		PluginNotification authenticated = notifications.stream()
				.filter(n -> "AUTHENTICATED".equals(n.payload().getString("state").orElse(null)))
				.findFirst().orElseThrow();
		assertEquals("sub-1",
				authenticated.payload().getObject("user").orElseThrow().getString("subject").orElseThrow());

		PluginRpcResponse logoutResponse = callRpc("logout", JsonObject.empty());
		assertTrue(logoutResponse.success());
		assertTrue(notifications.stream()
				.anyMatch(n -> "UNAUTHENTICATED".equals(n.payload().getString("state").orElse(null))));
	}

	@Test
	void shutdownRemovesNotificationListenerAndStopsPublishing() throws Exception {
		createRuntime();
		runtime.start();
		manager.start().get(5, TimeUnit.SECONDS);
		List<PluginNotification> notifications = new CopyOnWriteArrayList<>();
		bus.subscribe(PluginNotification.class, notifications::add);

		runtime.shutdown();
		int count = notifications.size();
		manager.logout().get(5, TimeUnit.SECONDS);

		assertEquals(count, notifications.size());
	}

	@Test
	void exposesManagerAndConfigSupplier() {
		createRuntime();

		assertSame(manager, runtime.manager());
		assertSame(configRef.get(), runtime.configSupplier().get());
		runtime.shutdown();
	}

	@Test
	void handleRpcDelegatesToHandler() throws Exception {
		createRuntime();
		runtime.start();
		manager.start().get(5, TimeUnit.SECONDS);

		PluginRpcResponse response = callRpc("state", JsonObject.empty());

		assertTrue(response.success());
		assertEquals("UNAUTHENTICATED", response.payload().getString("state").orElseThrow());
		runtime.shutdown();
	}

	@Test
	void publicConstructorWiresRuntimeWithDaemonExecutor() {
		FakeEventBus eventBus = new FakeEventBus();
		InMemorySettingsService settingsService = new InMemorySettingsService();
		StubPluginServices services = new StubPluginServices(settingsService, eventBus);

		OAuthRuntime defaultRuntime = new OAuthRuntime(services);
		try {
			assertNotNull(defaultRuntime.manager());
			assertNotNull(defaultRuntime.configSupplier());
			defaultRuntime.start();
			assertEquals(1, eventBus.publishedOf(PluginCapabilityChanged.class).size());
			assertTrue(eventBus.publishedOf(PluginCapabilityChanged.class).get(0).available());
		} finally {
			defaultRuntime.shutdown();
		}
		assertEquals(2, eventBus.publishedOf(PluginCapabilityChanged.class).size());
		assertFalse(eventBus.publishedOf(PluginCapabilityChanged.class).get(1).available());
	}

	private PluginRpcResponse callRpc(String action, JsonObject payload) throws Exception {
		String correlationId = UUID.randomUUID().toString();
		CompletableFuture<PluginRpcResponse> response = new CompletableFuture<>();
		Subscription subscription = bus.subscribe(PluginRpcResponse.class, candidate -> {
			if (correlationId.equals(candidate.correlationId())) {
				response.complete(candidate);
			}
		});
		try {
			runtime.handleRpc(new PluginRpcRequest(OAuthRpcProtocol.CAPABILITY, action, correlationId, payload, 5000));
			return response.get(5, TimeUnit.SECONDS);
		} finally {
			subscription.unsubscribe();
		}
	}
}
