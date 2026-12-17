package com.dsg.nexusmod.oauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.session.OAuthSessionManager;
import com.dsg.nexusmod.oauth.session.SessionSnapshot;
import com.dsg.nexusmod.oauth.session.SessionState;
import com.dsg.nexusmod.oauth.storage.DeviceIdentity;
import com.dsg.nexusmod.oauth.storage.EncryptedSessionStore;
import com.dsg.nexusmod.oauth.testing.FakeEventBus;
import com.dsg.nexusmod.oauth.testing.FakeIdTokenValidator;
import com.dsg.nexusmod.oauth.testing.FakeOidcDiscovery;
import com.dsg.nexusmod.oauth.testing.FakePkceFlow;
import com.dsg.nexusmod.oauth.testing.FakeTokenClient;
import com.dsg.nexusmod.oauth.testing.ManualScheduler;
import com.dsg.nexusmod.oauth.testing.StubPluginServices;
import com.dsg.nexusmod.oauth.testing.TestClock;
import com.dsg.nexusmod.oauth.testing.TestFixtures;
import com.dsg.nexusmod.osgi.HostEnvironment;

class EncryptedPersistenceIntegrationTest {

	@TempDir
	Path tempDir;

	@Test
	void managerPersistsEncryptedSessionAndRestoresOnStartWithRealStore() throws Exception {
		TestClock clock = new TestClock(Instant.parse("2026-12-17T12:00:00Z"));
		DeviceIdentity identity = () -> "device|user|".concat(tempDir.toString()).getBytes(StandardCharsets.UTF_8);
		Path file = tempDir.resolve("secrets").resolve("oauth-session.enc");
		EncryptedSessionStore store = new EncryptedSessionStore(file, identity);

		FakeOidcDiscovery discovery = new FakeOidcDiscovery();
		var metadata = FakeOidcDiscovery.metadata(TestFixtures.ISSUER);
		discovery.setMetadata(metadata);
		FakePkceFlow pkceFlow = new FakePkceFlow();
		FakeTokenClient tokenClient = new FakeTokenClient();
		FakeIdTokenValidator validator = new FakeIdTokenValidator();
		ManualScheduler scheduler = new ManualScheduler();
		OAuthConfig config = TestFixtures.config(TestFixtures.ISSUER, true, 30);
		OAuthSessionManager first = new OAuthSessionManager(() -> config, discovery, pkceFlow, tokenClient, validator,
				store, scheduler, clock);
		try {
			pkceFlow.enqueueSuccess(TestFixtures.pkceResult(metadata, "access-1", "refresh-1", "id-1",
					clock.instant().plusSeconds(300), "openid profile email", "nonce-1"));
			first.login().get(5, TimeUnit.SECONDS);
		} finally {
			first.shutdown();
		}
		assertTrue(Files.exists(file));
		assertEquals("access-1", store.load().orElseThrow().accessToken());

		FakeTokenClient restoreTokenClient = new FakeTokenClient();
		restoreTokenClient.enqueueRefreshSuccess(TestFixtures.tokenResponse("access-2", "refresh-2", "id-2",
				clock.instant().plusSeconds(500), "openid profile email"));
		OAuthSessionManager restored = new OAuthSessionManager(() -> config, discovery, new FakePkceFlow(),
				restoreTokenClient, new FakeIdTokenValidator(), new EncryptedSessionStore(file, identity),
				new ManualScheduler(), clock);
		try {
			restored.start().get(5, TimeUnit.SECONDS);
			assertEquals(SessionState.AUTHENTICATED, restored.state());
			assertEquals("access-2", restored.currentSnapshot().orElseThrow().accessToken());
			assertEquals("refresh-2", restored.currentSnapshot().orElseThrow().refreshToken());
			assertEquals(TestFixtures.user(), restored.currentUser());
			assertEquals("refresh-2", store.load().orElseThrow().refreshToken());
		} finally {
			restored.shutdown();
		}
	}

	@Test
	void rememberSessionFalseDoesNotWriteAndRemovesExistingFileOnLoginAndLogout() throws Exception {
		TestClock clock = new TestClock(Instant.parse("2026-12-17T12:00:00Z"));
		DeviceIdentity identity = () -> "device|user|".concat(tempDir.toString()).getBytes(StandardCharsets.UTF_8);
		Path file = tempDir.resolve("secrets").resolve("oauth-session.enc");
		EncryptedSessionStore store = new EncryptedSessionStore(file, identity);
		FakeOidcDiscovery discovery = new FakeOidcDiscovery();
		var metadata = FakeOidcDiscovery.metadata(TestFixtures.ISSUER);
		discovery.setMetadata(metadata);
		FakePkceFlow pkceFlow = new FakePkceFlow();
		OAuthConfig config = TestFixtures.config(TestFixtures.ISSUER, false, 30);
		OAuthSessionManager manager = new OAuthSessionManager(() -> config, discovery, pkceFlow,
				new FakeTokenClient(), new FakeIdTokenValidator(), store, new ManualScheduler(), clock);
		try {
			store.save(TestFixtures.snapshot(clock.instant().plusSeconds(300)));
			assertTrue(Files.exists(file));

			pkceFlow.enqueueSuccess(TestFixtures.pkceResult(metadata, "access-1", "refresh-1", "id-1",
					clock.instant().plusSeconds(300), "openid profile email", "nonce-1"));
			manager.login().get(5, TimeUnit.SECONDS);

			assertFalse(Files.exists(file));
			assertEquals(SessionState.AUTHENTICATED, manager.state());

			store.save(TestFixtures.snapshot(clock.instant().plusSeconds(300)));
			assertTrue(Files.exists(file));
			manager.logout().get(5, TimeUnit.SECONDS);
			assertFalse(Files.exists(file));
		} finally {
			manager.shutdown();
		}
	}

	@Test
	void runtimeDefaultConstructorUsesEncryptedStoreAtAppHomeSecrets() throws Exception {
		Path appHome = tempDir.resolve("app-home");
		Path file = appHome.resolve("secrets").resolve("oauth-session.enc");
		SessionSnapshot snapshot = new SessionSnapshot("access-restored", "Bearer", Instant.now().plusSeconds(600),
				List.of("openid", "profile", "email"), null, null,
				new OAuthUser("sub-restored", "Usuário Restaurado", "restaurado@example.com"));
		new EncryptedSessionStore(file, DeviceIdentity.forAppHome(appHome)).save(snapshot);

		InMemorySettingsService settings = new InMemorySettingsService();
		settings.set(OAuthSettings.NAMESPACE, OAuthSettings.ISSUER_URL, TestFixtures.ISSUER);
		settings.set(OAuthSettings.NAMESPACE, OAuthSettings.CLIENT_ID, "nexusmod-app");
		settings.set(OAuthSettings.NAMESPACE, OAuthSettings.REMEMBER_SESSION, "true");
		StubPluginServices services = new StubPluginServices(settings, new FakeEventBus(),
				HostEnvironment.forAppHome(appHome));

		OAuthRuntime runtime = new OAuthRuntime(services);
		try {
			runtime.start();
			awaitCondition(() -> runtime.manager().state() == SessionState.AUTHENTICATED);
			assertEquals("access-restored", runtime.manager().currentSnapshot().orElseThrow().accessToken());
			assertEquals("sub-restored", runtime.manager().currentUser().subject());
			assertTrue(Files.exists(file));

			runtime.manager().logout().get(5, TimeUnit.SECONDS);
			assertFalse(Files.exists(file));
		} finally {
			runtime.shutdown();
		}
	}

	private static void awaitCondition(BooleanSupplier condition) throws InterruptedException {
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
		while (System.nanoTime() < deadline) {
			if (condition.getAsBoolean()) {
				return;
			}
			Thread.sleep(10);
		}
		assertTrue(condition.getAsBoolean(), "condição não atendida no prazo");
	}
}
