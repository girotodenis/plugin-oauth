package com.dsg.nexusmod.oauth.session;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.oauth.OAuthConfig;
import com.dsg.nexusmod.oauth.OAuthLoginMode;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.oidc.OidcMetadata;
import com.dsg.nexusmod.oauth.pkce.PkceResult;
import com.dsg.nexusmod.oauth.testing.FakeIdTokenValidator;
import com.dsg.nexusmod.oauth.testing.FakeOidcDiscovery;
import com.dsg.nexusmod.oauth.testing.FakePkceFlow;
import com.dsg.nexusmod.oauth.testing.FakeSessionPersistence;
import com.dsg.nexusmod.oauth.testing.FakeTokenClient;
import com.dsg.nexusmod.oauth.testing.ManualScheduler;
import com.dsg.nexusmod.oauth.testing.TestClock;
import com.dsg.nexusmod.oauth.testing.TestFixtures;

class OAuthSessionManagerTest {

	private TestClock clock;
	private FakeOidcDiscovery discovery;
	private FakePkceFlow pkceFlow;
	private FakeTokenClient tokenClient;
	private FakeIdTokenValidator validator;
	private FakeSessionPersistence persistence;
	private ManualScheduler scheduler;
	private AtomicReference<OAuthConfig> configRef;
	private OAuthSessionManager manager;
	private List<StateChange> changes;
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
		changes = new CopyOnWriteArrayList<>();
		manager.addStateListener(changes::add);
	}

	@AfterEach
	void tearDown() {
		manager.shutdown();
	}

	@Test
	void loginHappyPathNotifiesPersistsAndSchedulesProactiveRefresh() throws Exception {
		pkceFlow.enqueueSuccess(pkceResult("nonce-123", "access-1", "refresh-1", "id-1",
				clock.instant().plusSeconds(300)));

		SessionSnapshot snapshot = manager.login().get(5, TimeUnit.SECONDS);

		assertEquals(SessionState.AUTHENTICATED, manager.state());
		assertEquals(TestFixtures.user(), manager.currentUser());
		assertEquals("access-1", snapshot.accessToken());
		assertEquals("refresh-1", snapshot.refreshToken());
		assertEquals(List.of("openid", "profile", "email"), snapshot.scopes());
		assertEquals(List.of(SessionState.AUTHENTICATING, SessionState.AUTHENTICATED),
				changes.stream().map(StateChange::state).toList());
		assertEquals(TestFixtures.user(), changes.get(changes.size() - 1).user());
		assertEquals(1, validator.calls().size());
		assertEquals("nonce-123", validator.calls().get(0).expectedNonce());
		assertEquals(TestFixtures.ISSUER, validator.calls().get(0).expectedIssuer());
		assertEquals("nexusmod-app", validator.calls().get(0).expectedClientId());
		assertEquals(1, persistence.saveCalls());
		assertEquals("refresh-1", persistence.saved().get(0).refreshToken());
		assertEquals(0, tokenClient.refreshCallCount());
		ManualScheduler.ManualTask proactive = scheduler.lastActiveScheduled();
		assertNotNull(proactive);
		assertEquals(270_000, proactive.delayMillis());
	}

	@Test
	void passwordLoginUsesPasswordGrantAndAuthenticatesWithoutBrowser() throws Exception {
		configRef.set(new OAuthConfig(TestFixtures.ISSUER, "nexusmod-app", "segredo", OAuthLoginMode.PASSWORD,
				"openid profile email", "", 8765, 30, true, false));
		tokenClient.enqueuePasswordGrantSuccess(TestFixtures.tokenResponse("access-pw", "refresh-pw", "id-pw",
				clock.instant().plusSeconds(300), "openid profile email"));

		SessionSnapshot snapshot = manager.loginWithPassword("denis", "senha-teste").get(5, TimeUnit.SECONDS);

		assertEquals("access-pw", snapshot.accessToken());
		assertEquals("refresh-pw", snapshot.refreshToken());
		assertEquals(SessionState.AUTHENTICATED, manager.state());
		assertEquals(OAuthLoginMode.PASSWORD, manager.loginMode());
		assertEquals(1, tokenClient.passwordGrantCalls().size());
		var call = tokenClient.passwordGrantCalls().get(0);
		assertEquals("nexusmod-app", call.clientId());
		assertEquals("segredo", call.clientSecret());
		assertEquals("", call.scope());
		assertEquals("denis", call.username());
		assertEquals("senha-teste", call.password());
		assertEquals(0, pkceFlow.calls().size());
		assertEquals(1, validator.calls().size());
		assertNull(validator.calls().get(0).expectedNonce());
		assertEquals(1, persistence.saveCalls());
		assertNotNull(scheduler.lastActiveScheduled());
	}

	@Test
	void passwordLoginRejectsBlankCredentialsWithoutCallingProvider() {
		OAuthException error = joinFailure(manager.loginWithPassword(" ", "senha"));

		assertEquals("invalid_request", error.error());
		assertEquals(SessionState.ERROR, manager.state());
		assertTrue(tokenClient.passwordGrantCalls().isEmpty());
	}

	@Test
	void passwordLoginPropagatesInvalidGrant() {
		tokenClient.enqueuePasswordGrantFailure("invalid_grant", "Invalid user credentials");

		OAuthException error = joinFailure(manager.loginWithPassword("denis", "errada"));

		assertEquals("invalid_grant", error.error());
		assertEquals(SessionState.ERROR, manager.state());
		assertEquals("Invalid user credentials", changes.get(changes.size() - 1).lastError());
	}

	@Test
	void rememberSessionFalseClearsPersistenceOnLogin() throws Exception {
		configRef.set(TestFixtures.config(TestFixtures.ISSUER, false, 30));
		pkceFlow.enqueueSuccess(pkceResult("n", "access-1", "refresh-1", "id-1",
				clock.instant().plusSeconds(300)));

		SessionSnapshot snapshot = manager.login().get(5, TimeUnit.SECONDS);

		assertEquals("access-1", snapshot.accessToken());
		assertEquals(0, persistence.saveCalls());
		assertEquals(1, persistence.clearCalls());
		assertEquals(SessionState.AUTHENTICATED, manager.state());
	}

	@Test
	void concurrentLoginIsSingleFlight() throws Exception {
		CompletableFuture<PkceResult> flowFuture = new CompletableFuture<>();
		pkceFlow.enqueueFuture(flowFuture);

		CompletableFuture<SessionSnapshot> first = manager.login();
		CompletableFuture<SessionSnapshot> second = manager.login();

		assertSame(first, second);
		awaitCondition(() -> pkceFlow.calls().size() == 1);
		CompletableFuture<SessionSnapshot> third = manager.login();
		assertSame(first, third);
		assertEquals(1, pkceFlow.calls().size());
		assertEquals(1, changes.stream().filter(c -> c.state() == SessionState.AUTHENTICATING).count());

		flowFuture.complete(pkceResult("n", "access-1", "refresh-1", "id-1", clock.instant().plusSeconds(300)));
		SessionSnapshot snapshot = first.get(5, TimeUnit.SECONDS);
		assertSame(snapshot, second.get(5, TimeUnit.SECONDS));
		assertEquals(SessionState.AUTHENTICATED, manager.state());
	}

	@Test
	void accessTokenWithValidTokenDoesNotCallNetwork() throws Exception {
		loginWithValidToken(300);

		String token = manager.accessToken().get(5, TimeUnit.SECONDS);

		assertEquals("access-1", token);
		assertEquals(0, tokenClient.refreshCallCount());
	}

	@Test
	void accessTokenFailsWhenNoSession() {
		OAuthException error = joinFailure(manager.accessToken());
		assertEquals("not_authenticated", error.error());
	}

	@Test
	void accessTokenWithinSkewConcurrentCallsTriggerSingleRefresh() throws Exception {
		loginWithValidToken(300);
		clock.advanceSeconds(280);

		CountDownLatch refreshStarted = new CountDownLatch(1);
		CountDownLatch releaseRefresh = new CountDownLatch(1);
		tokenClient.setRefreshGate(refreshStarted, releaseRefresh);
		tokenClient.enqueueRefreshSuccess(TestFixtures.tokenResponse("access-2", "refresh-2", "id-2",
				clock.instant().plusSeconds(300), "openid profile email"));

		int callers = 8;
		ExecutorService pool = Executors.newFixedThreadPool(callers);
		try {
			CountDownLatch allReturned = new CountDownLatch(callers);
			List<Future<CompletableFuture<String>>> results = new ArrayList<>();
			for (int i = 0; i < callers; i++) {
				results.add(pool.submit(() -> {
					CompletableFuture<String> future = manager.accessToken();
					allReturned.countDown();
					return future;
				}));
			}
			assertTrue(allReturned.await(5, TimeUnit.SECONDS));
			assertTrue(refreshStarted.await(5, TimeUnit.SECONDS));
			assertEquals(1, tokenClient.refreshCallCount());
			releaseRefresh.countDown();
			for (Future<CompletableFuture<String>> result : results) {
				assertEquals("access-2", result.get(5, TimeUnit.SECONDS).get(5, TimeUnit.SECONDS));
			}
			assertEquals(1, tokenClient.refreshCallCount());
		} finally {
			pool.shutdownNow();
		}
	}

	@Test
	void proactiveRefreshRunsAtScheduledInstantAndReschedules() throws Exception {
		loginWithValidToken(300);
		ManualScheduler.ManualTask proactive = scheduler.lastActiveScheduled();
		assertNotNull(proactive);
		assertEquals(270_000, proactive.delayMillis());
		assertEquals(0, tokenClient.refreshCallCount());

		tokenClient.enqueueRefreshSuccess(TestFixtures.tokenResponse("access-2", "refresh-2", "id-2",
				clock.instant().plusSeconds(600), "openid profile email"));
		scheduler.fire(proactive);

		awaitCondition(() -> manager.currentSnapshot().map(s -> "access-2".equals(s.accessToken())).orElse(false));
		assertEquals(1, tokenClient.refreshCallCount());
		ManualScheduler.ManualTask next = scheduler.lastActiveScheduled();
		assertNotNull(next);
		assertEquals(570_000, next.delayMillis());
	}

	@Test
	void refreshRotationPersistsNewTokens() throws Exception {
		loginWithValidToken(300);
		tokenClient.enqueueRefreshSuccess(TestFixtures.tokenResponse("access-2", "refresh-2", "id-2",
				clock.instant().plusSeconds(450), "openid email"));

		SessionSnapshot refreshed = manager.forceRefresh().get(5, TimeUnit.SECONDS);

		assertEquals("access-2", refreshed.accessToken());
		assertEquals("refresh-2", refreshed.refreshToken());
		assertEquals("id-2", refreshed.idToken());
		assertEquals(List.of("openid", "email"), refreshed.scopes());
		assertEquals(2, persistence.saveCalls());
		assertEquals("refresh-2", persistence.saved().get(1).refreshToken());
		assertEquals(SessionState.AUTHENTICATED, manager.state());
		assertEquals(2, validator.calls().size());
		assertNull(validator.calls().get(1).expectedNonce());
		assertEquals("refresh-1", tokenClient.refreshCalls().get(0).refreshToken());
	}

	@Test
	void invalidGrantClearsSessionPersistenceAndNotifiesExpired() throws Exception {
		loginWithValidToken(300);
		tokenClient.enqueueRefreshFailure("invalid_grant", "Refresh token expirado");

		OAuthException error = joinFailure(manager.forceRefresh());

		assertEquals("invalid_grant", error.error());
		assertEquals(SessionState.EXPIRED, manager.state());
		assertNull(manager.currentUser());
		assertTrue(manager.currentSnapshot().isEmpty());
		assertTrue(persistence.clearCalls() >= 1);
		assertEquals(SessionState.EXPIRED, changes.get(changes.size() - 1).state());
		assertNull(changes.get(changes.size() - 1).user());
		assertNotNull(changes.get(changes.size() - 1).lastError());
	}

	@Test
	void transientFailureKeepsRefreshTokenAndSchedulesBackoffRetry() throws Exception {
		loginWithValidToken(300);
		tokenClient.enqueueRefreshFailure("network_error", "Falha de rede");

		OAuthException error = joinFailure(manager.forceRefresh());

		assertEquals("network_error", error.error());
		assertEquals(SessionState.AUTHENTICATED, manager.state());
		assertEquals("refresh-1", manager.currentSnapshot().orElseThrow().refreshToken());
		ManualScheduler.ManualTask retry = scheduler.lastActiveScheduled();
		assertNotNull(retry);
		assertEquals(1_000, retry.delayMillis());

		tokenClient.enqueueRefreshFailure("network_error", "Falha de rede 2");
		scheduler.fire(retry);
		awaitCondition(() -> tokenClient.refreshCallCount() == 2);
		awaitCondition(() -> scheduler.lastActiveScheduled() != null
				&& scheduler.lastActiveScheduled().delayMillis() == 2_000);
		assertEquals(SessionState.AUTHENTICATED, manager.state());

		clock.advanceSeconds(400);
		tokenClient.enqueueRefreshFailure("network_error", "Falha de rede 3");
		scheduler.fire(scheduler.lastActiveScheduled());
		awaitCondition(() -> manager.state() == SessionState.EXPIRED);
		assertEquals("refresh-1", manager.currentSnapshot().orElseThrow().refreshToken());
		awaitCondition(() -> scheduler.lastActiveScheduled() != null
				&& scheduler.lastActiveScheduled().delayMillis() == 4_000);
	}

	@Test
	void transientFailureRetrySuccessRestoresAuthenticatedAndResetsBackoff() throws Exception {
		loginWithValidToken(300);
		tokenClient.enqueueRefreshFailure("network_error", "Falha de rede");
		joinFailure(manager.forceRefresh());
		ManualScheduler.ManualTask retry = scheduler.lastActiveScheduled();
		assertEquals(1_000, retry.delayMillis());

		tokenClient.enqueueRefreshSuccess(TestFixtures.tokenResponse("access-2", "refresh-2", "id-2",
				clock.instant().plusSeconds(400), "openid profile email"));
		scheduler.fire(retry);
		awaitCondition(() -> manager.currentSnapshot().map(s -> "access-2".equals(s.accessToken())).orElse(false));

		assertEquals(SessionState.AUTHENTICATED, manager.state());
		assertEquals("refresh-2", manager.currentSnapshot().orElseThrow().refreshToken());
	}

	@Test
	void logoutClearsSessionNotifiesAndAttemptsRevocation() throws Exception {
		loginWithValidToken(300);
		CountDownLatch revoked = new CountDownLatch(1);
		tokenClient.setRevokeLatch(revoked);

		manager.logout().get(5, TimeUnit.SECONDS);

		assertEquals(SessionState.UNAUTHENTICATED, manager.state());
		assertNull(manager.currentUser());
		assertTrue(manager.currentSnapshot().isEmpty());
		assertTrue(persistence.clearCalls() >= 1);
		assertTrue(revoked.await(5, TimeUnit.SECONDS));
		assertEquals(1, tokenClient.revokeCalls().size());
		assertEquals("refresh-1", tokenClient.revokeCalls().get(0).token());
		assertEquals("refresh_token", tokenClient.revokeCalls().get(0).tokenTypeHint());
		assertEquals("nexusmod-app", tokenClient.revokeCalls().get(0).clientId());
		assertNotNull(tokenClient.revokeCalls().get(0).metadata().revocationEndpoint());
		assertEquals(SessionState.UNAUTHENTICATED, changes.get(changes.size() - 1).state());

		manager.logout().get(5, TimeUnit.SECONDS);
		assertEquals(1, tokenClient.revokeCalls().size());
	}

	@Test
	void cancellingLoginReturnsToUnauthenticated() throws Exception {
		CompletableFuture<PkceResult> flowFuture = new CompletableFuture<>();
		pkceFlow.enqueueFuture(flowFuture);

		CompletableFuture<SessionSnapshot> login = manager.login();
		assertEquals(SessionState.AUTHENTICATING, manager.state());
		awaitCondition(() -> pkceFlow.calls().size() == 1);

		assertTrue(login.cancel(true));

		assertTrue(login.isCancelled());
		awaitCondition(flowFuture::isCancelled);
		assertEquals(SessionState.UNAUTHENTICATED, manager.state());
		assertNull(manager.currentUser());
		assertEquals(SessionState.UNAUTHENTICATED, changes.get(changes.size() - 1).state());

		pkceFlow.enqueueSuccess(pkceResult("n", "access-2", "refresh-2", "id-2", clock.instant().plusSeconds(300)));
		SessionSnapshot after = manager.login().get(5, TimeUnit.SECONDS);
		assertEquals("access-2", after.accessToken());
	}

	@Test
	void loginWithMissingConfigFailsNotConfiguredAndNotifiesError() {
		configRef.set(new OAuthConfig("", "", "", com.dsg.nexusmod.oauth.OAuthLoginMode.BROWSER, "openid", "", 8765,
				30, true, false));

		OAuthException error = joinFailure(manager.login());

		assertEquals("not_configured", error.error());
		assertEquals(SessionState.ERROR, manager.state());
		assertEquals(SessionState.ERROR, changes.get(changes.size() - 1).state());
		assertNotNull(changes.get(changes.size() - 1).lastError());
	}

	@Test
	void startRestoresPersistedSessionWithRefreshOnWorkerThread() throws Exception {
		persistence.store(TestFixtures.snapshot(clock.instant().plusSeconds(300)));
		tokenClient.enqueueRefreshSuccess(TestFixtures.tokenResponse("access-2", "refresh-2", "id-2",
				clock.instant().plusSeconds(500), "openid profile email"));

		CompletableFuture<Void> start = manager.start();
		start.get(5, TimeUnit.SECONDS);

		assertEquals(1, persistence.loadCalls());
		assertNotNull(persistence.lastLoadThread());
		assertFalse(persistence.lastLoadThread() == Thread.currentThread());
		assertEquals(SessionState.AUTHENTICATED, manager.state());
		assertEquals("access-2", manager.currentSnapshot().orElseThrow().accessToken());
		assertEquals("refresh-2", persistence.saved().get(0).refreshToken());
		assertTrue(changes.stream().anyMatch(c -> c.state() == SessionState.AUTHENTICATING));
	}

	@Test
	void startWithoutPersistedSessionStaysUnauthenticated() throws Exception {
		manager.start().get(5, TimeUnit.SECONDS);

		assertEquals(1, persistence.loadCalls());
		assertEquals(SessionState.UNAUTHENTICATED, manager.state());
		assertTrue(changes.isEmpty());
	}

	@Test
	void startRestoreInvalidGrantEndsExpired() throws Exception {
		persistence.store(TestFixtures.snapshot(clock.instant().plusSeconds(300)));
		tokenClient.enqueueRefreshFailure("invalid_grant", "Sessão revogada");

		manager.start().get(5, TimeUnit.SECONDS);

		assertEquals(SessionState.EXPIRED, manager.state());
		assertTrue(manager.currentSnapshot().isEmpty());
		assertTrue(persistence.clearCalls() >= 1);
		assertEquals(SessionState.EXPIRED, changes.get(changes.size() - 1).state());
	}

	@Test
	void startRestoreTransientFailureMarksErrorAndSchedulesRetry() throws Exception {
		persistence.store(TestFixtures.snapshot(clock.instant().plusSeconds(300)));
		tokenClient.enqueueRefreshFailure("network_error", "Sem rede");

		manager.start().get(5, TimeUnit.SECONDS);

		assertEquals(SessionState.ERROR, manager.state());
		assertEquals("refresh-1", manager.currentSnapshot().orElseThrow().refreshToken());
		ManualScheduler.ManualTask retry = scheduler.lastActiveScheduled();
		assertNotNull(retry);
		assertEquals(1_000, retry.delayMillis());
		assertEquals(SessionState.ERROR, changes.get(changes.size() - 1).state());
	}

	@Test
	void startAsyncDoesNotBlockCallerEvenWhenPersistenceIsSlow() throws Exception {
		// O carregamento ocorre no executor; aqui apenas confirmamos que start()
		// retorna imediatamente e o trabalho roda fora da thread chamadora.
		CountDownLatch loadStarted = new CountDownLatch(1);
		AtomicReference<Thread> loadThread = new AtomicReference<>();
		SessionPersistence slow = new SessionPersistence() {
			@Override
			public java.util.Optional<SessionSnapshot> load() {
				loadThread.set(Thread.currentThread());
				loadStarted.countDown();
				return java.util.Optional.empty();
			}

			@Override
			public void save(SessionSnapshot snapshot) {
			}

			@Override
			public void clear() {
			}
		};
		OAuthSessionManager local = new OAuthSessionManager(configRef::get, discovery, pkceFlow, tokenClient, validator,
				slow, scheduler, clock);
		try {
			long startNanos = System.nanoTime();
			CompletableFuture<Void> future = local.start();
			long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
			assertTrue(elapsedMillis < 500);
			assertTrue(loadStarted.await(5, TimeUnit.SECONDS));
			future.get(5, TimeUnit.SECONDS);
			assertFalse(loadThread.get() == Thread.currentThread());
		} finally {
			local.shutdown();
		}
	}

	@Test
	void accessTokenWithoutRefreshTokenFailsWhenExpired() throws Exception {
		pkceFlow.enqueueSuccess(pkceResult("n", "access-1", null, "id-1", clock.instant().plusSeconds(300)));
		manager.login().get(5, TimeUnit.SECONDS);
		clock.advanceSeconds(280);

		OAuthException error = joinFailure(manager.accessToken());

		assertEquals("not_authenticated", error.error());
		assertEquals(0, tokenClient.refreshCallCount());
	}

	@Test
	void loginFailureNotifiesErrorState() {
		pkceFlow.enqueueFailure("invalid_grant", "Código inválido");

		OAuthException error = joinFailure(manager.login());

		assertEquals("invalid_grant", error.error());
		assertEquals(SessionState.ERROR, manager.state());
		StateChange last = changes.get(changes.size() - 1);
		assertEquals(SessionState.ERROR, last.state());
		assertEquals("Código inválido", last.lastError());
		assertInstanceOf(OAuthException.class, error);
	}

	private void loginWithValidToken(long expiresInSeconds) throws Exception {
		pkceFlow.enqueueSuccess(pkceResult("nonce-123", "access-1", "refresh-1", "id-1",
				clock.instant().plusSeconds(expiresInSeconds)));
		manager.login().get(5, TimeUnit.SECONDS);
	}

	private PkceResult pkceResult(String nonce, String accessToken, String refreshToken, String idToken,
			Instant expiresAt) {
		return TestFixtures.pkceResult(metadata, accessToken, refreshToken, idToken, expiresAt,
				"openid profile email", nonce);
	}

	private static OAuthException joinFailure(CompletableFuture<?> future) {
		try {
			future.get(5, TimeUnit.SECONDS);
			fail("Esperava falha do futuro");
			return null;
		} catch (ExecutionException e) {
			Throwable cause = e.getCause();
			if (cause instanceof OAuthException oauth) {
				return oauth;
			}
			throw new AssertionError("Causa inesperada: " + cause, cause);
		} catch (Exception e) {
			throw new AssertionError(e);
		}
	}

	private static void awaitCondition(BooleanSupplier condition) throws Exception {
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
		while (System.nanoTime() < deadline) {
			if (condition.getAsBoolean()) {
				return;
			}
			Thread.sleep(5);
		}
		fail("Condição não satisfeita no prazo");
	}
}
