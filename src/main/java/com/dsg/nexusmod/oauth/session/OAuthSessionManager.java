package com.dsg.nexusmod.oauth.session;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.dsg.nexusmod.oauth.OAuthConfig;
import com.dsg.nexusmod.oauth.OAuthLoginMode;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.oidc.OidcDiscovery;
import com.dsg.nexusmod.oauth.oidc.OidcMetadata;
import com.dsg.nexusmod.oauth.pkce.PkceFlow;
import com.dsg.nexusmod.oauth.pkce.PkceResult;
import com.dsg.nexusmod.oauth.token.IdTokenValidator;
import com.dsg.nexusmod.oauth.token.TokenClient;
import com.dsg.nexusmod.oauth.token.TokenResponse;

/**
 * Gerencia o ciclo de vida da sessão OAuth: login PKCE, renovação
 * single-flight, renovação proativa, retry com backoff, logout e restauração
 * assíncrona da persistência.
 *
 * <p>Toda rede, disco e espera ocorre no executor informado; a thread
 * chamadora nunca é bloqueada. Tokens nunca são gravados em log.</p>
 */
public class OAuthSessionManager {

	private static final Logger log = LoggerFactory.getLogger(OAuthSessionManager.class);

	private static final long INITIAL_RETRY_DELAY_SECONDS = 1;
	private static final long MAX_RETRY_DELAY_SECONDS = 60;
	private static final Set<String> TERMINAL_REFRESH_ERRORS = Set.of("invalid_grant", "invalid_token",
			"unauthorized_client");

	private final Supplier<OAuthConfig> configSupplier;
	private final OidcDiscovery discovery;
	private final PkceFlow pkceFlow;
	private final TokenClient tokenClient;
	private final IdTokenValidator idTokenValidator;
	private final SessionPersistence persistence;
	private final ScheduledExecutorService executor;
	private final Clock clock;

	private final Object lock = new Object();
	private final Object persistenceLock = new Object();
	private final CopyOnWriteArrayList<Consumer<StateChange>> listeners = new CopyOnWriteArrayList<>();

	private volatile SessionView view = new SessionView(SessionState.UNAUTHENTICATED, null, null);
	private volatile OidcMetadata metadata;

	private CompletableFuture<Void> startFuture;
	private CompletableFuture<SessionSnapshot> loginFuture;
	private RefreshOperation refreshOperation;
	private ScheduledFuture<?> scheduledRefresh;
	private ScheduledFuture<?> scheduledRetry;
	private int retryAttempt;
	private boolean retryRestore;
	private long sessionEpoch;
	private boolean shutdown;

	public OAuthSessionManager(
			Supplier<OAuthConfig> configSupplier,
			OidcDiscovery discovery,
			PkceFlow pkceFlow,
			TokenClient tokenClient,
			IdTokenValidator idTokenValidator,
			SessionPersistence persistence,
			ScheduledExecutorService executor,
			Clock clock) {
		this.configSupplier = Objects.requireNonNull(configSupplier, "configSupplier");
		this.discovery = Objects.requireNonNull(discovery, "discovery");
		this.pkceFlow = Objects.requireNonNull(pkceFlow, "pkceFlow");
		this.tokenClient = Objects.requireNonNull(tokenClient, "tokenClient");
		this.idTokenValidator = Objects.requireNonNull(idTokenValidator, "idTokenValidator");
		this.persistence = Objects.requireNonNull(persistence, "persistence");
		this.executor = Objects.requireNonNull(executor, "executor");
		this.clock = Objects.requireNonNull(clock, "clock");
	}

	public SessionState state() {
		return view.state();
	}

	public OAuthUser currentUser() {
		SessionSnapshot snapshot = view.snapshot();
		return snapshot == null ? null : snapshot.user();
	}

	public String lastError() {
		return view.lastError();
	}

	public Optional<SessionSnapshot> currentSnapshot() {
		return Optional.ofNullable(view.snapshot());
	}

	public AutoCloseable addStateListener(Consumer<StateChange> listener) {
		Objects.requireNonNull(listener, "listener");
		listeners.add(listener);
		return () -> listeners.remove(listener);
	}

	/**
	 * Restaura a sessão persistida de forma assíncrona no executor.
	 */
	public CompletableFuture<Void> start() {
		CompletableFuture<Void> future;
		boolean shouldRun;
		synchronized (lock) {
			if (startFuture != null) {
				return startFuture;
			}
			future = new CompletableFuture<>();
			startFuture = future;
			shouldRun = !shutdown;
		}
		if (shouldRun) {
			submit(() -> restoreSession(future));
		} else {
			future.complete(null);
		}
		return future;
	}

	/**
	 * Modo de login configurado atualmente ({@code browser} ou {@code password}).
	 */
	public OAuthLoginMode loginMode() {
		try {
			OAuthConfig config = configSupplier.get();
			return config == null || config.loginMode() == null ? OAuthLoginMode.BROWSER : config.loginMode();
		} catch (RuntimeException e) {
			return OAuthLoginMode.BROWSER;
		}
	}

	/**
	 * Inicia o login Authorization Code + PKCE (navegador). Chamadas
	 * concorrentes compartilham o mesmo futuro (single-flight).
	 */
	public CompletableFuture<SessionSnapshot> login() {
		return startLogin(null);
	}

	/**
	 * Inicia o login com usuário e senha ({@code grant_type=password}), sem
	 * abrir navegador. As credenciais não são persistidas nem logadas.
	 */
	public CompletableFuture<SessionSnapshot> loginWithPassword(String username, String password) {
		if (!hasText(username) || password == null || password.isEmpty()) {
			OAuthException error = new OAuthException("invalid_request", "Usuário e senha são obrigatórios");
			StateChange change = updateViewAndGet(SessionState.ERROR, view.snapshot(), error.getMessage());
			notifyListeners(change);
			return CompletableFuture.failedFuture(error);
		}
		return startLogin(new PasswordCredentials(username, password));
	}

	private CompletableFuture<SessionSnapshot> startLogin(PasswordCredentials credentials) {
		synchronized (lock) {
			if (loginFuture != null && !loginFuture.isDone()) {
				return loginFuture;
			}
		}

		OAuthConfig config;
		try {
			config = requireConfig();
		} catch (OAuthException e) {
			StateChange change = updateViewAndGet(SessionState.ERROR, view.snapshot(), e.getMessage());
			notifyListeners(change);
			return CompletableFuture.failedFuture(e);
		}

		CompletableFuture<SessionSnapshot> future;
		StateChange change = null;
		long epoch;
		synchronized (lock) {
			if (loginFuture != null && !loginFuture.isDone()) {
				return loginFuture;
			}
			SessionSnapshot current = view.snapshot();
			if (view.state() == SessionState.AUTHENTICATED && current != null && isFresh(current, config)) {
				return CompletableFuture.completedFuture(current);
			}
			if (shutdown) {
				return CompletableFuture.failedFuture(new OAuthException("cancelled", "Plugin OAuth encerrado"));
			}
			epoch = ++sessionEpoch;
			cancelScheduledLocked();
			retryAttempt = 0;
			retryRestore = false;
			cancelRefreshOperationLocked();
			future = new CompletableFuture<>();
			loginFuture = future;
			change = applyViewLocked(SessionState.AUTHENTICATING, current, null);
		}
		notifyListeners(change);

		AtomicReference<CompletableFuture<PkceResult>> flowRef = new AtomicReference<>();
		CompletableFuture<SessionSnapshot> login = future;
		login.whenComplete((snapshot, error) -> {
			if (login.isCancelled()) {
				handleLoginCancelled(login, flowRef);
			}
		});
		long loginEpoch = epoch;
		if (credentials == null) {
			submit(() -> startPkce(login, config, loginEpoch, flowRef));
		} else {
			submit(() -> startPassword(login, config, loginEpoch, flowRef, credentials));
		}
		return login;
	}

	/**
	 * Retorna um access token válido, renovando de forma single-flight quando o
	 * token atual está dentro da margem configurada ou expirado.
	 */
	public CompletableFuture<String> accessToken() {
		OAuthConfig config;
		try {
			config = requireConfig();
		} catch (OAuthException e) {
			return CompletableFuture.failedFuture(e);
		}
		SessionSnapshot current = view.snapshot();
		if (current == null) {
			return CompletableFuture.failedFuture(
					new OAuthException("not_authenticated", "Nenhuma sessão OAuth ativa"));
		}
		Instant threshold = current.expiresAt().minusSeconds(config.refreshSkewSeconds());
		if (clock.instant().isBefore(threshold)) {
			return CompletableFuture.completedFuture(current.accessToken());
		}
		if (!current.hasRefreshToken()) {
			return CompletableFuture.failedFuture(
					new OAuthException("not_authenticated", "Sessão OAuth expirada e sem refresh token"));
		}
		return startOrJoinRefresh(false, config).thenApply(SessionSnapshot::accessToken);
	}

	/**
	 * Força uma renovação single-flight mesmo com o access token ainda válido.
	 */
	public CompletableFuture<SessionSnapshot> forceRefresh() {
		OAuthConfig config;
		try {
			config = requireConfig();
		} catch (OAuthException e) {
			StateChange change = updateViewAndGet(SessionState.ERROR, view.snapshot(), e.getMessage());
			notifyListeners(change);
			return CompletableFuture.failedFuture(e);
		}
		return startOrJoinRefresh(false, config);
	}

	/**
	 * Encerra a sessão local, limpa a persistência e tenta revogar o refresh
	 * token em background. Idempotente.
	 */
	public CompletableFuture<Void> logout() {
		SessionSnapshot old;
		OidcMetadata cachedMetadata;
		CompletableFuture<SessionSnapshot> loginToCancel;
		CompletableFuture<SessionSnapshot> refreshToCancel;
		StateChange change;
		synchronized (lock) {
			if (shutdown) {
				return CompletableFuture.completedFuture(null);
			}
			old = view.snapshot();
			cachedMetadata = metadata;
			metadata = null;
			sessionEpoch++;
			cancelScheduledLocked();
			retryAttempt = 0;
			retryRestore = false;
			loginToCancel = loginFuture;
			loginFuture = null;
			refreshToCancel = refreshOperation == null ? null : refreshOperation.future;
			refreshOperation = null;
			change = applyViewLocked(SessionState.UNAUTHENTICATED, null, null);
		}
		if (loginToCancel != null) {
			loginToCancel.cancel(true);
		}
		if (refreshToCancel != null) {
			refreshToCancel.cancel(true);
		}
		notifyListeners(change);

		final SessionSnapshot logoutSnapshot = old;
		final OidcMetadata logoutMetadata = cachedMetadata;

		CompletableFuture<Void> result = new CompletableFuture<>();
		submit(() -> {
			clearPersistenceSafe();
			result.complete(null);
			startRevocation(logoutSnapshot, logoutMetadata);
		});
		return result;
	}

	/**
	 * Cancela tarefas, encerra o executor e limpa segredos da memória, sem
	 * revogar tokens nem apagar a persistência.
	 */
	public void shutdown() {
		CompletableFuture<SessionSnapshot> loginToCancel;
		CompletableFuture<SessionSnapshot> refreshToCancel;
		CompletableFuture<Void> startToComplete;
		synchronized (lock) {
			if (shutdown) {
				return;
			}
			shutdown = true;
			sessionEpoch++;
			cancelScheduledLocked();
			loginToCancel = loginFuture;
			loginFuture = null;
			refreshToCancel = refreshOperation == null ? null : refreshOperation.future;
			refreshOperation = null;
			metadata = null;
			listeners.clear();
			startToComplete = startFuture;
			applyViewLocked(SessionState.UNAUTHENTICATED, null, null);
		}
		if (startToComplete != null && !startToComplete.isDone()) {
			startToComplete.complete(null);
		}
		if (loginToCancel != null) {
			loginToCancel.cancel(true);
		}
		if (refreshToCancel != null) {
			refreshToCancel.cancel(true);
		}
		executor.shutdownNow();
	}

	private void restoreSession(CompletableFuture<Void> startResult) {
		Optional<SessionSnapshot> loaded;
		try {
			loaded = persistence.load();
		} catch (RuntimeException e) {
			log.warn("Falha ao carregar sessão OAuth persistida: {}", e.getClass().getSimpleName());
			loaded = Optional.empty();
		}
		if (loaded == null || loaded.isEmpty()) {
			startResult.complete(null);
			return;
		}
		SessionSnapshot restored = loaded.get();
		OAuthConfig config;
		try {
			config = requireConfig();
		} catch (OAuthException e) {
			StateChange change = updateViewAndGet(SessionState.ERROR, restored, e.getMessage());
			notifyListeners(change);
			startResult.complete(null);
			return;
		}

		if (!restored.hasRefreshToken()) {
			if (restored.expiresAt().isAfter(clock.instant())) {
				StateChange change;
				synchronized (lock) {
					if (shutdown) {
						startResult.complete(null);
						return;
					}
					cancelScheduledLocked();
					scheduledRefresh = scheduleProactiveLocked(restored, config);
					change = applyViewLocked(SessionState.AUTHENTICATED, restored, null);
				}
				notifyListeners(change);
			} else {
				clearPersistenceSafe();
				StateChange change = updateViewAndGet(SessionState.EXPIRED, null, "Sessão expirada");
				notifyListeners(change);
			}
			startResult.complete(null);
			return;
		}

		StateChange change;
		CompletableFuture<SessionSnapshot> refresh;
		synchronized (lock) {
			if (shutdown) {
				startResult.complete(null);
				return;
			}
			sessionEpoch++;
			change = applyViewLocked(SessionState.AUTHENTICATING, restored, null);
			refresh = startOrJoinRefreshLocked(true, config);
		}
		notifyListeners(change);
		if (refresh == null) {
			startResult.complete(null);
			return;
		}
		refresh.whenComplete((snapshot, error) -> startResult.complete(null));
	}

	private void startPkce(CompletableFuture<SessionSnapshot> login, OAuthConfig config, long epoch,
			AtomicReference<CompletableFuture<PkceResult>> flowRef) {
		if (!isLoginActive(login, epoch)) {
			return;
		}
		CompletableFuture<PkceResult> flow;
		try {
			flow = pkceFlow.login(config);
		} catch (RuntimeException e) {
			submit(() -> handleLoginFailure(login, epoch, e));
			return;
		}
		if (flow == null) {
			submit(() -> handleLoginFailure(login, epoch,
					new OAuthException("internal_error", "Fluxo PKCE não retornou futuro")));
			return;
		}
		flowRef.set(flow);
		if (login.isDone()) {
			flow.cancel(true);
			return;
		}
		flow.whenComplete((result, error) -> submit(() -> {
			if (!isLoginActive(login, epoch)) {
				if (login.isCancelled()) {
					flow.cancel(true);
				}
				return;
			}
			if (error != null) {
				handleLoginFailure(login, epoch, error);
				return;
			}
			handleLoginSuccess(login, config, epoch, result, null);
		}));
	}

	private void startPassword(CompletableFuture<SessionSnapshot> login, OAuthConfig config, long epoch,
			AtomicReference<CompletableFuture<PkceResult>> flowRef, PasswordCredentials credentials) {
		if (!isLoginActive(login, epoch)) {
			return;
		}
		CompletableFuture<OidcMetadata> discoveryFuture;
		try {
			discoveryFuture = discovery.discover(config.issuerUrl());
		} catch (RuntimeException e) {
			submit(() -> handleLoginFailure(login, epoch, e));
			return;
		}
		if (discoveryFuture == null) {
			submit(() -> handleLoginFailure(login, epoch,
					new OAuthException("network_error", "Discovery OIDC não retornou futuro")));
			return;
		}
		CompletableFuture<PkceResult> flow = discoveryFuture.thenApplyAsync(discovered -> {
			TokenResponse tokens = tokenClient.passwordGrant(discovered, config.clientId(), config.clientSecret(),
					config.passwordScopes(), credentials.username(), credentials.password());
			return new PkceResult(tokens, null, discovered);
		}, executor);
		flowRef.set(flow);
		if (login.isDone()) {
			flow.cancel(true);
			return;
		}
		flow.whenComplete((result, error) -> submit(() -> {
			if (!isLoginActive(login, epoch)) {
				return;
			}
			if (error != null) {
				handleLoginFailure(login, epoch, error);
				return;
			}
			handleLoginSuccess(login, config, epoch, result, credentials.username());
		}));
	}

	private void handleLoginCancelled(CompletableFuture<SessionSnapshot> login,
			AtomicReference<CompletableFuture<PkceResult>> flowRef) {
		CompletableFuture<PkceResult> flow = flowRef.get();
		if (flow != null) {
			flow.cancel(true);
		}
		StateChange change;
		synchronized (lock) {
			if (loginFuture == login) {
				loginFuture = null;
			}
			sessionEpoch++;
			change = applyViewLocked(SessionState.UNAUTHENTICATED, null, null);
		}
		notifyListeners(change);
	}

	private void handleLoginSuccess(CompletableFuture<SessionSnapshot> login, OAuthConfig config, long epoch,
			PkceResult result, String usernameFallback) {
		if (result == null || result.tokens() == null) {
			handleLoginFailure(login, epoch, new OAuthException("internal_error", "Resposta de login vazia"));
			return;
		}
		TokenResponse tokens = result.tokens();
		OAuthUser user;
		try {
			user = resolveLoginUser(config, result, usernameFallback);
		} catch (RuntimeException e) {
			handleLoginFailure(login, epoch, e);
			return;
		}
		List<String> scopes = parseScopes(tokens.scope());
		if (scopes.isEmpty()) {
			scopes = parseScopes(config.scopes());
		}
		String refreshToken = hasText(tokens.refreshToken()) ? tokens.refreshToken() : null;
		String idToken = hasText(tokens.idToken()) ? tokens.idToken() : null;
		SessionSnapshot snapshot = new SessionSnapshot(tokens.accessToken(), tokens.tokenType(), tokens.expiresAt(),
				scopes, refreshToken, idToken, user);

		if (!persistIfCurrent(snapshot, config, epoch)) {
			login.completeExceptionally(new OAuthException("cancelled", "Login invalidado por mudança de sessão"));
			return;
		}

		StateChange change = null;
		synchronized (lock) {
			if (!isLoginActiveLocked(login, epoch)) {
				return;
			}
			metadata = result.metadata();
			retryAttempt = 0;
			retryRestore = false;
			cancelScheduledLocked();
			scheduledRefresh = scheduleProactiveLocked(snapshot, config);
			loginFuture = null;
			change = applyViewLocked(SessionState.AUTHENTICATED, snapshot, null);
		}
		notifyListeners(change);
		login.complete(snapshot);
	}

	private OAuthUser resolveLoginUser(OAuthConfig config, PkceResult result, String usernameFallback) {
		TokenResponse tokens = result.tokens();
		if (hasText(tokens.idToken())) {
			return idTokenValidator.validate(tokens.idToken(), config.issuerUrl(), config.clientId(), result.nonce());
		}
		if (usernameFallback != null) {
			OidcMetadata discovered = result.metadata();
			if (discovered != null && discovered.userInfoEndpoint() != null) {
				try {
					return tokenClient.fetchUserInfo(discovered, tokens.accessToken());
				} catch (RuntimeException e) {
					log.debug("Falha ao consultar userinfo após login por senha: {}", e.getClass().getSimpleName());
				}
			}
			return new OAuthUser(usernameFallback, usernameFallback, null);
		}
		throw new OAuthException("invalid_grant", "id_token ausente");
	}

	private void handleLoginFailure(CompletableFuture<SessionSnapshot> login, long epoch, Throwable rawError) {
		Throwable cause = unwrap(rawError);
		if (!isLoginActive(login, epoch)) {
			return;
		}
		boolean cancelled = cause instanceof CancellationException;
		OAuthException error;
		if (cancelled) {
			error = new OAuthException("cancelled", "Login cancelado", cause);
		} else if (cause instanceof OAuthException oauth) {
			error = oauth;
		} else {
			String message = friendlyMessage(cause, "Falha ao autenticar");
			error = new OAuthException("internal_error", message, cause);
		}

		StateChange change;
		synchronized (lock) {
			if (!isLoginActiveLocked(login, epoch)) {
				return;
			}
			if (loginFuture == login) {
				loginFuture = null;
			}
			if (cancelled) {
				sessionEpoch++;
				change = applyViewLocked(SessionState.UNAUTHENTICATED, null, null);
			} else {
				change = applyViewLocked(SessionState.ERROR, view.snapshot(), friendlyLoginError(error));
			}
		}
		notifyListeners(change);
		login.completeExceptionally(error);
	}

	private CompletableFuture<SessionSnapshot> startOrJoinRefresh(boolean restore, OAuthConfig config) {
		synchronized (lock) {
			return startOrJoinRefreshLocked(restore, config);
		}
	}

	private CompletableFuture<SessionSnapshot> startOrJoinRefreshLocked(boolean restore, OAuthConfig config) {
		if (shutdown) {
			return CompletableFuture.failedFuture(new OAuthException("cancelled", "Plugin OAuth encerrado"));
		}
		if (refreshOperation != null && !refreshOperation.future.isDone()) {
			return refreshOperation.future;
		}
		SessionSnapshot baseline = view.snapshot();
		if (baseline == null) {
			return CompletableFuture.failedFuture(
					new OAuthException("not_authenticated", "Nenhuma sessão OAuth ativa"));
		}
		if (!baseline.hasRefreshToken()) {
			return CompletableFuture.failedFuture(
					new OAuthException("not_authenticated", "Sessão OAuth sem refresh token"));
		}
		RefreshOperation operation = new RefreshOperation(restore, sessionEpoch, baseline);
		refreshOperation = operation;
		submit(() -> runRefresh(operation, config));
		return operation.future;
	}

	private void runRefresh(RefreshOperation operation, OAuthConfig config) {
		if (abandonIfStale(operation)) {
			return;
		}
		CompletableFuture<OidcMetadata> discoveryFuture;
		try {
			discoveryFuture = discovery.discover(config.issuerUrl());
		} catch (RuntimeException e) {
			handleRefreshFailure(operation, config, e);
			return;
		}
		if (discoveryFuture == null) {
			handleRefreshFailure(operation, config,
					new OAuthException("network_error", "Discovery OIDC não retornou futuro"));
			return;
		}
		discoveryFuture.whenComplete((discovered, discoveryError) -> submit(() -> {
			if (abandonIfStale(operation)) {
				return;
			}
			if (discoveryError != null) {
				handleRefreshFailure(operation, config, discoveryError);
				return;
			}
			try {
				TokenResponse tokens = tokenClient.refresh(discovered, config.clientId(), config.clientSecret(),
						operation.baseline.refreshToken());
				handleRefreshSuccess(operation, config, discovered, tokens);
			} catch (RuntimeException e) {
				handleRefreshFailure(operation, config, e);
			}
		}));
	}

	private void handleRefreshSuccess(RefreshOperation operation, OAuthConfig config, OidcMetadata discovered,
			TokenResponse tokens) {
		if (tokens == null) {
			handleRefreshFailure(operation, config,
					new OAuthException("internal_error", "Resposta de token vazia"));
			return;
		}
		if (abandonIfStale(operation)) {
			return;
		}
		SessionSnapshot baseline = operation.baseline;
		String newIdToken = hasText(tokens.idToken()) ? tokens.idToken() : baseline.idToken();
		OAuthUser user = baseline.user();
		if (hasText(tokens.idToken())) {
			try {
				user = idTokenValidator.validate(tokens.idToken(), config.issuerUrl(), config.clientId(), null);
			} catch (RuntimeException e) {
				handleRefreshFailure(operation, config, e);
				return;
			}
		}
		String refreshToken = hasText(tokens.refreshToken()) ? tokens.refreshToken() : baseline.refreshToken();
		List<String> scopes = parseScopes(tokens.scope());
		if (scopes.isEmpty()) {
			scopes = baseline.scopes();
		}
		SessionSnapshot updated = new SessionSnapshot(tokens.accessToken(), tokens.tokenType(), tokens.expiresAt(),
				scopes, refreshToken, newIdToken, user);

		if (!persistIfCurrent(updated, config, operation.epoch)) {
			abandonIfStale(operation);
			return;
		}
		if (abandonIfStale(operation)) {
			return;
		}

		StateChange change;
		synchronized (lock) {
			if (shutdown || operation.epoch != sessionEpoch || operation.future.isDone()) {
				return;
			}
			metadata = discovered;
			retryAttempt = 0;
			retryRestore = false;
			if (scheduledRetry != null) {
				scheduledRetry.cancel(false);
				scheduledRetry = null;
			}
			scheduledRefresh = scheduleProactiveLocked(updated, config);
			if (refreshOperation == operation) {
				refreshOperation = null;
			}
			change = applyViewLocked(SessionState.AUTHENTICATED, updated, null);
		}
		notifyListeners(change);
		operation.future.complete(updated);
	}

	private void handleRefreshFailure(RefreshOperation operation, OAuthConfig config, Throwable rawError) {
		if (abandonIfStale(operation)) {
			return;
		}
		OAuthException error = asRefreshError(rawError);
		if (isTerminalRefreshError(error)) {
			StateChange change;
			synchronized (lock) {
				if (shutdown || operation.epoch != sessionEpoch || operation.future.isDone()) {
					return;
				}
				sessionEpoch++;
				cancelScheduledLocked();
				retryAttempt = 0;
				retryRestore = false;
				if (refreshOperation == operation) {
					refreshOperation = null;
				}
				metadata = null;
				change = applyViewLocked(SessionState.EXPIRED, null, friendlyRefreshError(error));
			}
			clearPersistenceSafe();
			notifyListeners(change);
			OAuthException normalized = new OAuthException("invalid_grant", friendlyRefreshError(error),
					error.status(), error);
			operation.future.completeExceptionally(normalized);
			return;
		}

		String message = friendlyRefreshError(error);
		StateChange change;
		synchronized (lock) {
			if (shutdown || operation.epoch != sessionEpoch || operation.future.isDone()) {
				return;
			}
			SessionSnapshot snapshot = view.snapshot() == null ? operation.baseline : view.snapshot();
			if (operation.restore) {
				change = applyViewLocked(SessionState.ERROR, snapshot, message);
			} else {
				boolean accessTokenValid = snapshot != null && snapshot.expiresAt().isAfter(clock.instant());
				SessionState nextState = accessTokenValid ? SessionState.AUTHENTICATED : SessionState.EXPIRED;
				change = applyViewLocked(nextState, snapshot, message);
			}
			if (refreshOperation == operation) {
				refreshOperation = null;
			}
			if (scheduledRefresh != null) {
				scheduledRefresh.cancel(false);
				scheduledRefresh = null;
			}
			retryRestore = operation.restore;
			retryAttempt++;
			restartRetryTimerLocked();
		}
		notifyListeners(change);
		operation.future.completeExceptionally(new OAuthException("network_error", message, error.status(), error));
	}

	private void restartRetryTimerLocked() {
		if (scheduledRetry != null) {
			scheduledRetry.cancel(false);
			scheduledRetry = null;
		}
		long delaySeconds = retryDelaySeconds(retryAttempt);
		boolean restore = retryRestore;
		try {
			scheduledRetry = executor.schedule(() -> triggerScheduledRefresh(restore), delaySeconds, TimeUnit.SECONDS);
		} catch (RejectedExecutionException e) {
			log.debug("Agendamento de retry OAuth rejeitado");
		}
	}

	private void triggerScheduledRefresh(boolean restore) {
		if (isShutdown()) {
			return;
		}
		OAuthConfig config;
		try {
			config = requireConfig();
		} catch (OAuthException e) {
			StateChange change = updateViewAndGet(SessionState.ERROR, view.snapshot(), e.getMessage());
			notifyListeners(change);
			return;
		}
		startOrJoinRefresh(restore, config).exceptionally(error -> null);
	}

	private ScheduledFuture<?> scheduleProactiveLocked(SessionSnapshot snapshot, OAuthConfig config) {
		if (scheduledRefresh != null) {
			scheduledRefresh.cancel(false);
			scheduledRefresh = null;
		}
		Instant target = snapshot.expiresAt().minusSeconds(config.refreshSkewSeconds());
		long delayMillis = Math.max(0, Duration.between(clock.instant(), target).toMillis());
		try {
			return executor.schedule(() -> triggerScheduledRefresh(false), delayMillis, TimeUnit.MILLISECONDS);
		} catch (RejectedExecutionException e) {
			log.debug("Agendamento de refresh proativo rejeitado");
			return null;
		}
	}

	private void cancelScheduledLocked() {
		if (scheduledRefresh != null) {
			scheduledRefresh.cancel(false);
			scheduledRefresh = null;
		}
		if (scheduledRetry != null) {
			scheduledRetry.cancel(false);
			scheduledRetry = null;
		}
	}

	private void cancelRefreshOperationLocked() {
		if (refreshOperation != null) {
			CompletableFuture<SessionSnapshot> future = refreshOperation.future;
			refreshOperation = null;
			future.cancel(true);
		}
	}

	private boolean abandonIfStale(RefreshOperation operation) {
		boolean cancel = false;
		synchronized (lock) {
			if (operation.future.isDone()) {
				return true;
			}
			if (shutdown || operation.epoch != sessionEpoch) {
				cancel = true;
			}
		}
		if (cancel) {
			operation.future.completeExceptionally(
					new OAuthException("cancelled", "Operação OAuth invalidada por mudança de sessão"));
			return true;
		}
		return false;
	}

	private boolean isLoginActive(CompletableFuture<SessionSnapshot> login, long epoch) {
		synchronized (lock) {
			return isLoginActiveLocked(login, epoch);
		}
	}

	private boolean isLoginActiveLocked(CompletableFuture<SessionSnapshot> login, long epoch) {
		return !shutdown && loginFuture == login && !login.isDone() && epoch == sessionEpoch;
	}

	private boolean isShutdown() {
		synchronized (lock) {
			return shutdown;
		}
	}

	private boolean persistIfCurrent(SessionSnapshot snapshot, OAuthConfig config, long epoch) {
		synchronized (persistenceLock) {
			synchronized (lock) {
				if (shutdown || epoch != sessionEpoch) {
					return false;
				}
			}
			try {
				if (config.rememberSession()) {
					persistence.save(snapshot);
				} else {
					persistence.clear();
				}
			} catch (RuntimeException e) {
				log.warn("Falha ao persistir sessão OAuth: {}", e.getClass().getSimpleName());
			}
			return true;
		}
	}

	private void clearPersistenceSafe() {
		synchronized (persistenceLock) {
			try {
				persistence.clear();
			} catch (RuntimeException e) {
				log.warn("Falha ao limpar sessão OAuth persistida: {}", e.getClass().getSimpleName());
			}
		}
	}

	private void startRevocation(SessionSnapshot snapshot, OidcMetadata cachedMetadata) {
		if (snapshot == null || !snapshot.hasRefreshToken() || cachedMetadata == null
				|| cachedMetadata.revocationEndpoint() == null) {
			return;
		}
		Thread.ofVirtual().name("oauth-token-revoke").start(() -> {
			try {
				OAuthConfig config = requireConfig();
				tokenClient.revoke(cachedMetadata, config.clientId(), config.clientSecret(),
						snapshot.refreshToken(), "refresh_token");
			} catch (RuntimeException e) {
				log.debug("Falha best-effort ao revogar refresh token: {}", e.getClass().getSimpleName());
			}
		});
	}

	private OAuthConfig requireConfig() {
		OAuthConfig config;
		try {
			config = configSupplier.get();
		} catch (RuntimeException e) {
			throw new OAuthException("not_configured",
					"Configuração OAuth inválida: " + friendlyMessage(e, "erro ao ler configurações"));
		}
		if (config == null || !config.isConfigured()) {
			throw new OAuthException("not_configured",
					"OAuth não configurado: informe issuerUrl e clientId nas configurações");
		}
		try {
			config.validate();
		} catch (IllegalArgumentException e) {
			throw new OAuthException("not_configured", "Configuração OAuth inválida: " + e.getMessage());
		}
		return config;
	}

	private boolean isFresh(SessionSnapshot snapshot, OAuthConfig config) {
		Instant threshold = snapshot.expiresAt().minusSeconds(config.refreshSkewSeconds());
		return clock.instant().isBefore(threshold);
	}

	private StateChange updateViewAndGet(SessionState newState, SessionSnapshot newSnapshot, String lastError) {
		synchronized (lock) {
			return applyViewLocked(newState, newSnapshot, lastError);
		}
	}

	private StateChange applyViewLocked(SessionState newState, SessionSnapshot newSnapshot, String newLastError) {
		SessionView previous = view;
		OAuthUser previousUser = previous.snapshot() == null ? null : previous.snapshot().user();
		OAuthUser nextUser = newSnapshot == null ? null : newSnapshot.user();
		boolean changed = previous.state() != newState || !Objects.equals(previousUser, nextUser);
		view = new SessionView(newState, newSnapshot, newLastError);
		if (!changed) {
			return null;
		}
		return new StateChange(newState, nextUser, newLastError);
	}

	private void notifyListeners(StateChange change) {
		if (change == null) {
			return;
		}
		for (Consumer<StateChange> listener : listeners) {
			try {
				listener.accept(change);
			} catch (RuntimeException e) {
				log.warn("Listener de estado OAuth falhou: {}", e.getClass().getSimpleName());
			}
		}
	}

	private void submit(Runnable task) {
		try {
			executor.execute(task);
		} catch (RejectedExecutionException e) {
			log.debug("Tarefa OAuth rejeitada após encerramento do executor");
		}
	}

	private static long retryDelaySeconds(int attempt) {
		if (attempt <= 1) {
			return INITIAL_RETRY_DELAY_SECONDS;
		}
		long shift = Math.min(attempt - 1, 6);
		long value = 1L << shift;
		return Math.min(value, MAX_RETRY_DELAY_SECONDS);
	}

	private static boolean isTerminalRefreshError(OAuthException error) {
		return error != null && TERMINAL_REFRESH_ERRORS.contains(error.error());
	}

	private static OAuthException asRefreshError(Throwable rawError) {
		Throwable cause = unwrap(rawError);
		if (cause instanceof OAuthException oauth) {
			return oauth;
		}
		return new OAuthException("network_error", friendlyMessage(cause, "Falha de rede ao renovar token"), null,
				cause);
	}

	private static String friendlyLoginError(OAuthException error) {
		if (error.getMessage() != null && !error.getMessage().isBlank()) {
			return error.getMessage();
		}
		return switch (error.error()) {
			case "not_configured" -> "OAuth não configurado";
			case "cancelled" -> "Login cancelado";
			case "network_error" -> "Falha de rede ao autenticar";
			case "invalid_grant" -> "Sessão inválida";
			default -> "Falha ao autenticar";
		};
	}

	private static String friendlyRefreshError(OAuthException error) {
		if (error.getMessage() != null && !error.getMessage().isBlank()) {
			return error.getMessage();
		}
		return "Falha ao renovar a sessão OAuth";
	}

	private static String friendlyMessage(Throwable error, String fallback) {
		if (error == null) {
			return fallback;
		}
		String message = error.getMessage();
		return message == null || message.isBlank() ? fallback : message;
	}

	private static Throwable unwrap(Throwable error) {
		Throwable cause = error;
		while ((cause instanceof CompletionException || cause instanceof ExecutionException)
				&& cause.getCause() != null) {
			cause = cause.getCause();
		}
		return cause;
	}

	private static boolean hasText(String value) {
		return value != null && !value.isBlank();
	}

	private static List<String> parseScopes(String raw) {
		if (!hasText(raw)) {
			return List.of();
		}
		return Arrays.stream(raw.trim().split("\\s+")).filter(value -> !value.isBlank()).distinct().toList();
	}

	private record SessionView(SessionState state, SessionSnapshot snapshot, String lastError) {
	}

	private record PasswordCredentials(String username, String password) {
	}

	private static final class RefreshOperation {

		private final boolean restore;
		private final long epoch;
		private final SessionSnapshot baseline;
		private final CompletableFuture<SessionSnapshot> future = new CompletableFuture<>();

		private RefreshOperation(boolean restore, long epoch, SessionSnapshot baseline) {
			this.restore = restore;
			this.epoch = epoch;
			this.baseline = baseline;
		}
	}
}
