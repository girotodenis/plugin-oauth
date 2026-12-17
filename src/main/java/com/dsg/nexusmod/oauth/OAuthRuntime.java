package com.dsg.nexusmod.oauth;

import java.net.http.HttpClient;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.dsg.nexusmod.events.EventBus;
import com.dsg.nexusmod.oauth.oidc.OidcDiscovery;
import com.dsg.nexusmod.oauth.pkce.DesktopBrowserLauncher;
import com.dsg.nexusmod.oauth.pkce.PkceFlow;
import com.dsg.nexusmod.oauth.rpc.OAuthRpcHandler;
import com.dsg.nexusmod.oauth.rpc.OAuthRpcJson;
import com.dsg.nexusmod.oauth.rpc.OAuthRpcProtocol;
import com.dsg.nexusmod.oauth.session.OAuthSessionManager;
import com.dsg.nexusmod.oauth.session.SessionPersistence;
import com.dsg.nexusmod.oauth.storage.DeviceIdentity;
import com.dsg.nexusmod.oauth.storage.EncryptedSessionStore;
import com.dsg.nexusmod.oauth.token.IdTokenValidator;
import com.dsg.nexusmod.oauth.token.TokenClient;
import com.dsg.nexusmod.osgi.PluginServices;
import com.dsg.nexusmod.rpc.PluginCapabilityChanged;
import com.dsg.nexusmod.rpc.PluginNotification;
import com.dsg.nexusmod.rpc.PluginRpcRequest;

/**
 * Runtime do plugin OAuth: monta o gerenciador de sessão, o handler RPC e as
 * notificações de mudança de estado sobre o {@link EventBus}.
 */
public final class OAuthRuntime {

	private static final Logger log = LoggerFactory.getLogger(OAuthRuntime.class);

	private final EventBus events;
	private final Supplier<OAuthConfig> configSupplier;
	private final OAuthSessionManager manager;
	private final ScheduledExecutorService executor;
	private final OAuthRpcHandler rpcHandler;
	private final AutoCloseable stateListener;
	private final AtomicBoolean started = new AtomicBoolean();
	private final AtomicBoolean shutdown = new AtomicBoolean();

	public OAuthRuntime(PluginServices services) {
		this(services, buildDefaults(services));
	}

	private OAuthRuntime(PluginServices services, Dependencies dependencies) {
		this(services, dependencies.configSupplier, dependencies.manager, dependencies.executor);
	}

	OAuthRuntime(PluginServices services, Supplier<OAuthConfig> configSupplier, OAuthSessionManager manager,
			ScheduledExecutorService executor) {
		Objects.requireNonNull(services, "services");
		this.events = Objects.requireNonNull(services.events(), "services.events()");
		this.configSupplier = Objects.requireNonNull(configSupplier, "configSupplier");
		this.manager = Objects.requireNonNull(manager, "manager");
		this.executor = Objects.requireNonNull(executor, "executor");
		this.rpcHandler = new OAuthRpcHandler(events, manager);
		this.stateListener = manager.addStateListener(change -> events
				.publish(new PluginNotification(OAuthRpcProtocol.NOTIFICATION_TOPIC,
						OAuthRpcJson.statePayload(change.state(), change.user()))));
	}

	public OAuthSessionManager manager() {
		return manager;
	}

	public Supplier<OAuthConfig> configSupplier() {
		return configSupplier;
	}

	/**
	 * Publica a disponibilidade da capability e inicia a restauração assíncrona
	 * da sessão. Idempotente.
	 */
	public void start() {
		if (shutdown.get() || !started.compareAndSet(false, true)) {
			return;
		}
		publishEvent(new PluginCapabilityChanged(OAuthRpcProtocol.CAPABILITY, OAuthRpcProtocol.PROVIDER_ID, true));
		manager.start();
	}

	public void handleRpc(PluginRpcRequest request) {
		if (shutdown.get()) {
			return;
		}
		rpcHandler.handle(request);
	}

	/**
	 * Publica indisponibilidade, remove o listener de notificações e encerra o
	 * manager e o executor. Idempotente.
	 */
	public void shutdown() {
		if (!shutdown.compareAndSet(false, true)) {
			return;
		}
		publishEvent(new PluginCapabilityChanged(OAuthRpcProtocol.CAPABILITY, OAuthRpcProtocol.PROVIDER_ID, false));
		try {
			stateListener.close();
		} catch (Exception e) {
			log.debug("Falha ao remover listener de estado OAuth: {}", e.getClass().getSimpleName());
		}
		manager.shutdown();
		executor.shutdownNow();
	}

	private void publishEvent(Object event) {
		try {
			events.publish(event);
		} catch (RuntimeException e) {
			log.warn("Falha ao publicar evento OAuth: {}", e.getClass().getSimpleName());
		}
	}

	private static Dependencies buildDefaults(PluginServices services) {
		Objects.requireNonNull(services, "services");
		Objects.requireNonNull(services.events(), "services.events()");
		Supplier<OAuthConfig> configSupplier = () -> OAuthConfig.read(services.settings());
		ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor(runnable -> {
			Thread thread = new Thread(runnable, "oauth-session");
			thread.setDaemon(true);
			return thread;
		});
		Clock clock = Clock.systemUTC();
		HttpClient httpClient = HttpClient.newBuilder()
				.connectTimeout(Duration.ofSeconds(5))
				.followRedirects(HttpClient.Redirect.NORMAL)
				.build();
		OidcDiscovery discovery = new OidcDiscovery(httpClient);
		TokenClient tokenClient = new TokenClient(httpClient, clock);
		PkceFlow pkceFlow = new PkceFlow(discovery, tokenClient, new DesktopBrowserLauncher());
		IdTokenValidator idTokenValidator = new IdTokenValidator(clock, IdTokenValidator.DEFAULT_CLOCK_SKEW);
		Path appHome = services.environment().getAppHome();
		Path sessionFile = appHome.resolve("secrets").resolve("oauth-session.enc");
		SessionPersistence persistence = new EncryptedSessionStore(sessionFile, DeviceIdentity.forAppHome(appHome),
				clock);
		OAuthSessionManager manager = new OAuthSessionManager(configSupplier, discovery, pkceFlow, tokenClient,
				idTokenValidator, persistence, executor, clock);
		return new Dependencies(configSupplier, manager, executor);
	}

	private record Dependencies(Supplier<OAuthConfig> configSupplier, OAuthSessionManager manager,
			ScheduledExecutorService executor) {
	}
}
