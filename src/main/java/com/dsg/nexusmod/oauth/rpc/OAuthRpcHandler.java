package com.dsg.nexusmod.oauth.rpc;

import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.function.Function;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.dsg.nexusmod.events.EventBus;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.session.OAuthSessionManager;
import com.dsg.nexusmod.oauth.session.SessionSnapshot;
import com.dsg.nexusmod.rpc.PluginRpcRequest;
import com.dsg.nexusmod.rpc.PluginRpcResponse;

/**
 * Traduz {@link com.dsg.nexusmod.rpc.PluginRpcRequest} do capability
 * {@code oauth.session} para operações do {@link OAuthSessionManager} e
 * publica {@link com.dsg.nexusmod.rpc.PluginRpcResponse} no {@link EventBus}.
 *
 * <p>{@link #handle} nunca bloqueia a thread chamadora para ações assíncronas;
 * as respostas são publicadas na thread de conclusão. Como o {@link EventBus}
 * do host entrega eventos de forma síncrona, handlers de consumidores não
 * devem bloquear.</p>
 */
public class OAuthRpcHandler {

	private static final Logger log = LoggerFactory.getLogger(OAuthRpcHandler.class);
	private static final Set<String> MAPPED_ERRORS = Set.of(
			OAuthRpcProtocol.ERROR_NOT_CONFIGURED,
			OAuthRpcProtocol.ERROR_NOT_AUTHENTICATED,
			OAuthRpcProtocol.ERROR_INVALID_GRANT,
			OAuthRpcProtocol.ERROR_CANCELLED,
			OAuthRpcProtocol.ERROR_NETWORK,
			OAuthRpcProtocol.ERROR_INVALID_REQUEST,
			OAuthRpcProtocol.ERROR_INTERNAL);

	private final EventBus events;
	private final OAuthSessionManager manager;

	public OAuthRpcHandler(EventBus events, OAuthSessionManager manager) {
		this.events = events;
		this.manager = manager;
	}

	public void handle(PluginRpcRequest request) {
		if (request == null || !OAuthRpcProtocol.CAPABILITY.equals(request.capability())) {
			return;
		}
		try {
			OAuthRpcJson.validateProviderId(request.payload());
		} catch (OAuthException e) {
			publish(PluginRpcResponse.failure(request, OAuthRpcProtocol.ERROR_INVALID_REQUEST,
					friendlyMessage(e)));
			return;
		}

		String action = request.action();
		switch (action) {
			case OAuthRpcProtocol.ACTION_STATE -> publish(PluginRpcResponse.success(request,
					OAuthRpcJson.statePayload(manager.state(), manager.currentUser())));
			case OAuthRpcProtocol.ACTION_LOGIN -> completeAsync(request, manager.login(),
					snapshot -> OAuthRpcJson.statePayload(manager.state(), manager.currentUser()));
			case OAuthRpcProtocol.ACTION_LOGIN_PASSWORD -> handleLoginPassword(request);
			case OAuthRpcProtocol.ACTION_LOGOUT -> completeAsync(request, manager.logout(),
					ignored -> OAuthRpcJson.statePayload(manager.state(), manager.currentUser()));
			case OAuthRpcProtocol.ACTION_ACCESS_TOKEN -> completeAsync(request, manager.accessToken(),
					ignored -> tokenPayloadFromCurrent());
			case OAuthRpcProtocol.ACTION_FORCE_REFRESH -> completeAsync(request, manager.forceRefresh(),
					OAuthRpcJson::tokenPayload);
			default -> publish(PluginRpcResponse.failure(request,
					OAuthRpcProtocol.ERROR_UNSUPPORTED_ACTION,
					"Ação não suportada: " + action));
		}
	}

	private void handleLoginPassword(PluginRpcRequest request) {
		JsonObject payload = request.payload();
		String username;
		String password;
		try {
			username = payload == null ? null : payload.getString("username").orElse(null);
			password = payload == null ? null : payload.getString("password").orElse(null);
		} catch (RuntimeException e) {
			publish(PluginRpcResponse.failure(request, OAuthRpcProtocol.ERROR_INVALID_REQUEST,
					"username e password devem ser strings"));
			return;
		}
		if (username == null || username.isBlank() || password == null || password.isEmpty()) {
			publish(PluginRpcResponse.failure(request, OAuthRpcProtocol.ERROR_INVALID_REQUEST,
					"username e password são obrigatórios"));
			return;
		}
		completeAsync(request, manager.loginWithPassword(username, password),
				snapshot -> OAuthRpcJson.statePayload(manager.state(), manager.currentUser()));
	}

	private JsonObject tokenPayloadFromCurrent() {
		SessionSnapshot snapshot = manager.currentSnapshot().orElse(null);
		if (snapshot == null) {
			throw new OAuthException(OAuthRpcProtocol.ERROR_NOT_AUTHENTICATED, "Nenhuma sessão OAuth ativa");
		}
		return OAuthRpcJson.tokenPayload(snapshot);
	}

	private <T> void completeAsync(PluginRpcRequest request, CompletableFuture<T> future,
			Function<T, JsonObject> payloadFactory) {
		if (future == null) {
			publish(PluginRpcResponse.failure(request, OAuthRpcProtocol.ERROR_INTERNAL,
					"Operação OAuth não retornou futuro"));
			return;
		}
		future.whenComplete((result, error) -> {
			if (error != null) {
				ErrorInfo mapped = mapError(error);
				publish(PluginRpcResponse.failure(request, mapped.code(), mapped.message()));
				return;
			}
			try {
				JsonObject payload = payloadFactory.apply(result);
				publish(PluginRpcResponse.success(request, payload));
			} catch (RuntimeException e) {
				ErrorInfo mapped = mapError(e);
				publish(PluginRpcResponse.failure(request, mapped.code(), mapped.message()));
			}
		});
	}

	static ErrorInfo mapError(Throwable error) {
		Throwable cause = unwrap(error);
		if (cause instanceof CancellationException) {
			return new ErrorInfo(OAuthRpcProtocol.ERROR_CANCELLED, "Operação OAuth cancelada");
		}
		if (cause instanceof OAuthException oauth) {
			String code = oauth.error();
			if (MAPPED_ERRORS.contains(code)) {
				return new ErrorInfo(code, friendlyMessage(oauth));
			}
			return new ErrorInfo(OAuthRpcProtocol.ERROR_INTERNAL, friendlyMessage(oauth));
		}
		return new ErrorInfo(OAuthRpcProtocol.ERROR_INTERNAL, friendlyMessage(cause));
	}

	private void publish(com.dsg.nexusmod.rpc.PluginRpcResponse response) {
		try {
			events.publish(response);
		} catch (RuntimeException e) {
			log.warn("Falha ao publicar resposta RPC OAuth: {}", e.getClass().getSimpleName());
		}
	}

	private static Throwable unwrap(Throwable error) {
		Throwable cause = error;
		while ((cause instanceof CompletionException || cause instanceof ExecutionException)
				&& cause.getCause() != null) {
			cause = cause.getCause();
		}
		return cause;
	}

	private static String friendlyMessage(Throwable error) {
		if (error == null) {
			return "Falha na operação OAuth";
		}
		String message = error.getMessage();
		if (message == null || message.isBlank()) {
			return "Falha na operação OAuth";
		}
		return message;
	}

	record ErrorInfo(String code, String message) {
	}
}
