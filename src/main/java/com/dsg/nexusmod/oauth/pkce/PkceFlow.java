package com.dsg.nexusmod.oauth.pkce;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executor;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.atomic.AtomicReference;

import com.dsg.nexusmod.oauth.OAuthConfig;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.oidc.OidcDiscovery;
import com.dsg.nexusmod.oauth.oidc.OidcMetadata;
import com.dsg.nexusmod.oauth.token.TokenClient;

/**
 * Fluxo Authorization Code + PKCE com redirect loopback em {@code 127.0.0.1}.
 * Totalmente assíncrono: nunca bloqueia a thread chamadora (EDT).
 */
public class PkceFlow {

	private final OidcDiscovery discovery;
	private final TokenClient tokenClient;
	private final BrowserLauncher browserLauncher;
	private final Executor exchangeExecutor;

	public PkceFlow(OidcDiscovery discovery, TokenClient tokenClient, BrowserLauncher browserLauncher) {
		this(discovery, tokenClient, browserLauncher, ForkJoinPool.commonPool());
	}

	public PkceFlow(OidcDiscovery discovery, TokenClient tokenClient, BrowserLauncher browserLauncher,
			Executor exchangeExecutor) {
		this.discovery = Objects.requireNonNull(discovery, "discovery");
		this.tokenClient = Objects.requireNonNull(tokenClient, "tokenClient");
		this.browserLauncher = Objects.requireNonNull(browserLauncher, "browserLauncher");
		this.exchangeExecutor = exchangeExecutor == null ? ForkJoinPool.commonPool() : exchangeExecutor;
	}

	public CompletableFuture<PkceResult> login(OAuthConfig config) {
		return login(config, LoopbackReceiver.DEFAULT_TIMEOUT);
	}

	/**
	 * Executa o login: discovery, loopback, navegador, validação do state e
	 * troca do code. Cancelar o futuro retorna fecha o loopback e interrompe a
	 * espera.
	 */
	public CompletableFuture<PkceResult> login(OAuthConfig config, Duration timeout) {
		if (config == null) {
			return CompletableFuture.failedFuture(new OAuthException("invalid_request", "configuração nula"));
		}
		try {
			config.validate();
		} catch (IllegalArgumentException e) {
			return CompletableFuture.failedFuture(new OAuthException("invalid_request", e.getMessage(), e));
		}

		CompletableFuture<PkceResult> result = new CompletableFuture<>();
		AtomicReference<LoopbackReceiver> receiverRef = new AtomicReference<>();
		AtomicReference<CompletableFuture<CallbackResult>> callbackRef = new AtomicReference<>();

		result.whenComplete((ok, error) -> {
			if (result.isCancelled()) {
				CompletableFuture<CallbackResult> callback = callbackRef.get();
				if (callback != null) {
					callback.cancel(true);
				}
				LoopbackReceiver receiver = receiverRef.get();
				if (receiver != null) {
					receiver.close();
				}
			}
		});

		discovery.discover(config.issuerUrl()).whenComplete((metadata, discoverError) -> {
			if (result.isDone()) {
				return;
			}
			if (discoverError != null) {
				result.completeExceptionally(unwrap(discoverError));
				return;
			}
			try {
				startAuthorization(config, metadata, timeout, result, receiverRef, callbackRef);
			} catch (Throwable e) {
				result.completeExceptionally(e);
			}
		});
		return result;
	}

	private void startAuthorization(OAuthConfig config, OidcMetadata metadata, Duration timeout,
			CompletableFuture<PkceResult> result, AtomicReference<LoopbackReceiver> receiverRef,
			AtomicReference<CompletableFuture<CallbackResult>> callbackRef) {
		LoopbackReceiver receiver = new LoopbackReceiver(config.redirectPort());
		receiverRef.set(receiver);
		if (result.isDone()) {
			receiver.close();
			return;
		}

		String verifier = Pkce.codeVerifier();
		String state = Pkce.state();
		String nonce = Pkce.nonce();
		String challenge = Pkce.challengeS256(verifier);
		String redirectUri = receiver.redirectUri();
		URI authorizationUri = authorizationUri(metadata.authorizationEndpoint(), config, redirectUri, state, nonce,
				challenge);

		CompletableFuture<CallbackResult> callbackFuture = receiver.awaitCallback(timeout);
		callbackRef.set(callbackFuture);
		if (result.isDone()) {
			callbackFuture.cancel(true);
			receiver.close();
			return;
		}

		try {
			browserLauncher.open(authorizationUri);
		} catch (RuntimeException e) {
			callbackFuture.cancel(true);
			receiver.close();
			OAuthException error = e instanceof OAuthException oauth ? oauth
					: new OAuthException("internal_error", "Não foi possível abrir o navegador: " + e.getMessage(), e);
			result.completeExceptionally(error);
			return;
		}

		callbackFuture.whenComplete((callback, callbackError) -> {
			if (result.isDone()) {
				return;
			}
			if (callbackError != null) {
				result.completeExceptionally(unwrap(callbackError));
				return;
			}
			completeWithExchange(config, metadata, redirectUri, verifier, state, nonce, callback, result);
		});
	}

	private void completeWithExchange(OAuthConfig config, OidcMetadata metadata, String redirectUri, String verifier,
			String state, String nonce, CallbackResult callback, CompletableFuture<PkceResult> result) {
		if (callback.error() != null) {
			result.completeExceptionally(callbackError(callback));
			return;
		}
		if (!state.equals(callback.state())) {
			result.completeExceptionally(new OAuthException("invalid_request",
					"state divergente no callback de autorização"));
			return;
		}
		String code = callback.code();
		if (code == null || code.isBlank()) {
			result.completeExceptionally(new OAuthException("invalid_request",
					"Callback de autorização sem code"));
			return;
		}
		CompletableFuture.supplyAsync(
				() -> tokenClient.exchangeCode(metadata, config.clientId(), config.clientSecret(), redirectUri, code,
						verifier),
				exchangeExecutor)
				.whenComplete((tokens, exchangeError) -> {
					if (result.isDone()) {
						return;
					}
					if (exchangeError != null) {
						result.completeExceptionally(unwrap(exchangeError));
					} else {
						result.complete(new PkceResult(tokens, nonce, metadata));
					}
				});
	}

	private static OAuthException callbackError(CallbackResult callback) {
		String error = callback.error();
		String description = callback.errorDescription() != null && !callback.errorDescription().isBlank()
				? callback.errorDescription()
				: "Autorização recusada pelo provedor: " + error;
		if ("access_denied".equals(error)) {
			return new OAuthException("cancelled", description);
		}
		String mapped = switch (error) {
			case "cancelled", "invalid_grant", "invalid_request", "not_configured", "not_authenticated",
					"network_error", "internal_error", "unsupported_action" -> error;
			default -> "invalid_grant";
		};
		return new OAuthException(mapped, description);
	}

	private static URI authorizationUri(URI endpoint, OAuthConfig config, String redirectUri, String state,
			String nonce, String challenge) {
		if (endpoint == null) {
			throw new OAuthException("invalid_request", "authorization_endpoint ausente nos metadados OIDC");
		}
		Map<String, String> params = new LinkedHashMap<>();
		params.put("response_type", "code");
		params.put("client_id", config.clientId());
		params.put("redirect_uri", redirectUri);
		params.put("scope", config.scopes());
		params.put("state", state);
		params.put("nonce", nonce);
		params.put("code_challenge", challenge);
		params.put("code_challenge_method", "S256");

		StringBuilder builder = new StringBuilder(endpoint.toString());
		String rawQuery = endpoint.getRawQuery();
		builder.append(rawQuery == null || rawQuery.isEmpty() ? '?' : '&');
		boolean first = true;
		for (Map.Entry<String, String> entry : params.entrySet()) {
			if (!first) {
				builder.append('&');
			}
			first = false;
			builder.append(encode(entry.getKey())).append('=').append(encode(entry.getValue()));
		}
		try {
			return URI.create(builder.toString());
		} catch (IllegalArgumentException e) {
			throw new OAuthException("invalid_request", "URL de autorização inválida", e);
		}
	}

	private static String encode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
	}

	private static Throwable unwrap(Throwable error) {
		Throwable cause = error;
		while (cause instanceof CompletionException && cause.getCause() != null) {
			cause = cause.getCause();
		}
		return cause;
	}
}
