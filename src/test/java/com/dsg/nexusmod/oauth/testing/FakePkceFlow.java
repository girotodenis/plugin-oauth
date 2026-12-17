package com.dsg.nexusmod.oauth.testing;

import java.util.List;
import java.util.Queue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;

import com.dsg.nexusmod.oauth.OAuthConfig;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.oidc.OidcDiscovery;
import com.dsg.nexusmod.oauth.pkce.PkceFlow;
import com.dsg.nexusmod.oauth.pkce.PkceResult;
import com.dsg.nexusmod.oauth.token.TokenClient;

public final class FakePkceFlow extends PkceFlow {

	private final List<OAuthConfig> calls = new CopyOnWriteArrayList<>();
	private final List<CompletableFuture<PkceResult>> pending = new CopyOnWriteArrayList<>();
	private final Queue<Function<OAuthConfig, CompletableFuture<PkceResult>>> responders = new ConcurrentLinkedQueue<>();

	public FakePkceFlow() {
		super(new OidcDiscovery(), new TokenClient(), uri -> {
		});
	}

	public void enqueueFuture(CompletableFuture<PkceResult> future) {
		responders.add(config -> future);
	}

	public void enqueueSuccess(PkceResult result) {
		responders.add(config -> CompletableFuture.completedFuture(result));
	}

	public void enqueueFailure(Throwable error) {
		responders.add(config -> CompletableFuture.failedFuture(error));
	}

	public void enqueueFailure(String errorCode, String message) {
		enqueueFailure(new OAuthException(errorCode, message));
	}

	@Override
	public CompletableFuture<PkceResult> login(OAuthConfig config) {
		calls.add(config);
		Function<OAuthConfig, CompletableFuture<PkceResult>> responder = responders.poll();
		if (responder != null) {
			return responder.apply(config);
		}
		CompletableFuture<PkceResult> future = new CompletableFuture<>();
		pending.add(future);
		return future;
	}

	public List<OAuthConfig> calls() {
		return List.copyOf(calls);
	}

	public List<CompletableFuture<PkceResult>> pendingFutures() {
		return List.copyOf(pending);
	}
}
