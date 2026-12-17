package com.dsg.nexusmod.oauth.testing;

import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.oidc.OidcMetadata;
import com.dsg.nexusmod.oauth.token.TokenClient;
import com.dsg.nexusmod.oauth.token.TokenResponse;

public final class FakeTokenClient extends TokenClient {

	private final AtomicInteger refreshCallCount = new AtomicInteger();
	private final List<RefreshCall> refreshCalls = new CopyOnWriteArrayList<>();
	private final Queue<Supplier<TokenResponse>> refreshResponses = new ConcurrentLinkedQueue<>();
	private final List<RevokeCall> revokeCalls = new CopyOnWriteArrayList<>();
	private final List<PasswordGrantCall> passwordGrantCalls = new CopyOnWriteArrayList<>();
	private final Queue<Supplier<TokenResponse>> passwordGrantResponses = new ConcurrentLinkedQueue<>();

	private volatile CountDownLatch refreshStarted;
	private volatile CountDownLatch refreshRelease;
	private volatile CountDownLatch revokeLatch;

	public FakeTokenClient() {
		super();
	}

	public void enqueueRefreshSuccess(TokenResponse response) {
		refreshResponses.add(() -> response);
	}

	public void enqueueRefreshFailure(RuntimeException error) {
		refreshResponses.add(() -> {
			throw error;
		});
	}

	public void enqueueRefreshFailure(String errorCode, String message) {
		enqueueRefreshFailure(new OAuthException(errorCode, message));
	}

	public void enqueuePasswordGrantSuccess(TokenResponse response) {
		passwordGrantResponses.add(() -> response);
	}

	public void enqueuePasswordGrantFailure(RuntimeException error) {
		passwordGrantResponses.add(() -> {
			throw error;
		});
	}

	public void enqueuePasswordGrantFailure(String errorCode, String message) {
		enqueuePasswordGrantFailure(new OAuthException(errorCode, message));
	}

	public void setRefreshGate(CountDownLatch started, CountDownLatch release) {
		this.refreshStarted = started;
		this.refreshRelease = release;
	}

	public void setRevokeLatch(CountDownLatch latch) {
		this.revokeLatch = latch;
	}

	@Override
	public TokenResponse refresh(OidcMetadata metadata, String clientId, String clientSecret, String refreshToken) {
		refreshCallCount.incrementAndGet();
		refreshCalls.add(new RefreshCall(metadata, clientId, refreshToken));
		countDown(refreshStarted);
		await(refreshRelease);
		Supplier<TokenResponse> supplier = refreshResponses.poll();
		if (supplier == null) {
			throw new OAuthException("network_error", "Nenhuma resposta de refresh configurada no fake");
		}
		return supplier.get();
	}

	@Override
	public void revoke(OidcMetadata metadata, String clientId, String clientSecret, String token,
			String tokenTypeHint) {
		revokeCalls.add(new RevokeCall(metadata, clientId, token, tokenTypeHint));
		countDown(revokeLatch);
	}

	@Override
	public TokenResponse passwordGrant(OidcMetadata metadata, String clientId, String clientSecret, String scope,
			String username, String password) {
		passwordGrantCalls.add(new PasswordGrantCall(metadata, clientId, clientSecret, scope, username, password));
		Supplier<TokenResponse> supplier = passwordGrantResponses.poll();
		if (supplier == null) {
			throw new OAuthException("network_error", "Nenhuma resposta de password grant configurada no fake");
		}
		return supplier.get();
	}

	public List<PasswordGrantCall> passwordGrantCalls() {
		return List.copyOf(passwordGrantCalls);
	}

	public int refreshCallCount() {
		return refreshCallCount.get();
	}

	public List<RefreshCall> refreshCalls() {
		return List.copyOf(refreshCalls);
	}

	public List<RevokeCall> revokeCalls() {
		return List.copyOf(revokeCalls);
	}

	private static void countDown(CountDownLatch latch) {
		if (latch != null) {
			latch.countDown();
		}
	}

	private static void await(CountDownLatch latch) {
		if (latch == null) {
			return;
		}
		try {
			latch.await(10, TimeUnit.SECONDS);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
	}

	public record RefreshCall(OidcMetadata metadata, String clientId, String refreshToken) {
	}

	public record RevokeCall(OidcMetadata metadata, String clientId, String token, String tokenTypeHint) {
	}

	public record PasswordGrantCall(OidcMetadata metadata, String clientId, String clientSecret, String scope,
			String username, String password) {
	}
}
