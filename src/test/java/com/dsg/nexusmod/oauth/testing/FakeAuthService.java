package com.dsg.nexusmod.oauth.testing;

import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import com.dsg.nexusmod.oauth.OAuthLoginMode;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.session.SessionState;
import com.dsg.nexusmod.oauth.session.StateChange;
import com.dsg.nexusmod.oauth.ui.AuthService;

public final class FakeAuthService implements AuthService {

	private volatile SessionState state;
	private volatile OAuthUser user;
	private volatile String lastError;
	private volatile OAuthLoginMode loginMode = OAuthLoginMode.BROWSER;
	private final List<Consumer<StateChange>> listeners = new CopyOnWriteArrayList<>();
	private final List<PasswordCall> passwordCalls = new CopyOnWriteArrayList<>();
	private final AtomicInteger loginCalls = new AtomicInteger();
	private final AtomicInteger logoutCalls = new AtomicInteger();
	private final AtomicInteger closeCalls = new AtomicInteger();
	private volatile CompletableFuture<?> loginFuture;
	private volatile CompletableFuture<?> passwordFuture;
	private volatile CompletableFuture<Void> logoutFuture;

	public FakeAuthService(SessionState state, OAuthUser user, String lastError) {
		this.state = state;
		this.user = user;
		this.lastError = lastError;
	}

	public void setLoginFuture(CompletableFuture<?> loginFuture) {
		this.loginFuture = loginFuture;
	}

	public void setPasswordFuture(CompletableFuture<?> passwordFuture) {
		this.passwordFuture = passwordFuture;
	}

	public void setLoginMode(OAuthLoginMode loginMode) {
		this.loginMode = loginMode == null ? OAuthLoginMode.BROWSER : loginMode;
	}

	public void setLogoutFuture(CompletableFuture<Void> logoutFuture) {
		this.logoutFuture = logoutFuture;
	}

	@Override
	public SessionState state() {
		return state;
	}

	@Override
	public OAuthUser currentUser() {
		return user;
	}

	@Override
	public String lastError() {
		return lastError;
	}

	@Override
	public OAuthLoginMode loginMode() {
		return loginMode;
	}

	@Override
	public CompletableFuture<?> login() {
		loginCalls.incrementAndGet();
		CompletableFuture<?> future = loginFuture;
		return future == null ? CompletableFuture.completedFuture(null) : future;
	}

	@Override
	public CompletableFuture<?> loginWithPassword(String username, String password) {
		passwordCalls.add(new PasswordCall(username, password));
		CompletableFuture<?> future = passwordFuture;
		return future == null ? CompletableFuture.completedFuture(null) : future;
	}

	public List<PasswordCall> passwordCalls() {
		return List.copyOf(passwordCalls);
	}

	public record PasswordCall(String username, String password) {
	}

	@Override
	public CompletableFuture<Void> logout() {
		logoutCalls.incrementAndGet();
		CompletableFuture<Void> future = logoutFuture;
		return future == null ? CompletableFuture.completedFuture(null) : future;
	}

	@Override
	public AutoCloseable addStateListener(Consumer<StateChange> listener) {
		listeners.add(listener);
		return () -> {
			if (listeners.remove(listener)) {
				closeCalls.incrementAndGet();
			}
		};
	}

	public void fireStateChange(SessionState newState, OAuthUser newUser, String newLastError) {
		StateChange change = new StateChange(newState, newUser, newLastError);
		state = newState;
		user = newUser;
		lastError = newLastError;
		for (Consumer<StateChange> listener : listeners) {
			listener.accept(change);
		}
	}

	public int loginCalls() {
		return loginCalls.get();
	}

	public int logoutCalls() {
		return logoutCalls.get();
	}

	public int listenerCount() {
		return listeners.size();
	}

	public int closeCalls() {
		return closeCalls.get();
	}
}
