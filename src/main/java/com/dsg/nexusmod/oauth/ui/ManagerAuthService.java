package com.dsg.nexusmod.oauth.ui;

import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;

import com.dsg.nexusmod.oauth.OAuthLoginMode;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.session.OAuthSessionManager;
import com.dsg.nexusmod.oauth.session.SessionState;
import com.dsg.nexusmod.oauth.session.StateChange;

/**
 * Adapta {@link OAuthSessionManager} à fachada {@link AuthService} usada pela
 * interface.
 */
public final class ManagerAuthService implements AuthService {

	private final OAuthSessionManager manager;

	public ManagerAuthService(OAuthSessionManager manager) {
		this.manager = Objects.requireNonNull(manager, "manager");
	}

	@Override
	public SessionState state() {
		return manager.state();
	}

	@Override
	public OAuthUser currentUser() {
		return manager.currentUser();
	}

	@Override
	public String lastError() {
		return manager.lastError();
	}

	@Override
	public OAuthLoginMode loginMode() {
		return manager.loginMode();
	}

	@Override
	public CompletableFuture<?> login() {
		return manager.login();
	}

	@Override
	public CompletableFuture<?> loginWithPassword(String username, String password) {
		return manager.loginWithPassword(username, password);
	}

	@Override
	public CompletableFuture<Void> logout() {
		return manager.logout();
	}

	@Override
	public AutoCloseable addStateListener(Consumer<StateChange> listener) {
		return manager.addStateListener(listener);
	}
}
