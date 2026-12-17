package com.dsg.nexusmod.oauth.ui;

import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;

import com.dsg.nexusmod.oauth.OAuthLoginMode;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.session.SessionState;
import com.dsg.nexusmod.oauth.session.StateChange;

/**
 * Fachada mínima do gerenciador de sessão OAuth consumida pelo painel do
 * cabeçalho, permitindo substituição por fakes nos testes headless.
 */
public interface AuthService {

	SessionState state();

	OAuthUser currentUser();

	String lastError();

	OAuthLoginMode loginMode();

	CompletableFuture<?> login();

	CompletableFuture<?> loginWithPassword(String username, String password);

	CompletableFuture<Void> logout();

	AutoCloseable addStateListener(Consumer<StateChange> listener);
}
