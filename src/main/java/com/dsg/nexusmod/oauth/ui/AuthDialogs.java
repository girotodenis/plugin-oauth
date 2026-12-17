package com.dsg.nexusmod.oauth.ui;

import java.awt.Component;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/**
 * Diálogos usados pelo painel de autenticação do cabeçalho. A implementação
 * padrão é Swing; os testes headless usam um fake.
 */
public interface AuthDialogs {

	String BROWSER_PROGRESS_MESSAGE = "Aguardando autenticação no navegador…";
	String PASSWORD_PROGRESS_MESSAGE = "Autenticando…";

	/**
	 * Exibe o progresso do login e permite cancelá-lo; o botão Cancelar deve
	 * chamar {@code loginFuture.cancel(true)}. O diálogo fecha quando o futuro
	 * conclui e falhas são reportadas via {@link #showError(Component, String)}.
	 */
	default void showLoginProgress(Component owner, CompletableFuture<?> loginFuture) {
		showLoginProgress(owner, loginFuture, BROWSER_PROGRESS_MESSAGE);
	}

	void showLoginProgress(Component owner, CompletableFuture<?> loginFuture, String message);

	/**
	 * Solicita usuário e senha para o login {@code grant_type=password}.
	 *
	 * @return credenciais, ou vazio se o usuário cancelar
	 */
	Optional<PasswordCredentials> promptCredentials(Component owner);

	void showError(Component owner, String message);
}
