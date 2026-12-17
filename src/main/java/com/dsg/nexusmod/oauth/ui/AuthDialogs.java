package com.dsg.nexusmod.oauth.ui;

import java.awt.Component;
import java.util.concurrent.CompletableFuture;

/**
 * Diálogos usados pelo painel de autenticação do cabeçalho. A implementação
 * padrão é Swing; os testes headless usam um fake.
 */
public interface AuthDialogs {

	/**
	 * Exibe o progresso do login e permite cancelá-lo; o botão Cancelar deve
	 * chamar {@code loginFuture.cancel(true)}. O diálogo fecha quando o futuro
	 * conclui e falhas são reportadas via {@link #showError(Component, String)}.
	 */
	void showLoginProgress(Component owner, CompletableFuture<?> loginFuture);

	void showError(Component owner, String message);
}
