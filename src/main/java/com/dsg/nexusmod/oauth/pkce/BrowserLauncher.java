package com.dsg.nexusmod.oauth.pkce;

import java.net.URI;

/**
 * Abre uma URL no navegador do sistema. Interna e injetável para permitir
 * fakes nos testes.
 */
@FunctionalInterface
public interface BrowserLauncher {

	/**
	 * Abre a URI informada no navegador padrão.
	 *
	 * @param uri URL a abrir
	 */
	void open(URI uri);
}
