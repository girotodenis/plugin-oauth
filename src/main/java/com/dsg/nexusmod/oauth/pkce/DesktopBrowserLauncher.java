package com.dsg.nexusmod.oauth.pkce;

import java.awt.Desktop;
import java.io.IOException;
import java.net.URI;

import com.dsg.nexusmod.oauth.oidc.OAuthException;

/**
 * Implementação de {@link BrowserLauncher} baseada em
 * {@link java.awt.Desktop}.
 */
public class DesktopBrowserLauncher implements BrowserLauncher {

	@Override
	public void open(URI uri) {
		if (uri == null) {
			throw new OAuthException("internal_error", "URL de autorização nula");
		}
		try {
			if (!Desktop.isDesktopSupported()) {
				throw new OAuthException("internal_error",
						"Desktop não é suportado neste ambiente para abrir o navegador");
			}
			Desktop desktop = Desktop.getDesktop();
			if (!desktop.isSupported(Desktop.Action.BROWSE)) {
				throw new OAuthException("internal_error",
						"Ação de navegador não é suportada neste ambiente");
			}
			desktop.browse(uri);
		} catch (IOException | UnsupportedOperationException e) {
			throw new OAuthException("internal_error",
					"Não foi possível abrir o navegador: " + e.getMessage(), e);
		}
	}
}
