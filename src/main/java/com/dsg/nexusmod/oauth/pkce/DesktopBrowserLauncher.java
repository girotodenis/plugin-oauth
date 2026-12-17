package com.dsg.nexusmod.oauth.pkce;

import java.awt.Desktop;
import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import com.dsg.nexusmod.oauth.oidc.OAuthException;

/**
 * Implementação de {@link BrowserLauncher} baseada em
 * {@link java.awt.Desktop} com fallback para comandos do sistema operacional
 * ({@code xdg-open}, {@code gio open}, {@code open}, {@code rundll32}).
 */
public class DesktopBrowserLauncher implements BrowserLauncher {

	private static final long COMMAND_PROBE_TIMEOUT_SECONDS = 2;

	private final List<List<String>> fallbackCommands;
	private final boolean tryDesktop;

	public DesktopBrowserLauncher() {
		this(true, defaultCommands());
	}

	DesktopBrowserLauncher(boolean tryDesktop, List<List<String>> fallbackCommands) {
		this.tryDesktop = tryDesktop;
		this.fallbackCommands = fallbackCommands == null ? List.of() : List.copyOf(fallbackCommands);
	}

	@Override
	public void open(URI uri) {
		if (uri == null) {
			throw new OAuthException("internal_error", "URL de autorização nula");
		}
		String scheme = uri.getScheme();
		if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
			throw new OAuthException("internal_error", "URL de autorização inválida: " + uri);
		}

		String commandFailure = null;
		for (List<String> template : fallbackCommands) {
			if (template == null || template.isEmpty()) {
				continue;
			}
			try {
				if (launch(template, uri)) {
					return;
				}
				commandFailure = String.join(" ", template) + " falhou";
			} catch (IOException e) {
				commandFailure = String.join(" ", template) + ": " + e.getMessage();
			}
		}

		String desktopFailure = null;
		if (tryDesktop) {
			try {
				openWithDesktop(uri);
				return;
			} catch (RuntimeException e) {
				desktopFailure = e.getMessage();
			}
		}

		StringBuilder message = new StringBuilder("Não foi possível abrir o navegador automaticamente.");
		if (desktopFailure != null && !desktopFailure.isBlank()) {
			message.append(" ").append(desktopFailure).append('.');
		}
		if (commandFailure != null && !commandFailure.isBlank()) {
			message.append(" ").append(commandFailure).append('.');
		}
		message.append(" Use loginMode=password para entrar sem navegador.");
		throw new OAuthException("internal_error", message.toString());
	}

	private static void openWithDesktop(URI uri) {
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

	private static boolean launch(List<String> template, URI uri) throws IOException {
		List<String> command = new ArrayList<>(template);
		command.add(uri.toString());
		ProcessBuilder builder = new ProcessBuilder(command);
		builder.redirectErrorStream(true);
		builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
		Process process = builder.start();
		try {
			if (!process.waitFor(COMMAND_PROBE_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
				return true;
			}
			return process.exitValue() == 0;
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			process.destroyForcibly();
			return false;
		}
	}

	private static List<List<String>> defaultCommands() {
		String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
		if (os.contains("win")) {
			return List.of(List.of("rundll32", "url.dll,FileProtocolHandler"));
		}
		if (os.contains("mac")) {
			return List.of(List.of("open"));
		}
		return List.of(
				List.of("xdg-open"),
				List.of("gio", "open"),
				List.of("sensible-browser"));
	}
}
