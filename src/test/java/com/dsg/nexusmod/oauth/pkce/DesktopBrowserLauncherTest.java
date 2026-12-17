package com.dsg.nexusmod.oauth.pkce;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.oauth.oidc.OAuthException;

class DesktopBrowserLauncherTest {

	@Test
	void succeedsWhenCommandExitsZero() {
		DesktopBrowserLauncher launcher = new DesktopBrowserLauncher(false,
				List.of(List.of("sh", "-c", "exit 0")));

		assertDoesNotThrow(() -> launcher.open(URI.create("https://example.com/auth")));
	}

	@Test
	void triesNextCommandAndFailsWithPasswordModeHint() {
		DesktopBrowserLauncher launcher = new DesktopBrowserLauncher(false,
				List.of(List.of("sh", "-c", "exit 1"), List.of("comando-inexistente-xyz")));

		OAuthException error = assertThrows(OAuthException.class,
				() -> launcher.open(URI.create("https://example.com/auth")));

		assertTrue(error.getMessage().contains("loginMode=password"));
	}

	@Test
	void allowsNextCommandAfterFailure() {
		DesktopBrowserLauncher launcher = new DesktopBrowserLauncher(false,
				List.of(List.of("sh", "-c", "exit 1"), List.of("sh", "-c", "exit 0")));

		assertDoesNotThrow(() -> launcher.open(URI.create("https://example.com/auth")));
	}

	@Test
	void rejectsNullAndNonHttpUri() {
		DesktopBrowserLauncher launcher = new DesktopBrowserLauncher(false, List.of());

		assertThrows(OAuthException.class, () -> launcher.open(null));
		assertThrows(OAuthException.class, () -> launcher.open(URI.create("file:///etc/passwd")));
	}
}
