package com.dsg.nexusmod.oauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class OAuthConfigTest {

	@Test
	void readUsesDefaultsWhenNothingPersisted() {
		OAuthConfig config = OAuthConfig.read(new InMemorySettingsService());

		assertEquals("", config.issuerUrl());
		assertEquals("", config.clientId());
		assertEquals("", config.clientSecret());
		assertEquals(OAuthLoginMode.BROWSER, config.loginMode());
		assertEquals("openid profile email", config.scopes());
		assertEquals("", config.passwordScopes());
		assertEquals(8765, config.redirectPort());
		assertEquals(30, config.refreshSkewSeconds());
		assertTrue(config.rememberSession());
		assertFalse(config.logoutInBrowser());
		assertFalse(config.isConfigured());
	}

	@Test
	void readUsesDefaultsWhenServiceIsNull() {
		OAuthConfig config = OAuthConfig.read(null);

		assertEquals(OAuthConfig.defaults(), config);
		assertFalse(config.isConfigured());
	}

	@Test
	void readLoadsPersistedValidValues() {
		InMemorySettingsService service = new InMemorySettingsService();
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.ISSUER_URL,
				" https://keycloak.exemplo.com/realms/meu-realm/ ");
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.CLIENT_ID, " nexusmod-app ");
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.CLIENT_SECRET, " segredo-teste ");
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.LOGIN_MODE, " password ");
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.SCOPES, "openid profile");
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.PASSWORD_SCOPES, "profile email");
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.REDIRECT_PORT, "9000");
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.REFRESH_SKEW_SECONDS, "60");
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.REMEMBER_SESSION, "false");
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.LOGOUT_IN_BROWSER, "true");

		OAuthConfig config = OAuthConfig.read(service);

		assertEquals("https://keycloak.exemplo.com/realms/meu-realm", config.issuerUrl());
		assertEquals("nexusmod-app", config.clientId());
		assertEquals("segredo-teste", config.clientSecret());
		assertEquals(OAuthLoginMode.PASSWORD, config.loginMode());
		assertEquals("openid profile", config.scopes());
		assertEquals("profile email", config.passwordScopes());
		assertEquals(9000, config.redirectPort());
		assertEquals(60, config.refreshSkewSeconds());
		assertFalse(config.rememberSession());
		assertTrue(config.logoutInBrowser());
		assertTrue(config.isConfigured());
		assertEquals(config, config.validate());
	}

	@Test
	void readThrowsForInvalidNumber() {
		InMemorySettingsService service = new InMemorySettingsService();
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.REDIRECT_PORT, "abc");

		IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
				() -> OAuthConfig.read(service));
		assertTrue(error.getMessage().contains(OAuthSettings.REDIRECT_PORT));
	}

	@Test
	void readThrowsForInvalidLoginMode() {
		InMemorySettingsService service = new InMemorySettingsService();
		service.set(OAuthSettings.NAMESPACE, OAuthSettings.LOGIN_MODE, "otp");

		IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
				() -> OAuthConfig.read(service));
		assertTrue(error.getMessage().contains(OAuthSettings.LOGIN_MODE));
	}

	@Test
	void toStringMasksClientSecret() {
		OAuthConfig config = new OAuthConfig(ISSUER, CLIENT, "super-segredo", OAuthLoginMode.PASSWORD, SCOPES, "",
				8765, 30, true, false);

		assertFalse(config.toString().contains("super-segredo"));
		assertTrue(config.toString().contains("clientSecret=***"));
	}

	@Test
	void validateRejectsEmptyIssuerUrl() {
		OAuthConfig config = config("", "nexusmod-app", "openid profile email", 8765, 30);
		assertThrows(IllegalArgumentException.class, config::validate);
	}

	@Test
	void validateRejectsIssuerUrlWithoutHttpScheme() {
		assertThrows(IllegalArgumentException.class, () -> config("ftp://keycloak.exemplo.com/realms/r", "nexusmod-app", "openid profile email", 8765, 30).validate());
		assertThrows(IllegalArgumentException.class, () -> config("keycloak.exemplo.com/realms/r", "nexusmod-app", "openid profile email", 8765, 30).validate());
	}

	@Test
	void validateAcceptsHttpIssuerUrl() {
		assertEquals("http://localhost:8080/realms/r",
				config("http://localhost:8080/realms/r/", "nexusmod-app", "openid profile email", 8765, 30).validate().issuerUrl());
	}

	@Test
	void validateRejectsEmptyClientId() {
		assertThrows(IllegalArgumentException.class, () -> config(ISSUER, "  ", "openid profile email", 8765, 30).validate());
	}

	@Test
	void validateRejectsRedirectPortOutOfRange() {
		assertThrows(IllegalArgumentException.class, () -> config(ISSUER, CLIENT, SCOPES, 1023, 30).validate());
		assertThrows(IllegalArgumentException.class, () -> config(ISSUER, CLIENT, SCOPES, 65536, 30).validate());
		assertEquals(1024, config(ISSUER, CLIENT, SCOPES, 1024, 30).validate().redirectPort());
		assertEquals(65535, config(ISSUER, CLIENT, SCOPES, 65535, 30).validate().redirectPort());
	}

	@Test
	void validateRejectsRefreshSkewOutOfRange() {
		assertThrows(IllegalArgumentException.class, () -> config(ISSUER, CLIENT, SCOPES, 8765, -1).validate());
		assertThrows(IllegalArgumentException.class, () -> config(ISSUER, CLIENT, SCOPES, 8765, 601).validate());
		assertEquals(0, config(ISSUER, CLIENT, SCOPES, 8765, 0).validate().refreshSkewSeconds());
		assertEquals(600, config(ISSUER, CLIENT, SCOPES, 8765, 600).validate().refreshSkewSeconds());
	}

	@Test
	void validateRejectsEmptyScopes() {
		assertThrows(IllegalArgumentException.class, () -> config(ISSUER, CLIENT, " ", 8765, 30).validate());
	}

	@Test
	void isConfiguredRequiresValidIssuerUrlAndClientId() {
		OAuthConfig base = OAuthConfig.defaults();

		assertFalse(base.isConfigured());
		assertFalse(config(ISSUER, "", SCOPES, 8765, 30).isConfigured());
		assertFalse(config("", "app", SCOPES, 8765, 30).isConfigured());
		assertFalse(config("not-an-url", "app", SCOPES, 8765, 30).isConfigured());
		assertTrue(config(ISSUER, "app", SCOPES, 8765, 30).isConfigured());
	}

	private static final String ISSUER = "https://keycloak.exemplo.com/realms/meu-realm";
	private static final String CLIENT = "nexusmod-app";
	private static final String SCOPES = "openid profile email";

	private static OAuthConfig config(String issuer, String client, String scopes, int port, int skew) {
		return new OAuthConfig(issuer, client, "", OAuthLoginMode.BROWSER, scopes, "", port, skew, true, false);
	}

	private static OAuthConfig valid() {
		return config(ISSUER, CLIENT, SCOPES, 8765, 30);
	}
}
