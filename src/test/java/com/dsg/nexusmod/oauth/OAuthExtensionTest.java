package com.dsg.nexusmod.oauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.ui.SettingsField;

class OAuthExtensionTest {

	private final OAuthExtension extension = new OAuthExtension();

	@Test
	void exposesIdentityAndIcon() {
		assertEquals("oauth-plugin", extension.id());
		assertEquals(OAuthSettings.NAMESPACE, extension.id());
		assertEquals("OAuth (Keycloak)", extension.title());
		assertNotNull(extension.iconDescription());
	}

	@Test
	void exposesExpectedFieldsInOrder() {
		List<SettingsField> fields = extension.fields();
		List<String> keys = fields.stream().map(SettingsField::key).toList();

		assertEquals(List.of("issuerUrl", "clientId", "clientSecret", "loginMode", "scopes", "passwordScopes",
				"redirectPort", "refreshSkewSeconds", "rememberSession", "logoutInBrowser"), keys);
	}

	@Test
	void fieldsDeclareExpectedTypesAndDefaults() {
		Map<String, SettingsField> byKey = extension.fields().stream()
				.collect(Collectors.toMap(SettingsField::key, f -> f));

		assertField(byKey, "issuerUrl", SettingsField.Type.TEXT, "");
		assertField(byKey, "clientId", SettingsField.Type.TEXT, "");
		assertField(byKey, "clientSecret", SettingsField.Type.TEXT, "");
		assertField(byKey, "loginMode", SettingsField.Type.TEXT, "browser");
		assertField(byKey, "scopes", SettingsField.Type.TEXT, "openid profile email");
		assertField(byKey, "passwordScopes", SettingsField.Type.TEXT, "");
		assertField(byKey, "redirectPort", SettingsField.Type.TEXT, "8765");
		assertField(byKey, "refreshSkewSeconds", SettingsField.Type.TEXT, "30");
		assertField(byKey, "rememberSession", SettingsField.Type.BOOLEAN, "true");
		assertField(byKey, "logoutInBrowser", SettingsField.Type.BOOLEAN, "false");
		assertTrue(byKey.get("issuerUrl").label().startsWith("Issuer URL"));
	}

	private static void assertField(Map<String, SettingsField> byKey, String key, SettingsField.Type type,
			String defaultValue) {
		SettingsField field = byKey.get(key);
		assertNotNull(field);
		assertEquals(type, field.type());
		assertEquals(defaultValue, field.defaultValue());
		assertNotNull(field.label());
	}
}
