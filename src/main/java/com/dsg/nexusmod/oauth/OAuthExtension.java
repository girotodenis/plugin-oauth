package com.dsg.nexusmod.oauth;

import java.util.List;

import org.pf4j.Extension;

import com.dsg.nexusmod.ui.SettingsContributor;
import com.dsg.nexusmod.ui.SettingsField;

@Extension
public class OAuthExtension implements SettingsContributor {

	@Override
	public String id() {
		return OAuthSettings.NAMESPACE;
	}

	@Override
	public String title() {
		return "OAuth (Keycloak)";
	}

	@Override
	public String iconDescription() {
		return "OptionPane.informationIcon";
	}

	@Override
	public List<SettingsField> fields() {
		return List.of(
				SettingsField.text(OAuthSettings.ISSUER_URL,
						"Issuer URL (ex.: https://keycloak.exemplo.com/realms/meu-realm)",
						OAuthSettings.DEFAULT_ISSUER_URL),
				SettingsField.text(OAuthSettings.CLIENT_ID, "Client ID", OAuthSettings.DEFAULT_CLIENT_ID),
				SettingsField.text(OAuthSettings.SCOPES, "Scopes", OAuthSettings.DEFAULT_SCOPES),
				SettingsField.text(OAuthSettings.REDIRECT_PORT, "Porta local do callback (loopback)",
						OAuthSettings.DEFAULT_REDIRECT_PORT),
				SettingsField.text(OAuthSettings.REFRESH_SKEW_SECONDS, "Margem para renovar o token (segundos)",
						OAuthSettings.DEFAULT_REFRESH_SKEW_SECONDS),
				SettingsField.bool(OAuthSettings.REMEMBER_SESSION,
						"Lembrar sessão entre execuções (arquivo criptografado)",
						Boolean.parseBoolean(OAuthSettings.DEFAULT_REMEMBER_SESSION)),
				SettingsField.bool(OAuthSettings.LOGOUT_IN_BROWSER,
						"Encerrar também a sessão do navegador no logout",
						Boolean.parseBoolean(OAuthSettings.DEFAULT_LOGOUT_IN_BROWSER)));
	}
}
