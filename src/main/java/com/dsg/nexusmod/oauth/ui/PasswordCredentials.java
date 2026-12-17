package com.dsg.nexusmod.oauth.ui;

/**
 * Credenciais coletadas na UI para o login {@code grant_type=password}. Não
 * devem ser persistidas nem logadas.
 */
public record PasswordCredentials(String username, String password) {

	@Override
	public String toString() {
		return "PasswordCredentials[username=" + username + ", password=***]";
	}
}
