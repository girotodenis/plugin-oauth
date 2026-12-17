package com.dsg.nexusmod.oauth.pkce;

/**
 * Parâmetros recebidos no callback do loopback.
 */
public record CallbackResult(String code, String state, String error, String errorDescription) {

	public boolean isSuccess() {
		return error == null && code != null && !code.isBlank();
	}
}
