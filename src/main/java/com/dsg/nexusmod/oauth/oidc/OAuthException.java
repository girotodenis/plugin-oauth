package com.dsg.nexusmod.oauth.oidc;

/**
 * Erro do fluxo OAuth/OIDC. Preserva o código {@code error} retornado pelo
 * provedor (por exemplo {@code invalid_grant}) e, opcionalmente, o status HTTP.
 * Mensagens não devem conter tokens ou segredos.
 */
public class OAuthException extends RuntimeException {

	private static final long serialVersionUID = 1L;

	private final String error;
	private final Integer status;

	public OAuthException(String error, String message) {
		this(error, message, (Integer) null);
	}

	public OAuthException(String error, String message, Integer status) {
		super(message);
		this.error = error == null || error.isBlank() ? "internal_error" : error;
		this.status = status;
	}

	public OAuthException(String error, String message, Throwable cause) {
		this(error, message, null, cause);
	}

	public OAuthException(String error, String message, Integer status, Throwable cause) {
		super(message, cause);
		this.error = error == null || error.isBlank() ? "internal_error" : error;
		this.status = status;
	}

	/**
	 * @return código de erro OAuth/protocolo do plugin
	 */
	public String error() {
		return error;
	}

	/**
	 * @return status HTTP associado, ou {@code null} quando não aplicável
	 */
	public Integer status() {
		return status;
	}
}
