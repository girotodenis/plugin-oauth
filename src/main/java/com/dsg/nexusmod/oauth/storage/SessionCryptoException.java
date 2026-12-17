package com.dsg.nexusmod.oauth.storage;

/**
 * Falha ao cifrar ou decifrar a sessão OAuth.
 */
public final class SessionCryptoException extends RuntimeException {

	private static final long serialVersionUID = 1L;

	public SessionCryptoException(String message, Throwable cause) {
		super(message, cause);
	}
}
