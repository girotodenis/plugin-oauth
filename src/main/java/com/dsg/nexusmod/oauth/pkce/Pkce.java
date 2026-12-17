package com.dsg.nexusmod.oauth.pkce;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Utilitários PKCE (RFC 7636) e de parâmetros anti-CSRF/replay.
 */
public final class Pkce {

	private static final SecureRandom RANDOM = new SecureRandom();
	private static final int RANDOM_BYTES = 32;
	private static final Base64.Encoder BASE64_URL = Base64.getUrlEncoder().withoutPadding();

	private Pkce() {
	}

	/**
	 * Gera um {@code code_verifier} aleatório base64url sem padding (43
	 * caracteres).
	 */
	public static String codeVerifier() {
		return randomToken();
	}

	/**
	 * Calcula o {@code code_challenge} com o método {@code S256}.
	 */
	public static String challengeS256(String verifier) {
		if (verifier == null) {
			throw new IllegalArgumentException("verifier não pode ser nulo");
		}
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(verifier.getBytes(StandardCharsets.US_ASCII));
			return BASE64_URL.encodeToString(hash);
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 não disponível", e);
		}
	}

	/**
	 * Gera um valor aleatório base64url sem padding para o parâmetro
	 * {@code state}.
	 */
	public static String state() {
		return randomToken();
	}

	/**
	 * Gera um valor aleatório base64url sem padding para o parâmetro
	 * {@code nonce}.
	 */
	public static String nonce() {
		return randomToken();
	}

	private static String randomToken() {
		byte[] bytes = new byte[RANDOM_BYTES];
		RANDOM.nextBytes(bytes);
		return BASE64_URL.encodeToString(bytes);
	}
}
