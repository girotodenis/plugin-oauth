package com.dsg.nexusmod.oauth.storage;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Cifra dados da sessão com AES-256/GCM, derivando a chave do material do
 * dispositivo via PBKDF2WithHmacSHA256.
 */
public final class SessionCipher {

	public static final String KDF_ALGORITHM = "PBKDF2WithHmacSHA256";
	public static final String TRANSFORMATION = "AES/GCM/NoPadding";
	public static final int MIN_ITERATIONS = 210_000;
	public static final int DEFAULT_ITERATIONS = MIN_ITERATIONS;
	public static final int SALT_BYTES = 16;
	public static final int IV_BYTES = 12;
	public static final int TAG_BITS = 128;
	public static final int MAX_ITERATIONS = 5_000_000;

	private static final int KEY_BITS = 256;

	private final char[] keyMaterial;
	private final int iterations;
	private final SecureRandom random;

	public SessionCipher(byte[] deviceMaterial) {
		this(deviceMaterial, DEFAULT_ITERATIONS);
	}

	public SessionCipher(byte[] deviceMaterial, int iterations) {
		if (deviceMaterial == null || deviceMaterial.length == 0) {
			throw new IllegalArgumentException("material do dispositivo não pode ser vazio");
		}
		validateIterations(iterations);
		this.keyMaterial = toChars(deviceMaterial);
		this.iterations = iterations;
		this.random = new SecureRandom();
	}

	public static void validateIterations(int iterations) {
		if (iterations < MIN_ITERATIONS) {
			throw new IllegalArgumentException("iterations deve ser no mínimo " + MIN_ITERATIONS);
		}
		if (iterations > MAX_ITERATIONS) {
			throw new IllegalArgumentException("iterations deve ser no máximo " + MAX_ITERATIONS);
		}
	}

	public int iterations() {
		return iterations;
	}

	public byte[] newSalt() {
		byte[] salt = new byte[SALT_BYTES];
		random.nextBytes(salt);
		return salt;
	}

	/**
	 * Cifra o texto plano e devolve {@code iv + ciphertext} (com tag GCM no
	 * final).
	 */
	public byte[] encrypt(byte[] plaintext, byte[] salt) {
		if (plaintext == null) {
			throw new IllegalArgumentException("plaintext não pode ser nulo");
		}
		validateSalt(salt);
		byte[] iv = new byte[IV_BYTES];
		random.nextBytes(iv);
		try {
			SecretKey key = deriveKey(salt, iterations);
			Cipher cipher = Cipher.getInstance(TRANSFORMATION);
			cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
			byte[] ciphertext = cipher.doFinal(plaintext);
			byte[] output = new byte[iv.length + ciphertext.length];
			System.arraycopy(iv, 0, output, 0, iv.length);
			System.arraycopy(ciphertext, 0, output, iv.length, ciphertext.length);
			return output;
		} catch (GeneralSecurityException e) {
			throw new SessionCryptoException("Falha ao cifrar sessão", e);
		}
	}

	/**
	 * Decifra {@code iv + ciphertext} usando o número de iterações configurado.
	 */
	public byte[] decrypt(byte[] payload, byte[] salt) {
		return decrypt(payload, salt, iterations);
	}

	/**
	 * Decifra {@code iv + ciphertext} usando o número de iterações informado
	 * (registrado no arquivo da sessão).
	 */
	public byte[] decrypt(byte[] payload, byte[] salt, int iterations) {
		if (payload == null || payload.length <= IV_BYTES) {
			throw new SessionCryptoException("Conteúdo cifrado inválido", null);
		}
		validateSalt(salt);
		validateIterations(iterations);
		try {
			byte[] iv = Arrays.copyOfRange(payload, 0, IV_BYTES);
			byte[] ciphertext = Arrays.copyOfRange(payload, IV_BYTES, payload.length);
			SecretKey key = deriveKey(salt, iterations);
			Cipher cipher = Cipher.getInstance(TRANSFORMATION);
			cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
			return cipher.doFinal(ciphertext);
		} catch (GeneralSecurityException e) {
			throw new SessionCryptoException("Falha ao decifrar sessão", e);
		}
	}

	private SecretKey deriveKey(byte[] salt, int currentIterations) throws GeneralSecurityException {
		PBEKeySpec spec = new PBEKeySpec(keyMaterial, salt, currentIterations, KEY_BITS);
		try {
			SecretKeyFactory factory = SecretKeyFactory.getInstance(KDF_ALGORITHM);
			byte[] encoded = factory.generateSecret(spec).getEncoded();
			try {
				return new SecretKeySpec(encoded, "AES");
			} finally {
				Arrays.fill(encoded, (byte) 0);
			}
		} finally {
			spec.clearPassword();
		}
	}

	private static void validateSalt(byte[] salt) {
		if (salt == null || salt.length != SALT_BYTES) {
			throw new IllegalArgumentException("salt deve ter " + SALT_BYTES + " bytes");
		}
	}

	private static char[] toChars(byte[] bytes) {
		char[] chars = new char[bytes.length];
		for (int i = 0; i < bytes.length; i++) {
			chars[i] = (char) (bytes[i] & 0xFF);
		}
		return chars;
	}
}
