package com.dsg.nexusmod.oauth.storage;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

class SessionCipherTest {

	private static final byte[] MATERIAL = "device-material".getBytes(StandardCharsets.UTF_8);

	@Test
	void encryptDecryptRoundTripUsesRandomIv() {
		SessionCipher cipher = new SessionCipher(MATERIAL);
		byte[] salt = cipher.newSalt();
		byte[] plaintext = "sessão secreta".getBytes(StandardCharsets.UTF_8);

		byte[] first = cipher.encrypt(plaintext, salt);
		byte[] second = cipher.encrypt(plaintext, salt);

		assertFalse(java.util.Arrays.equals(first, second));
		assertArrayEquals(plaintext, cipher.decrypt(first, salt));
		assertArrayEquals(plaintext, cipher.decrypt(second, salt));
	}

	@Test
	void invalidTagFailsDecryption() {
		SessionCipher cipher = new SessionCipher(MATERIAL);
		byte[] salt = cipher.newSalt();
		byte[] encrypted = cipher.encrypt("conteúdo".getBytes(StandardCharsets.UTF_8), salt);
		encrypted[encrypted.length - 1] ^= 0x01;

		assertThrows(SessionCryptoException.class, () -> cipher.decrypt(encrypted, salt));
	}

	@Test
	void rejectsIterationsBelowMinimum() {
		assertThrows(IllegalArgumentException.class, () -> new SessionCipher(MATERIAL, 1));
	}
}
