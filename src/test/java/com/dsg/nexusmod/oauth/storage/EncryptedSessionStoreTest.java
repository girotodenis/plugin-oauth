package com.dsg.nexusmod.oauth.storage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.oauth.json.Json;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.session.SessionSnapshot;

class EncryptedSessionStoreTest {

	private static final DeviceIdentity IDENTITY = () -> "device-a|user-a|/home/a".getBytes(StandardCharsets.UTF_8);

	@TempDir
	Path tempDir;

	@Test
	void roundTripPreservesAllFieldsAndUser() {
		Path file = tempDir.resolve("secrets").resolve("oauth-session.enc");
		EncryptedSessionStore store = new EncryptedSessionStore(file, IDENTITY);
		SessionSnapshot snapshot = new SessionSnapshot("access-token-secret", "Bearer",
				Instant.parse("2026-12-17T15:00:00Z"), List.of("openid", "profile", "email"),
				"refresh-token-secret", "id-token-secret",
				new OAuthUser("sub-1", "Usuário Teste", "usuario@example.com"));

		store.save(snapshot);
		Optional<SessionSnapshot> loaded = store.load();

		assertTrue(Files.exists(file));
		assertEquals(Optional.of(snapshot), loaded);
		assertEquals(new OAuthUser("sub-1", "Usuário Teste", "usuario@example.com"), loaded.orElseThrow().user());
	}

	@Test
	void fileContainsOnlyCiphertextMetadataAndNoPlaintextTokens() throws Exception {
		Path file = tempDir.resolve("secrets").resolve("oauth-session.enc");
		EncryptedSessionStore store = new EncryptedSessionStore(file, IDENTITY);
		SessionSnapshot snapshot = new SessionSnapshot("access-token-secret", "Bearer",
				Instant.parse("2026-12-17T15:00:00Z"), List.of("openid"),
				"refresh-token-secret", "id-token-secret",
				new OAuthUser("sub-1", "Usuário Teste", "usuario@example.com"));

		store.save(snapshot);

		String text = Files.readString(file, StandardCharsets.UTF_8);
		JsonObject document = (JsonObject) Json.parse(text);
		assertEquals(1, document.getNumber("version").orElseThrow().intValueExact());
		assertEquals(SessionCipher.KDF_ALGORITHM, document.getString("kdf").orElseThrow());
		assertEquals(SessionCipher.MIN_ITERATIONS,
				document.getNumber("iterations").orElseThrow().intValueExact());
		assertNotNull(document.getString("salt").orElseThrow());
		assertNotNull(document.getString("iv").orElseThrow());
		assertNotNull(document.getString("ciphertext").orElseThrow());
		assertFalse(text.contains("access-token-secret"));
		assertFalse(text.contains("refresh-token-secret"));
		assertFalse(text.contains("id-token-secret"));
		assertFalse(text.contains("usuario@example.com"));
	}

	@Test
	void corruptedJsonIsRemovedAndLoadsEmpty() throws Exception {
		Path file = tempDir.resolve("secrets").resolve("oauth-session.enc");
		Files.createDirectories(file.getParent());
		Files.writeString(file, "{not valid json", StandardCharsets.UTF_8);
		EncryptedSessionStore store = new EncryptedSessionStore(file, IDENTITY);

		assertTrue(store.load().isEmpty());
		assertFalse(Files.exists(file));
	}

	@Test
	void tamperedCiphertextIsRemovedAndLoadsEmpty() throws Exception {
		Path file = tempDir.resolve("secrets").resolve("oauth-session.enc");
		EncryptedSessionStore store = new EncryptedSessionStore(file, IDENTITY);
		store.save(new SessionSnapshot("access-token-secret", "Bearer", Instant.parse("2026-12-17T15:00:00Z"),
				List.of("openid"), "refresh-token-secret", null, new OAuthUser("sub", "User", "a@b.c")));

		JsonObject document = (JsonObject) Json.parse(Files.readString(file, StandardCharsets.UTF_8));
		byte[] ciphertext = java.util.Base64.getDecoder().decode(document.getString("ciphertext").orElseThrow());
		ciphertext[0] ^= 0xFF;
		JsonObject tampered = JsonObject.builder()
				.put("version", java.math.BigDecimal.valueOf(1))
				.put("kdf", SessionCipher.KDF_ALGORITHM)
				.put("iterations", document.getNumber("iterations").orElseThrow())
				.put("salt", document.getString("salt").orElseThrow())
				.put("iv", document.getString("iv").orElseThrow())
				.put("ciphertext", java.util.Base64.getEncoder().encodeToString(ciphertext))
				.build();
		Files.writeString(file, Json.write(tampered), StandardCharsets.UTF_8);

		assertTrue(store.load().isEmpty());
		assertFalse(Files.exists(file));
	}

	@Test
	void unknownVersionIsRemovedAndLoadsEmpty() throws Exception {
		Path file = tempDir.resolve("secrets").resolve("oauth-session.enc");
		EncryptedSessionStore store = new EncryptedSessionStore(file, IDENTITY);
		store.save(new SessionSnapshot("access-token-secret", "Bearer", Instant.parse("2026-12-17T15:00:00Z"),
				List.of("openid"), "refresh-token-secret", null, null));

		JsonObject document = (JsonObject) Json.parse(Files.readString(file, StandardCharsets.UTF_8));
		JsonObject futureVersion = JsonObject.builder()
				.put("version", java.math.BigDecimal.valueOf(99))
				.put("kdf", document.getString("kdf").orElseThrow())
				.put("iterations", document.getNumber("iterations").orElseThrow())
				.put("salt", document.getString("salt").orElseThrow())
				.put("iv", document.getString("iv").orElseThrow())
				.put("ciphertext", document.getString("ciphertext").orElseThrow())
				.build();
		Files.writeString(file, Json.write(futureVersion), StandardCharsets.UTF_8);

		assertTrue(store.load().isEmpty());
		assertFalse(Files.exists(file));
	}

	@Test
	void differentDeviceMaterialDoesNotDecrypt() {
		Path file = tempDir.resolve("secrets").resolve("oauth-session.enc");
		EncryptedSessionStore first = new EncryptedSessionStore(file, IDENTITY);
		first.save(new SessionSnapshot("access-token-secret", "Bearer", Instant.parse("2026-12-17T15:00:00Z"),
				List.of("openid"), "refresh-token-secret", null, null));

		DeviceIdentity other = () -> "device-a|user-b|/home/a".getBytes(StandardCharsets.UTF_8);
		EncryptedSessionStore second = new EncryptedSessionStore(file, other);

		assertTrue(second.load().isEmpty());
		assertFalse(Files.exists(file));
	}

	@Test
	void defaultIdentityChangesWithUsernameAndAppHome() {
		Path homeA = tempDir.resolve("home-a");
		Path homeB = tempDir.resolve("home-b");
		Path file = tempDir.resolve("secrets").resolve("oauth-session.enc");
		String originalUser = System.getProperty("user.name");
		try {
			System.setProperty("user.name", "user-one");
			EncryptedSessionStore store = new EncryptedSessionStore(file, DeviceIdentity.forAppHome(homeA));
			store.save(new SessionSnapshot("access-token-secret", "Bearer", Instant.parse("2026-12-17T15:00:00Z"),
					List.of("openid"), "refresh-token-secret", null, null));

			System.setProperty("user.name", "user-two");
			assertTrue(new EncryptedSessionStore(file, DeviceIdentity.forAppHome(homeA)).load().isEmpty());

			store.save(new SessionSnapshot("access-token-secret", "Bearer", Instant.parse("2026-12-17T15:00:00Z"),
					List.of("openid"), "refresh-token-secret", null, null));
			System.setProperty("user.name", "user-two");
			assertTrue(new EncryptedSessionStore(file, DeviceIdentity.forAppHome(homeB)).load().isEmpty());
		} finally {
			if (originalUser == null) {
				System.clearProperty("user.name");
			} else {
				System.setProperty("user.name", originalUser);
			}
		}
	}

	@Test
	void saveRemovesTemporaryFileWhenMoveFails() throws Exception {
		Path dir = tempDir.resolve("secrets");
		Path file = dir.resolve("oauth-session.enc");
		Files.createDirectories(file);
		Files.writeString(file.resolve("occupied"), "x", StandardCharsets.UTF_8);
		EncryptedSessionStore store = new EncryptedSessionStore(file, IDENTITY);

		org.junit.jupiter.api.Assertions.assertThrows(java.io.UncheckedIOException.class,
				() -> store.save(new SessionSnapshot("access-token-secret", "Bearer",
						Instant.parse("2026-12-17T15:00:00Z"), List.of("openid"), "refresh-token-secret", null,
						null)));

		try (var listing = Files.list(dir)) {
			assertFalse(listing.anyMatch(path -> path.getFileName().toString().endsWith(".tmp")));
		}
	}

	@Test
	void clearIsIdempotentAndLeavesNoTemporaryFiles() throws Exception {
		Path dir = tempDir.resolve("secrets");
		Path file = dir.resolve("oauth-session.enc");
		EncryptedSessionStore store = new EncryptedSessionStore(file, IDENTITY);

		store.clear();
		store.clear();
		store.save(new SessionSnapshot("access-token-secret", "Bearer", Instant.parse("2026-12-17T15:00:00Z"),
				List.of("openid"), "refresh-token-secret", null, null));

		try (var listing = Files.list(dir)) {
			assertEquals(List.of(file), listing.toList());
		}
		if (Files.getFileAttributeView(file, PosixFileAttributeView.class) != null) {
			assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
			assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(dir)));
		}

		store.clear();
		assertFalse(Files.exists(file));
		store.clear();
		assertFalse(Files.exists(file));
		try (var listing = Files.list(dir)) {
			assertTrue(listing.findAny().isEmpty());
		}
	}
}
