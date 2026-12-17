package com.dsg.nexusmod.oauth.storage;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.dsg.nexusmod.json.JsonArray;
import com.dsg.nexusmod.json.JsonNull;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.json.JsonString;
import com.dsg.nexusmod.json.JsonValue;
import com.dsg.nexusmod.oauth.json.Json;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.session.SessionPersistence;
import com.dsg.nexusmod.oauth.session.SessionSnapshot;

/**
 * Persistência criptografada da sessão OAuth em arquivo JSON, usando
 * AES-256/GCM com chave derivada do material do dispositivo.
 */
public final class EncryptedSessionStore implements SessionPersistence {

	private static final Logger log = LoggerFactory.getLogger(EncryptedSessionStore.class);

	private static final int FORMAT_VERSION = 1;

	private final Path file;
	private final DeviceIdentity deviceIdentity;
	private final Clock clock;

	public EncryptedSessionStore(Path file, DeviceIdentity deviceIdentity) {
		this(file, deviceIdentity, Clock.systemUTC());
	}

	public EncryptedSessionStore(Path file, DeviceIdentity deviceIdentity, Clock clock) {
		this.file = Objects.requireNonNull(file, "file").toAbsolutePath().normalize();
		this.deviceIdentity = Objects.requireNonNull(deviceIdentity, "deviceIdentity");
		this.clock = clock == null ? Clock.systemUTC() : clock;
	}

	@Override
	public synchronized Optional<SessionSnapshot> load() {
		String text;
		try {
			text = Files.readString(file, StandardCharsets.UTF_8);
		} catch (NoSuchFileException e) {
			return Optional.empty();
		} catch (IOException e) {
			log.warn("Falha ao ler sessão OAuth persistida; arquivo será removido: {}",
					e.getClass().getSimpleName());
			deleteQuietly();
			return Optional.empty();
		}
		try {
			return Optional.of(decodeFile(text));
		} catch (RuntimeException e) {
			log.warn("Sessão OAuth persistida inválida; arquivo será removido: {}", e.getClass().getSimpleName());
			deleteQuietly();
			return Optional.empty();
		}
	}

	@Override
	public synchronized void save(SessionSnapshot snapshot) {
		Objects.requireNonNull(snapshot, "snapshot");
		byte[] content = encodeFile(snapshot).getBytes(StandardCharsets.UTF_8);
		Path parent = file.getParent();
		Path temporary = null;
		try {
			if (parent != null) {
				Files.createDirectories(parent);
				applyPermissions(parent, "rwx------");
			}
			Path directory = parent == null ? Path.of(".").toAbsolutePath().normalize() : parent;
			temporary = Files.createTempFile(directory, file.getFileName().toString() + ".", ".tmp");
			applyPermissions(temporary, "rw-------");
			Files.write(temporary, content, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
			applyPermissions(temporary, "rw-------");
			try {
				Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
			} catch (AtomicMoveNotSupportedException | UnsupportedOperationException e) {
				Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING);
			}
			temporary = null;
		} catch (IOException e) {
			throw new UncheckedIOException("Falha ao gravar sessão OAuth", e);
		} finally {
			if (temporary != null) {
				try {
					Files.deleteIfExists(temporary);
				} catch (IOException e) {
					log.debug("Falha ao remover temporário de sessão OAuth: {}", e.getClass().getSimpleName());
				}
			}
		}
	}

	@Override
	public synchronized void clear() {
		try {
			Files.deleteIfExists(file);
		} catch (IOException e) {
			throw new UncheckedIOException("Falha ao remover sessão OAuth persistida", e);
		}
	}

	private String encodeFile(SessionSnapshot snapshot) {
		byte[] plaintext = encodeSnapshot(snapshot).getBytes(StandardCharsets.UTF_8);
		SessionCipher cipher = new SessionCipher(deviceIdentity.material());
		byte[] salt = cipher.newSalt();
		byte[] ivAndCiphertext = cipher.encrypt(plaintext, salt);
		byte[] iv = Arrays.copyOfRange(ivAndCiphertext, 0, SessionCipher.IV_BYTES);
		byte[] ciphertext = Arrays.copyOfRange(ivAndCiphertext, SessionCipher.IV_BYTES, ivAndCiphertext.length);
		JsonObject document = JsonObject.builder()
				.put("version", BigDecimal.valueOf(FORMAT_VERSION))
				.put("kdf", SessionCipher.KDF_ALGORITHM)
				.put("iterations", BigDecimal.valueOf(cipher.iterations()))
				.put("salt", Base64.getEncoder().encodeToString(salt))
				.put("iv", Base64.getEncoder().encodeToString(iv))
				.put("ciphertext", Base64.getEncoder().encodeToString(ciphertext))
				.build();
		return Json.write(document);
	}

	private SessionSnapshot decodeFile(String text) {
		JsonObject document = requireObject(Json.parse(text));
		int version = requireInt(document, "version");
		if (version != FORMAT_VERSION) {
			throw new IllegalArgumentException("versão desconhecida");
		}
		String kdf = requireString(document, "kdf");
		if (!SessionCipher.KDF_ALGORITHM.equals(kdf)) {
			throw new IllegalArgumentException("kdf desconhecido");
		}
		int iterations = requireInt(document, "iterations");
		SessionCipher.validateIterations(iterations);
		byte[] salt = decodeBase64(requireString(document, "salt"));
		byte[] iv = decodeBase64(requireString(document, "iv"));
		byte[] ciphertext = decodeBase64(requireString(document, "ciphertext"));
		if (salt.length != SessionCipher.SALT_BYTES || iv.length != SessionCipher.IV_BYTES
				|| ciphertext.length == 0) {
			throw new IllegalArgumentException("campos criptográficos inválidos");
		}
		byte[] payload = new byte[iv.length + ciphertext.length];
		System.arraycopy(iv, 0, payload, 0, iv.length);
		System.arraycopy(ciphertext, 0, payload, iv.length, ciphertext.length);
		SessionCipher cipher = new SessionCipher(deviceIdentity.material(), iterations);
		byte[] plaintext = cipher.decrypt(payload, salt, iterations);
		return decodeSnapshot(new String(plaintext, StandardCharsets.UTF_8));
	}

	private static String encodeSnapshot(SessionSnapshot snapshot) {
		JsonObject.Builder builder = JsonObject.builder()
				.put("accessToken", snapshot.accessToken())
				.put("tokenType", snapshot.tokenType())
				.put("expiresAt", snapshot.expiresAt().toString())
				.putStrings("scopes", snapshot.scopes())
				.put("refreshToken", snapshot.refreshToken())
				.put("idToken", snapshot.idToken());
		OAuthUser user = snapshot.user();
		if (user == null) {
			builder.put("user", JsonNull.INSTANCE);
		} else {
			builder.put("user", JsonObject.builder()
					.put("subject", user.subject())
					.put("displayName", user.displayName())
					.put("email", user.email())
					.build());
		}
		return Json.write(builder.build());
	}

	private static SessionSnapshot decodeSnapshot(String text) {
		JsonObject object = requireObject(Json.parse(text));
		String accessToken = requireString(object, "accessToken");
		String tokenType = optionalString(object, "tokenType");
		Instant expiresAt = Instant.parse(requireString(object, "expiresAt"));
		List<String> scopes = readStringList(object.get("scopes"));
		String refreshToken = optionalString(object, "refreshToken");
		String idToken = optionalString(object, "idToken");
		OAuthUser user = readUser(object.get("user"));
		return new SessionSnapshot(accessToken, tokenType, expiresAt, scopes, refreshToken, idToken, user);
	}

	private static OAuthUser readUser(JsonValue value) {
		if (value == null || value instanceof JsonNull) {
			return null;
		}
		if (!(value instanceof JsonObject object)) {
			throw new IllegalArgumentException("user inválido");
		}
		return new OAuthUser(optionalString(object, "subject"), optionalString(object, "displayName"),
				optionalString(object, "email"));
	}

	private static List<String> readStringList(JsonValue value) {
		if (value == null || value instanceof JsonNull) {
			return List.of();
		}
		if (!(value instanceof JsonArray array)) {
			throw new IllegalArgumentException("scopes inválido");
		}
		List<String> result = new ArrayList<>(array.size());
		for (JsonValue element : array.values()) {
			if (!(element instanceof JsonString string)) {
				throw new IllegalArgumentException("scope inválido");
			}
			result.add(string.value());
		}
		return result;
	}

	private static JsonObject requireObject(JsonValue value) {
		if (value instanceof JsonObject object) {
			return object;
		}
		throw new IllegalArgumentException("objeto JSON esperado");
	}

	private static String requireString(JsonObject object, String key) {
		return object.getString(key).orElseThrow(() -> new IllegalArgumentException("campo obrigatório ausente: " + key));
	}

	private static String optionalString(JsonObject object, String key) {
		JsonValue value = object.get(key);
		if (value == null || value instanceof JsonNull) {
			return null;
		}
		if (value instanceof JsonString string) {
			return string.value();
		}
		throw new IllegalArgumentException("campo textual inválido: " + key);
	}

	private static int requireInt(JsonObject object, String key) {
		BigDecimal value = object.getNumber(key)
				.orElseThrow(() -> new IllegalArgumentException("campo numérico ausente: " + key));
		try {
			return value.intValueExact();
		} catch (ArithmeticException e) {
			throw new IllegalArgumentException("campo numérico inválido: " + key, e);
		}
	}

	private static byte[] decodeBase64(String value) {
		try {
			return Base64.getDecoder().decode(value);
		} catch (IllegalArgumentException e) {
			throw new IllegalArgumentException("base64 inválido", e);
		}
	}

	private void deleteQuietly() {
		try {
			Files.deleteIfExists(file);
		} catch (IOException e) {
			log.debug("Falha ao remover sessão OAuth corrompida: {}", e.getClass().getSimpleName());
		}
	}

	private static void applyPermissions(Path path, String permissions) throws IOException {
		PosixFileAttributeView view = Files.getFileAttributeView(path, PosixFileAttributeView.class);
		if (view != null) {
			view.setPermissions(PosixFilePermissions.fromString(permissions));
		}
	}
}
