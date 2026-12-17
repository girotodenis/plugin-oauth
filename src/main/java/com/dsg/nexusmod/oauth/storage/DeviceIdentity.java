package com.dsg.nexusmod.oauth.storage;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Material de identidade estável da máquina/usuário usado para derivar a chave
 * da sessão OAuth persistida. O material existe apenas em memória e nunca deve
 * ser registrado em log.
 */
@FunctionalInterface
public interface DeviceIdentity {

	/**
	 * Caminhos locais consultados, em ordem, para obter o ID da máquina.
	 */
	List<Path> MACHINE_ID_FILES = List.of(Path.of("/etc/machine-id"), Path.of("/var/lib/dbus/machine-id"));

	/**
	 * Retorna o material de identidade do dispositivo.
	 *
	 * @return bytes do material, somente em memória
	 */
	byte[] material();

	/**
	 * Cria a identidade padrão combinando o ID da máquina, o usuário do sistema
	 * e o caminho absoluto de {@code appHome}.
	 *
	 * @param appHome diretório raiz da aplicação
	 * @return identidade padrão do dispositivo
	 */
	static DeviceIdentity forAppHome(Path appHome) {
		if (appHome == null) {
			throw new IllegalArgumentException("appHome não pode ser nulo");
		}
		Path normalizedHome = appHome.toAbsolutePath().normalize();
		return () -> {
			List<String> parts = new ArrayList<>(3);
			parts.add(machineIdentifier());
			parts.add(System.getProperty("user.name", ""));
			parts.add(normalizedHome.toString());
			String combined = String.join("\u001f", parts);
			return combined.getBytes(StandardCharsets.UTF_8);
		};
	}

	private static String machineIdentifier() {
		for (Path candidate : MACHINE_ID_FILES) {
			try {
				if (Files.isReadable(candidate)) {
					String value = Files.readString(candidate, StandardCharsets.UTF_8).trim();
					if (!value.isEmpty()) {
						return value;
					}
				}
			} catch (IOException ignored) {
				// tenta o próximo candidato
			}
		}
		String host = firstNonBlank(System.getenv("HOSTNAME"), System.getenv("COMPUTERNAME"));
		String osName = System.getProperty("os.name", "");
		return host + "|" + osName;
	}

	private static String firstNonBlank(String first, String second) {
		if (first != null && !first.isBlank()) {
			return first.trim();
		}
		if (second != null && !second.isBlank()) {
			return second.trim();
		}
		return "";
	}
}
