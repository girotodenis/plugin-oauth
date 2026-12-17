package com.dsg.nexusmod.oauth.session;

import java.util.Optional;

/**
 * Persistência da sessão OAuth. Implementações podem lançar exceções de I/O
 * como {@link RuntimeException}; o gerenciador de sessão protege a sessão em
 * memória contra falhas de persistência.
 */
public interface SessionPersistence {

	Optional<SessionSnapshot> load();

	void save(SessionSnapshot snapshot);

	void clear();
}
