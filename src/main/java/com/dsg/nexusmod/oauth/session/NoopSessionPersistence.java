package com.dsg.nexusmod.oauth.session;

import java.util.Optional;

/**
 * Persistência no-op usada enquanto a persistência criptografada não está
 * configurada.
 */
public final class NoopSessionPersistence implements SessionPersistence {

	@Override
	public Optional<SessionSnapshot> load() {
		return Optional.empty();
	}

	@Override
	public void save(SessionSnapshot snapshot) {
	}

	@Override
	public void clear() {
	}
}
