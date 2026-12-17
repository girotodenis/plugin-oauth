package com.dsg.nexusmod.oauth.session;

import com.dsg.nexusmod.oauth.model.OAuthUser;

/**
 * Transição de estado da sessão OAuth. {@code lastError} é uma mensagem curta
 * para exibição na UI, sem tokens.
 */
public record StateChange(SessionState state, OAuthUser user, String lastError) {
}
