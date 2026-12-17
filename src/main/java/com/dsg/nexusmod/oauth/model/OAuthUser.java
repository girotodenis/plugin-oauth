package com.dsg.nexusmod.oauth.model;

/**
 * Dados públicos do usuário autenticado extraídos do {@code id_token}.
 */
public record OAuthUser(String subject, String displayName, String email) {
}
