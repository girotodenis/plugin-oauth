package com.dsg.nexusmod.oauth.pkce;

import com.dsg.nexusmod.oauth.oidc.OidcMetadata;
import com.dsg.nexusmod.oauth.token.TokenResponse;

/**
 * Resultado do fluxo Authorization Code + PKCE: tokens obtidos, nonce enviado
 * na autorização (para validar o {@code id_token}) e metadados do provedor.
 */
public record PkceResult(TokenResponse tokens, String nonce, OidcMetadata metadata) {
}
