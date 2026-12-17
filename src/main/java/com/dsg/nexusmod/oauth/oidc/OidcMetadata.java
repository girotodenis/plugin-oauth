package com.dsg.nexusmod.oauth.oidc;

import java.net.URI;

/**
 * Metadados do provedor OIDC obtidos em
 * {@code {issuer}/.well-known/openid-configuration}.
 */
public record OidcMetadata(
		String issuer,
		URI authorizationEndpoint,
		URI tokenEndpoint,
		URI revocationEndpoint,
		URI endSessionEndpoint,
		URI userInfoEndpoint) {
}
