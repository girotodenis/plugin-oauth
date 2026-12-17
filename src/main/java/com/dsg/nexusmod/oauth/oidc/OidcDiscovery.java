package com.dsg.nexusmod.oauth.oidc;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;

import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.json.JsonValue;
import com.dsg.nexusmod.oauth.json.Json;

/**
 * Descoberta OIDC ({@code GET {issuer}/.well-known/openid-configuration}) com
 * cache em memória por issuer.
 */
public class OidcDiscovery {

	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
	private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);

	private final HttpClient httpClient;
	private final ConcurrentHashMap<String, CompletableFuture<OidcMetadata>> cache = new ConcurrentHashMap<>();

	public OidcDiscovery() {
		this(HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT).followRedirects(HttpClient.Redirect.NORMAL).build());
	}

	public OidcDiscovery(HttpClient httpClient) {
		if (httpClient == null) {
			throw new IllegalArgumentException("httpClient não pode ser nulo");
		}
		this.httpClient = httpClient;
	}

	/**
	 * Descobre os metadados OIDC do issuer, reutilizando o resultado em cache
	 * quando já descoberto com sucesso.
	 *
	 * @param issuerUrl URL do issuer (ex.: {@code https://host/realms/nome})
	 * @return futuro com os metadados; erros chegam como exceção
	 */
	public CompletableFuture<OidcMetadata> discover(String issuerUrl) {
		String normalized;
		try {
			normalized = validateIssuerUrl(issuerUrl);
		} catch (OAuthException e) {
			return CompletableFuture.failedFuture(e);
		}

		CompletableFuture<OidcMetadata> existing = cache.get(normalized);
		if (existing != null) {
			return existing;
		}
		CompletableFuture<OidcMetadata> created = new CompletableFuture<>();
		existing = cache.putIfAbsent(normalized, created);
		if (existing != null) {
			return existing;
		}
		fetch(normalized).whenComplete((metadata, error) -> {
			if (error != null) {
				cache.remove(normalized, created);
				created.completeExceptionally(toOAuthException(error));
			} else {
				created.complete(metadata);
			}
		});
		return created;
	}

	private CompletableFuture<OidcMetadata> fetch(String issuer) {
		URI wellKnown;
		try {
			wellKnown = new URI(issuer + "/.well-known/openid-configuration");
		} catch (URISyntaxException e) {
			return CompletableFuture.failedFuture(new OAuthException("invalid_request", "URL de discovery inválida", e));
		}
		HttpRequest request = HttpRequest.newBuilder(wellKnown)
				.timeout(REQUEST_TIMEOUT)
				.header("Accept", "application/json")
				.GET()
				.build();
		return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
				.thenApply(response -> parseResponse(issuer, response));
	}

	private OidcMetadata parseResponse(String expectedIssuer, HttpResponse<String> response) {
		int status = response.statusCode();
		if (status < 200 || status >= 300) {
			throw new OAuthException("network_error",
					"Falha ao consultar discovery OIDC (HTTP " + status + ")", status);
		}
		JsonObject object;
		try {
			JsonValue value = Json.parse(response.body());
			if (!(value instanceof JsonObject parsed)) {
				throw new OAuthException("invalid_request", "Resposta de discovery OIDC não é um objeto JSON");
			}
			object = parsed;
		} catch (IllegalArgumentException e) {
			throw new OAuthException("invalid_request", "Resposta de discovery OIDC inválida: " + e.getMessage(), e);
		}

		String issuer = requireString(object, "issuer");
		if (!normalizeTrailingSlash(issuer).equals(expectedIssuer)) {
			throw new OAuthException("invalid_request",
					"issuer retornado pelo discovery (" + issuer + ") difere do configurado (" + expectedIssuer + ")");
		}
		URI authorizationEndpoint = requireUri(object, "authorization_endpoint");
		URI tokenEndpoint = requireUri(object, "token_endpoint");
		URI revocationEndpoint = optionalUri(object, "revocation_endpoint");
		URI endSessionEndpoint = optionalUri(object, "end_session_endpoint");
		URI userInfoEndpoint = optionalUri(object, "userinfo_endpoint");
		return new OidcMetadata(normalizeTrailingSlash(issuer), authorizationEndpoint, tokenEndpoint,
				revocationEndpoint, endSessionEndpoint, userInfoEndpoint);
	}

	private static String requireString(JsonObject object, String key) {
		Optional<String> value = object.getString(key);
		if (value.isEmpty() || value.get().isBlank()) {
			throw new OAuthException("invalid_request", "Campo obrigatório ausente no discovery: " + key);
		}
		return value.get();
	}

	private static URI requireUri(JsonObject object, String key) {
		String raw = requireString(object, key);
		try {
			URI uri = new URI(raw);
			if (uri.getScheme() == null || uri.getHost() == null) {
				throw new OAuthException("invalid_request", "Endpoint inválido no discovery: " + key);
			}
			return uri;
		} catch (URISyntaxException e) {
			throw new OAuthException("invalid_request", "Endpoint inválido no discovery: " + key, e);
		}
	}

	private static URI optionalUri(JsonObject object, String key) {
		Optional<String> value = object.getString(key);
		if (value.isEmpty() || value.get().isBlank()) {
			return null;
		}
		try {
			return new URI(value.get());
		} catch (URISyntaxException e) {
			throw new OAuthException("invalid_request", "Endpoint inválido no discovery: " + key, e);
		}
	}

	private static String validateIssuerUrl(String issuerUrl) {
		if (issuerUrl == null || issuerUrl.isBlank()) {
			throw new OAuthException("invalid_request", "issuerUrl não pode ser vazio");
		}
		String trimmed = normalizeTrailingSlash(issuerUrl.trim());
		URI uri;
		try {
			uri = new URI(trimmed);
		} catch (URISyntaxException e) {
			throw new OAuthException("invalid_request", "issuerUrl inválido: " + issuerUrl, e);
		}
		String scheme = uri.getScheme();
		String host = uri.getHost();
		if (scheme == null || host == null || host.isBlank()) {
			throw new OAuthException("invalid_request", "issuerUrl inválido: " + issuerUrl);
		}
		boolean https = "https".equalsIgnoreCase(scheme);
		boolean localDev = "http".equalsIgnoreCase(scheme)
				&& ("localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host));
		if (!https && !localDev) {
			throw new OAuthException("invalid_request",
					"issuerUrl deve usar HTTPS (HTTP permitido apenas para localhost/127.0.0.1): " + issuerUrl);
		}
		return trimmed;
	}

	static String normalizeTrailingSlash(String value) {
		String result = value == null ? "" : value.trim();
		while (result.endsWith("/")) {
			result = result.substring(0, result.length() - 1);
		}
		return result;
	}

	private static OAuthException toOAuthException(Throwable error) {
		Throwable cause = error;
		while (cause instanceof CompletionException && cause.getCause() != null) {
			cause = cause.getCause();
		}
		if (cause instanceof OAuthException oauth) {
			return oauth;
		}
		return new OAuthException("network_error",
				"Falha de rede ao consultar discovery OIDC: " + (cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage()),
				cause);
	}
}
