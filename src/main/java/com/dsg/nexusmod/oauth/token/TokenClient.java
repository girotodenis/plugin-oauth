package com.dsg.nexusmod.oauth.token;

import java.io.IOException;
import java.math.BigDecimal;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.oauth.json.Json;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.oidc.OidcMetadata;

/**
 * Cliente dos endpoints de token/revogação do provedor OIDC para client
 * público (sem {@code client_secret}).
 */
public class TokenClient {

	private static final Logger log = LoggerFactory.getLogger(TokenClient.class);
	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
	private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);

	private final HttpClient httpClient;
	private final Clock clock;

	public TokenClient() {
		this(HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT).followRedirects(HttpClient.Redirect.NORMAL).build(),
				Clock.systemUTC());
	}

	public TokenClient(HttpClient httpClient, Clock clock) {
		if (httpClient == null) {
			throw new IllegalArgumentException("httpClient não pode ser nulo");
		}
		if (clock == null) {
			throw new IllegalArgumentException("clock não pode ser nulo");
		}
		this.httpClient = httpClient;
		this.clock = clock;
	}

	/**
	 * Troca o authorization code por tokens ({@code grant_type=authorization_code},
	 * PKCE, sem {@code client_secret}).
	 */
	public TokenResponse exchangeCode(OidcMetadata metadata, String clientId, String redirectUri, String code,
			String codeVerifier) {
		return exchangeCode(metadata, clientId, null, redirectUri, code, codeVerifier);
	}

	public TokenResponse exchangeCode(OidcMetadata metadata, String clientId, String clientSecret, String redirectUri,
			String code, String codeVerifier) {
		if (metadata == null || metadata.tokenEndpoint() == null) {
			throw new OAuthException("invalid_request", "Endpoint de token ausente nos metadados OIDC");
		}
		Map<String, String> form = new LinkedHashMap<>();
		form.put("grant_type", "authorization_code");
		putClientCredentials(form, clientId, clientSecret);
		form.put("redirect_uri", redirectUri);
		form.put("code", code);
		form.put("code_verifier", codeVerifier);
		return executeTokenRequest(metadata.tokenEndpoint(), form);
	}

	/**
	 * Obtém tokens direto com credenciais ({@code grant_type=password}, Direct
	 * Access Grants no Keycloak), sem navegador.
	 */
	public TokenResponse passwordGrant(OidcMetadata metadata, String clientId, String scope, String username,
			String password) {
		return passwordGrant(metadata, clientId, null, scope, username, password);
	}

	public TokenResponse passwordGrant(OidcMetadata metadata, String clientId, String clientSecret, String scope,
			String username, String password) {
		if (metadata == null || metadata.tokenEndpoint() == null) {
			throw new OAuthException("invalid_request", "Endpoint de token ausente nos metadados OIDC");
		}
		if (username == null || username.isBlank() || password == null || password.isEmpty()) {
			throw new OAuthException("invalid_request", "Usuário e senha são obrigatórios");
		}
		Map<String, String> form = new LinkedHashMap<>();
		form.put("grant_type", "password");
		putClientCredentials(form, clientId, clientSecret);
		form.put("username", username);
		form.put("password", password);
		if (scope != null && !scope.isBlank()) {
			form.put("scope", scope);
		}
		return executeTokenRequest(metadata.tokenEndpoint(), form);
	}

	/**
	 * Consulta o endpoint {@code userinfo} com o access token para obter a
	 * identidade quando o provedor não devolve {@code id_token}.
	 */
	public OAuthUser fetchUserInfo(OidcMetadata metadata, String accessToken) {
		if (metadata == null || metadata.userInfoEndpoint() == null) {
			throw new OAuthException("invalid_request", "Endpoint userinfo ausente nos metadados OIDC");
		}
		if (accessToken == null || accessToken.isBlank()) {
			throw new OAuthException("invalid_request", "Access token ausente para consultar userinfo");
		}
		HttpRequest request = HttpRequest.newBuilder(metadata.userInfoEndpoint())
				.timeout(REQUEST_TIMEOUT)
				.header("Authorization", "Bearer " + accessToken)
				.header("Accept", "application/json")
				.GET()
				.build();
		HttpResponse<String> response;
		try {
			response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new OAuthException("network_error", "Requisição de userinfo interrompida", e);
		} catch (IOException e) {
			throw new OAuthException("network_error", "Falha de rede ao consultar userinfo: " + e.getMessage(), e);
		}
		int status = response.statusCode();
		String body = response.body() == null ? "" : response.body();
		if (status < 200 || status >= 300) {
			throw new OAuthException(status >= 500 || status == 429 ? "network_error" : "invalid_request",
					"Endpoint userinfo retornou HTTP " + status, status);
		}
		JsonObject object = parseJsonObject(body, "Resposta do endpoint userinfo inválida");
		String subject = object.getString("sub").filter(s -> !s.isBlank())
				.orElseThrow(() -> new OAuthException("invalid_request", "Resposta de userinfo sem sub"));
		String email = object.getString("email").filter(s -> !s.isBlank()).orElse(null);
		String name = firstNonBlank(object.getString("name").orElse(null),
				object.getString("preferred_username").orElse(null), email, subject);
		return new OAuthUser(subject, name, email);
	}

	/**
	 * Renova tokens com {@code grant_type=refresh_token}.
	 */
	public TokenResponse refresh(OidcMetadata metadata, String clientId, String refreshToken) {
		return refresh(metadata, clientId, null, refreshToken);
	}

	public TokenResponse refresh(OidcMetadata metadata, String clientId, String clientSecret, String refreshToken) {
		if (metadata == null || metadata.tokenEndpoint() == null) {
			throw new OAuthException("invalid_request", "Endpoint de token ausente nos metadados OIDC");
		}
		Map<String, String> form = new LinkedHashMap<>();
		form.put("grant_type", "refresh_token");
		putClientCredentials(form, clientId, clientSecret);
		form.put("refresh_token", refreshToken);
		return executeTokenRequest(metadata.tokenEndpoint(), form);
	}

	/**
	 * Revoga um token (best-effort): ausência de endpoint ou falhas são
	 * ignoradas, sem lançar exceção e sem logar o token.
	 */
	public void revoke(OidcMetadata metadata, String clientId, String token, String tokenTypeHint) {
		revoke(metadata, clientId, null, token, tokenTypeHint);
	}

	public void revoke(OidcMetadata metadata, String clientId, String clientSecret, String token,
			String tokenTypeHint) {
		if (metadata == null || metadata.revocationEndpoint() == null || token == null || token.isBlank()) {
			return;
		}
		Map<String, String> form = new LinkedHashMap<>();
		form.put("token", token);
		if (tokenTypeHint != null && !tokenTypeHint.isBlank()) {
			form.put("token_type_hint", tokenTypeHint);
		}
		putClientCredentials(form, clientId, clientSecret);
		try {
			HttpRequest request = formRequest(metadata.revocationEndpoint(), form);
			HttpResponse<String> response = httpClient.send(request,
					HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
			if (response.statusCode() < 200 || response.statusCode() >= 300) {
				log.debug("Revogação de token retornou HTTP {}", response.statusCode());
			}
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			log.debug("Revogação de token interrompida");
		} catch (IOException | RuntimeException e) {
			log.debug("Falha ao revogar token: {}", e.getClass().getSimpleName());
		}
	}

	private TokenResponse executeTokenRequest(URI endpoint, Map<String, String> form) {
		HttpRequest request = formRequest(endpoint, form);
		HttpResponse<String> response;
		try {
			response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new OAuthException("network_error", "Requisição de token interrompida", e);
		} catch (IOException e) {
			throw new OAuthException("network_error", "Falha de rede ao solicitar token: " + e.getMessage(), e);
		}
		return parseTokenResponse(response);
	}

	private HttpRequest formRequest(URI endpoint, Map<String, String> form) {
		return HttpRequest.newBuilder(endpoint)
				.timeout(REQUEST_TIMEOUT)
				.header("Content-Type", "application/x-www-form-urlencoded")
				.header("Accept", "application/json")
				.POST(HttpRequest.BodyPublishers.ofString(encodeForm(form), StandardCharsets.UTF_8))
				.build();
	}

	private TokenResponse parseTokenResponse(HttpResponse<String> response) {
		int status = response.statusCode();
		String body = response.body() == null ? "" : response.body();
		if (status < 200 || status >= 300) {
			throw parseErrorResponse(status, body);
		}
		JsonObject object = parseJsonObject(body, "Resposta do endpoint de token inválida");
		String accessToken = object.getString("access_token").filter(s -> !s.isBlank())
				.orElseThrow(() -> new OAuthException("invalid_request",
						"Resposta do endpoint de token sem access_token"));
		BigDecimal expires = object.getNumber("expires_in")
				.orElseThrow(() -> new OAuthException("invalid_request",
						"Resposta do endpoint de token sem expires_in"));
		long expiresInSeconds;
		try {
			expiresInSeconds = expires.longValueExact();
		} catch (ArithmeticException e) {
			throw new OAuthException("invalid_request", "expires_in inválido na resposta do endpoint de token");
		}
		if (expiresInSeconds < 0) {
			throw new OAuthException("invalid_request", "expires_in negativo na resposta do endpoint de token");
		}
		String tokenType = object.getString("token_type").filter(s -> !s.isBlank()).orElse("Bearer");
		String refreshToken = object.getString("refresh_token").filter(s -> !s.isBlank()).orElse(null);
		String idToken = object.getString("id_token").filter(s -> !s.isBlank()).orElse(null);
		String scope = object.getString("scope").filter(s -> !s.isBlank()).orElse(null);
		Instant expiresAt = clock.instant().plusSeconds(expiresInSeconds);
		return new TokenResponse(tokenType, accessToken, refreshToken, idToken, expiresInSeconds, scope, expiresAt);
	}

	private OAuthException parseErrorResponse(int status, String body) {
		String error = null;
		String description = null;
		try {
			JsonObject object = parseJsonObject(body, "erro");
			error = object.getString("error").filter(s -> !s.isBlank()).orElse(null);
			description = object.getString("error_description").filter(s -> !s.isBlank()).orElse(null);
		} catch (OAuthException ignored) {
			// corpo não é JSON; usa mensagem genérica com status
		}
		if (error == null) {
			error = status >= 500 || status == 429 ? "network_error" : "invalid_request";
		}
		String message = description != null ? description : "Endpoint de token retornou HTTP " + status;
		return new OAuthException(error, message, status);
	}

	private static JsonObject parseJsonObject(String body, String context) {
		try {
			if (!(Json.parse(body) instanceof JsonObject object)) {
				throw new OAuthException("invalid_request", context + ": corpo não é um objeto JSON");
			}
			return object;
		} catch (IllegalArgumentException e) {
			throw new OAuthException("invalid_request", context + ": " + e.getMessage(), e);
		}
	}

	private static String firstNonBlank(String... candidates) {
		for (String candidate : candidates) {
			if (candidate != null && !candidate.isBlank()) {
				return candidate;
			}
		}
		return null;
	}

	private static void putClientCredentials(Map<String, String> form, String clientId, String clientSecret) {
		form.put("client_id", clientId);
		if (clientSecret != null && !clientSecret.isBlank()) {
			form.put("client_secret", clientSecret);
		}
	}

	private static String encodeForm(Map<String, String> form) {
		StringBuilder out = new StringBuilder();
		for (Map.Entry<String, String> entry : form.entrySet()) {
			if (entry.getValue() == null) {
				continue;
			}
			if (out.length() > 0) {
				out.append('&');
			}
			out.append(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8))
					.append('=')
					.append(URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
		}
		return out.toString();
	}
}
