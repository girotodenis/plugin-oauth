package com.dsg.nexusmod.oauth.ui;

import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.regex.Pattern;

import com.dsg.nexusmod.oauth.oidc.OAuthException;

/**
 * Converte falhas de autenticação em mensagens amigáveis para exibição na UI,
 * removendo qualquer token ou segredo por precaução.
 */
final class AuthErrorMessages {

	static final String DEFAULT_ERROR = "Falha ao autenticar. Tente novamente.";

	private static final Pattern BEARER_PATTERN = Pattern.compile("(?i)Bearer\\s+[A-Za-z0-9._~+/-]+=*");
	private static final Pattern PARAM_PATTERN = Pattern.compile(
			"(?i)(access_token|refresh_token|id_token|token|code|code_verifier|client_secret)=([^\\s&]+)");
	private static final Pattern JWT_PATTERN = Pattern
			.compile("eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*");

	private AuthErrorMessages() {
	}

	/**
	 * @return mensagem amigável, ou {@code null} quando o resultado é sucesso ou
	 *         cancelamento
	 */
	static String friendlyMessage(Throwable rawError) {
		if (rawError == null) {
			return null;
		}
		Throwable error = unwrap(rawError);
		if (error instanceof CancellationException) {
			return null;
		}
		if (error instanceof OAuthException oauth) {
			if ("cancelled".equals(oauth.error())) {
				return null;
			}
			String message = oauth.getMessage();
			if (hasText(message)) {
				return sanitize(message);
			}
			return switch (oauth.error()) {
				case "not_configured" -> "OAuth não configurado. Verifique as configurações do plugin.";
				case "network_error" -> "Falha de rede ao autenticar. Verifique sua conexão e tente novamente.";
				case "invalid_grant" -> "Sessão inválida. Tente entrar novamente.";
				case "invalid_request" -> "Solicitação de autenticação inválida.";
				default -> DEFAULT_ERROR;
			};
		}
		String message = error == null ? null : error.getMessage();
		return hasText(message) ? sanitize(message) : DEFAULT_ERROR;
	}

	static String sanitize(String message) {
		if (message == null) {
			return null;
		}
		String sanitized = BEARER_PATTERN.matcher(message).replaceAll("Bearer ***");
		sanitized = PARAM_PATTERN.matcher(sanitized).replaceAll("$1=***");
		sanitized = JWT_PATTERN.matcher(sanitized).replaceAll("***");
		return sanitized;
	}

	static boolean hasText(String value) {
		return value != null && !value.isBlank();
	}

	private static Throwable unwrap(Throwable error) {
		Throwable cause = error;
		while ((cause instanceof CompletionException || cause instanceof ExecutionException)
				&& cause.getCause() != null) {
			cause = cause.getCause();
		}
		return cause;
	}
}
