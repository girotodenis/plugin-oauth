package com.dsg.nexusmod.oauth.pkce;

import java.io.IOException;
import java.io.OutputStream;
import java.net.BindException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * Receptor HTTP local do callback OAuth, vinculado exclusivamente a
 * {@code 127.0.0.1} em uma porta fixa.
 */
public class LoopbackReceiver implements AutoCloseable {

	public static final Duration DEFAULT_TIMEOUT = Duration.ofMinutes(5);

	private static final String SUCCESS_HTML = """
			<!DOCTYPE html>
			<html lang="pt-BR">
			<head><meta charset="UTF-8"><title>Autenticação concluída</title></head>
			<body><h1>Autenticação concluída</h1>
			<p>Autenticação concluída. Você pode fechar esta janela.</p></body>
			</html>
			""";

	private final int port;
	private final HttpServer server;
	private final ExecutorService executor;
	private final AtomicBoolean started = new AtomicBoolean();
	private final AtomicBoolean stopped = new AtomicBoolean();

	public LoopbackReceiver(int port) {
		if (port < 1 || port > 65535) {
			throw new IllegalArgumentException("Porta inválida: " + port);
		}
		this.port = port;
		try {
			this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
		} catch (BindException e) {
			throw new OAuthException("network_error",
					"Não foi possível escutar na porta " + port + " (127.0.0.1): porta em uso", e);
		} catch (IOException e) {
			throw new OAuthException("network_error",
					"Não foi possível iniciar o servidor de callback na porta " + port + ": " + e.getMessage(), e);
		}
		this.executor = Executors.newSingleThreadExecutor(runnable -> {
			Thread thread = new Thread(runnable, "oauth-loopback-" + port);
			thread.setDaemon(true);
			return thread;
		});
	}

	public int port() {
		return port;
	}

	public String redirectUri() {
		return "http://127.0.0.1:" + port + "/callback";
	}

	/**
	 * Aguarda o primeiro callback em {@code /callback} por até 5 minutos.
	 */
	public CompletableFuture<CallbackResult> awaitCallback() {
		return awaitCallback(DEFAULT_TIMEOUT);
	}

	/**
	 * Inicia o servidor (uma única vez) e aguarda o callback. Primeiro
	 * callback encerra o servidor; timeout completa com
	 * {@link OAuthException} ({@code cancelled}); cancelamento do futuro
	 * completo encerra o servidor e conclui com {@code CancellationException}.
	 */
	public CompletableFuture<CallbackResult> awaitCallback(Duration timeout) {
		if (!started.compareAndSet(false, true)) {
			throw new IllegalStateException("LoopbackReceiver já iniciado");
		}
		Duration effectiveTimeout = timeout == null ? DEFAULT_TIMEOUT : timeout;
		CompletableFuture<CallbackResult> result = new CompletableFuture<>();
		server.createContext("/callback", exchange -> handleCallback(exchange, result));
		server.setExecutor(executor);
		server.start();

		result.whenComplete((ignored, error) -> stopAsync());
		CompletableFuture.delayedExecutor(Math.max(0, effectiveTimeout.toMillis()), TimeUnit.MILLISECONDS)
				.execute(() -> {
					if (result.completeExceptionally(new OAuthException("cancelled",
							"Tempo esgotado aguardando o retorno da autenticação no navegador"))) {
						stopAsync();
					}
				});
		return result;
	}

	@Override
	public void close() {
		stopAsync();
	}

	private void handleCallback(HttpExchange exchange, CompletableFuture<CallbackResult> result) {
		try {
			if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
				respond(exchange, 405, page("Método não permitido."));
				return;
			}
			Map<String, String> params = parseQuery(exchange.getRequestURI().getRawQuery());
			CallbackResult callback = new CallbackResult(
					params.get("code"),
					params.get("state"),
					params.get("error"),
					params.get("error_description"));
			String html = callback.error() == null
					? SUCCESS_HTML
					: page("Falha na autenticação" + (callback.errorDescription() == null ? "."
							: ": " + escapeHtml(callback.errorDescription()) + "."));
			respond(exchange, 200, html);
			result.complete(callback);
		} catch (Exception e) {
			result.completeExceptionally(new OAuthException("internal_error",
					"Falha ao processar callback OAuth: " + e.getMessage(), e));
		} finally {
			exchange.close();
		}
	}

	private static void respond(HttpExchange exchange, int status, String html) throws IOException {
		byte[] body = html.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
		exchange.sendResponseHeaders(status, body.length);
		try (OutputStream out = exchange.getResponseBody()) {
			out.write(body);
		}
	}

	private static Map<String, String> parseQuery(String rawQuery) {
		Map<String, String> params = new HashMap<>();
		if (rawQuery == null || rawQuery.isEmpty()) {
			return params;
		}
		for (String pair : rawQuery.split("&")) {
			if (pair.isEmpty()) {
				continue;
			}
			int index = pair.indexOf('=');
			String rawKey = index >= 0 ? pair.substring(0, index) : pair;
			String rawValue = index >= 0 ? pair.substring(index + 1) : "";
			String key = decode(rawKey);
			String value = decode(rawValue);
			params.putIfAbsent(key, value);
		}
		return params;
	}

	private static String decode(String value) {
		return java.net.URLDecoder.decode(value, StandardCharsets.UTF_8);
	}

	private static String page(String message) {
		return """
				<!DOCTYPE html>
				<html lang="pt-BR">
				<head><meta charset="UTF-8"><title>Autenticação</title></head>
				<body><p>%s</p></body>
				</html>
				""".formatted(message);
	}

	private static String escapeHtml(String value) {
		return value.replace("&", "&amp;")
				.replace("<", "&lt;")
				.replace(">", "&gt;")
				.replace("\"", "&quot;");
	}

	private void stopAsync() {
		if (stopped.get()) {
			return;
		}
		Thread thread = new Thread(this::stop, "oauth-loopback-stop-" + port);
		thread.setDaemon(true);
		thread.start();
	}

	private void stop() {
		if (!stopped.compareAndSet(false, true)) {
			return;
		}
		try {
			if (started.get()) {
				server.stop(0);
			}
		} catch (RuntimeException ignored) {
			// servidor já encerrado
		} finally {
			executor.shutdownNow();
		}
	}
}
