package com.dsg.nexusmod.oauth.pkce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.oauth.StubHttpServer;
import com.dsg.nexusmod.oauth.oidc.OAuthException;

class LoopbackReceiverTest {

	private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();

	@Test
	void receivesSuccessfulCallbackAndRespondsHtml() throws Exception {
		int port = StubHttpServer.freePort();
		LoopbackReceiver receiver = new LoopbackReceiver(port);
		CompletableFuture<CallbackResult> future = receiver.awaitCallback(Duration.ofSeconds(5));

		HttpResponse<String> response = get("http://127.0.0.1:" + port + "/callback?code=abc123&state=st%201");

		assertEquals(200, response.statusCode());
		assertTrue(response.body().contains("Autenticação concluída. Você pode fechar esta janela."));
		CallbackResult callback = future.get(5, TimeUnit.SECONDS);
		assertEquals("abc123", callback.code());
		assertEquals("st 1", callback.state());
		assertTrue(callback.isSuccess());
		awaitPortReleased(port);
	}

	@Test
	void receivesErrorCallback() throws Exception {
		int port = StubHttpServer.freePort();
		LoopbackReceiver receiver = new LoopbackReceiver(port);
		CompletableFuture<CallbackResult> future = receiver.awaitCallback(Duration.ofSeconds(5));

		HttpResponse<String> response = get(
				"http://127.0.0.1:" + port + "/callback?error=access_denied&error_description=Negado+pelo+usuario");

		assertEquals(200, response.statusCode());
		assertTrue(response.body().contains("Falha na autenticação"));
		assertTrue(response.body().contains("Negado pelo usuario"));
		CallbackResult callback = future.get(5, TimeUnit.SECONDS);
		assertEquals("access_denied", callback.error());
		assertEquals("Negado pelo usuario", callback.errorDescription());
		assertFalse(callback.isSuccess());
	}

	@Test
	void timesOutWithCancelledError() throws Exception {
		int port = StubHttpServer.freePort();
		LoopbackReceiver receiver = new LoopbackReceiver(port);
		CompletableFuture<CallbackResult> future = receiver.awaitCallback(Duration.ofMillis(200));

		CompletionException completion = assertThrows(CompletionException.class, () -> future.join());
		OAuthException error = assertInstanceOf(OAuthException.class, completion.getCause());
		assertEquals("cancelled", error.error());
		awaitPortReleased(port);
	}

	@Test
	void cancellationClosesServer() throws Exception {
		int port = StubHttpServer.freePort();
		LoopbackReceiver receiver = new LoopbackReceiver(port);
		CompletableFuture<CallbackResult> future = receiver.awaitCallback(Duration.ofSeconds(30));

		assertTrue(future.cancel(true));
		try {
			future.join();
		} catch (CancellationException expected) {
			// esperado
		}
		awaitPortReleased(port);
	}

	@Test
	void portInUseFailsWithClearMessage() throws Exception {
		try (ServerSocket occupied = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
			int port = occupied.getLocalPort();
			OAuthException error = assertThrows(OAuthException.class, () -> new LoopbackReceiver(port));

			assertEquals("network_error", error.error());
			assertTrue(error.getMessage().contains(String.valueOf(port)));
		}
	}

	@Test
	void redirectUriUsesLoopbackAddress() throws Exception {
		int port = StubHttpServer.freePort();
		LoopbackReceiver receiver = new LoopbackReceiver(port);
		try {
			assertEquals("http://127.0.0.1:" + port + "/callback", receiver.redirectUri());
		} finally {
			receiver.close();
		}
	}

	private HttpResponse<String> get(String url) throws Exception {
		return client.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(5)).GET().build(),
				HttpResponse.BodyHandlers.ofString());
	}

	private static void awaitPortReleased(int port) throws Exception {
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
		IOException last = null;
		while (System.nanoTime() < deadline) {
			try (ServerSocket socket = new ServerSocket()) {
				socket.bind(new InetSocketAddress("127.0.0.1", port));
				return;
			} catch (IOException e) {
				last = e;
				Thread.sleep(25);
			}
		}
		throw last == null ? new IOException("porta não liberada: " + port) : last;
	}
}
