package com.dsg.nexusmod.oauth;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

/**
 * Servidor HTTP de loopback para testes, com porta efêmera e threads daemon.
 */
public final class StubHttpServer implements AutoCloseable {

	private final HttpServer server;
	private final ExecutorService executor;

	public StubHttpServer(HttpHandler handler) throws IOException {
		this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		this.executor = Executors.newSingleThreadExecutor(runnable -> {
			Thread thread = new Thread(runnable, "stub-http-server");
			thread.setDaemon(true);
			return thread;
		});
		server.createContext("/", handler);
		server.setExecutor(executor);
		server.start();
	}

	public int port() {
		return server.getAddress().getPort();
	}

	public String baseUrl() {
		return "http://127.0.0.1:" + port();
	}

	@Override
	public void close() {
		server.stop(0);
		executor.shutdownNow();
	}

	public static int freePort() throws IOException {
		try (java.net.ServerSocket socket = new java.net.ServerSocket(0, 1,
				java.net.InetAddress.getByName("127.0.0.1"))) {
			return socket.getLocalPort();
		}
	}
}
