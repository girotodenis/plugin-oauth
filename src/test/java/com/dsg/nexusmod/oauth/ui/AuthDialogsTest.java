package com.dsg.nexusmod.oauth.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.oauth.oidc.OAuthException;

class AuthDialogsTest {

	@Test
	void cancelCancelsFutureAndClosesDialogOnceWithoutError() throws Exception {
		CompletableFuture<String> future = new CompletableFuture<>();
		AtomicInteger closes = new AtomicInteger();
		List<String> errors = new CopyOnWriteArrayList<>();
		LoginProgress progress = new LoginProgress(future, closes::incrementAndGet, errors::add);

		progress.cancel();
		assertTrue(future.isCancelled());
		flushEdt();
		assertEquals(1, closes.get());
		assertTrue(errors.isEmpty());

		progress.cancel();
		flushEdt();
		assertEquals(1, closes.get());
		assertTrue(errors.isEmpty());
	}

	@Test
	void successClosesDialogWithoutError() throws Exception {
		CompletableFuture<String> future = new CompletableFuture<>();
		AtomicInteger closes = new AtomicInteger();
		List<String> errors = new CopyOnWriteArrayList<>();
		new LoginProgress(future, closes::incrementAndGet, errors::add);

		future.complete("ok");
		flushEdt();

		assertEquals(1, closes.get());
		assertTrue(errors.isEmpty());
	}

	@Test
	void failureClosesDialogAndReportsFriendlyMessage() throws Exception {
		CompletableFuture<String> future = new CompletableFuture<>();
		AtomicInteger closes = new AtomicInteger();
		List<String> errors = new CopyOnWriteArrayList<>();
		new LoginProgress(future, closes::incrementAndGet, errors::add);

		String message = "Não foi possível escutar na porta 8765 (127.0.0.1): porta em uso";
		future.completeExceptionally(new OAuthException("network_error", message));
		flushEdt();

		assertEquals(1, closes.get());
		assertEquals(List.of(message), errors);
	}

	@Test
	void friendlyMessagesMapKnownErrorsAndCancellation() {
		assertTrue(AuthErrorMessages.friendlyMessage(new OAuthException("network_error", null)).contains("rede"));
		assertTrue(AuthErrorMessages.friendlyMessage(new OAuthException("invalid_grant", null)).contains("Sessão inválida"));
		assertTrue(AuthErrorMessages.friendlyMessage(new OAuthException("not_configured", null)).contains("OAuth não configurado"));
		assertTrue(AuthErrorMessages.friendlyMessage(new IllegalStateException("porta em uso")).contains("porta em uso"));
		assertNull(AuthErrorMessages.friendlyMessage(null));
		assertNull(AuthErrorMessages.friendlyMessage(new CancellationException("cancelado")));
		assertNull(AuthErrorMessages.friendlyMessage(new OAuthException("cancelled", "Login cancelado")));
	}

	@Test
	void friendlyMessageUnwrapsCompletionException() {
		OAuthException cause = new OAuthException("invalid_grant", "Sessão inválida");
		String message = AuthErrorMessages.friendlyMessage(new CompletionException(cause));
		assertEquals("Sessão inválida", message);
	}

	@Test
	void friendlyMessageStripsTokensFromRawMessages() {
		String raw = "falha access_token=secret-value Bearer abc.def code=123 "
				+ "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.assinatura";
		String message = AuthErrorMessages.friendlyMessage(new OAuthException("internal_error", raw));
		assertFalse(message.contains("secret-value"));
		assertFalse(message.contains("abc.def"));
		assertFalse(message.contains("eyJ"));
		assertTrue(message.contains("access_token=***"));
		assertTrue(message.contains("Bearer ***"));
		assertTrue(message.contains("code=***"));
	}

	private static void flushEdt() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
		});
	}
}
