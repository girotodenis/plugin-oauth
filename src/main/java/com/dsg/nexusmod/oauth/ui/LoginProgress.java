package com.dsg.nexusmod.oauth.ui;

import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import javax.swing.SwingUtilities;

/**
 * Coordena o fechamento único do diálogo de progresso e a exibição de erro
 * quando o login falha. Callbacks de UI são sempre agendados na EDT.
 */
final class LoginProgress {

	private final CompletableFuture<?> future;
	private final Runnable onClose;
	private final Consumer<String> onError;
	private final AtomicBoolean completed = new AtomicBoolean();

	LoginProgress(CompletableFuture<?> future, Runnable onClose, Consumer<String> onError) {
		this.future = Objects.requireNonNull(future, "future");
		this.onClose = Objects.requireNonNull(onClose, "onClose");
		this.onError = Objects.requireNonNull(onError, "onError");
		future.whenComplete((result, error) -> SwingUtilities.invokeLater(() -> finish(error)));
	}

	void cancel() {
		future.cancel(true);
	}

	private void finish(Throwable error) {
		if (!completed.compareAndSet(false, true)) {
			return;
		}
		try {
			onClose.run();
		} finally {
			String message = AuthErrorMessages.friendlyMessage(error);
			if (message != null) {
				onError.accept(message);
			}
		}
	}
}
