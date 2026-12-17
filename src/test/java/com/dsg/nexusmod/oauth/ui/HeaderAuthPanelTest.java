package com.dsg.nexusmod.oauth.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.LayoutManager;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.session.SessionState;
import com.dsg.nexusmod.oauth.testing.FakeAuthDialogs;
import com.dsg.nexusmod.oauth.testing.FakeAuthService;

class HeaderAuthPanelTest {

	private static final OAuthUser MARIA = new OAuthUser("sub-1", "Maria", "maria@example.com");

	@Test
	void layoutIsRightAlignedAndTransparent() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.UNAUTHENTICATED, null, null);
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, new FakeAuthDialogs()));
		try {
			runEdt(() -> {
				assertFalse(panel.isOpaque());
				LayoutManager layout = panel.getLayout();
				assertInstanceOf(FlowLayout.class, layout);
				FlowLayout flow = (FlowLayout) layout;
				assertEquals(FlowLayout.RIGHT, flow.getAlignment());
				assertEquals(8, flow.getHgap());
				assertEquals(0, flow.getVgap());
			});
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void unauthenticatedShowsLoginButtonOnly() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.UNAUTHENTICATED, null, null);
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, new FakeAuthDialogs()));
		try {
			runEdt(() -> {
				JButton login = button(panel, HeaderAuthPanel.LOGIN_TEXT);
				JButton logout = button(panel, HeaderAuthPanel.LOGOUT_TEXT);
				JLabel status = label(panel);
				assertTrue(login.isVisible());
				assertTrue(login.isEnabled());
				assertNull(login.getToolTipText());
				assertFalse(logout.isVisible());
				assertFalse(logout.isEnabled());
				assertFalse(status.isVisible());
				assertNotNull(login.getAccessibleContext().getAccessibleName());
				assertNotNull(logout.getAccessibleContext().getAccessibleName());
				assertNotNull(status.getAccessibleContext().getAccessibleName());
			});
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void authenticatingShowsLabelAndDisablesButtons() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.AUTHENTICATING, null, null);
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, new FakeAuthDialogs()));
		try {
			runEdt(() -> {
				JButton login = button(panel, HeaderAuthPanel.LOGIN_TEXT);
				JButton logout = button(panel, HeaderAuthPanel.LOGOUT_TEXT);
				JLabel status = label(panel);
				assertTrue(status.isVisible());
				assertEquals(HeaderAuthPanel.AUTHENTICATING_TEXT, status.getText());
				assertFalse(login.isEnabled());
				assertFalse(logout.isEnabled());
				login.doClick();
			});
			assertEquals(0, service.loginCalls());
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void authenticatedShowsDisplayNameWithEmailTooltipAndLogoutButton() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.AUTHENTICATED, MARIA, null);
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, new FakeAuthDialogs()));
		try {
			runEdt(() -> {
				JButton login = button(panel, HeaderAuthPanel.LOGIN_TEXT);
				JButton logout = button(panel, HeaderAuthPanel.LOGOUT_TEXT);
				JLabel status = label(panel);
				assertTrue(status.isVisible());
				assertEquals("Maria", status.getText());
				assertEquals("maria@example.com", status.getToolTipText());
				assertNotNull(status.getAccessibleContext().getAccessibleName());
				assertTrue(logout.isVisible());
				assertTrue(logout.isEnabled());
				assertFalse(login.isVisible());
			});
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void expiredShowsLoginWithTooltip() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.EXPIRED, null, null);
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, new FakeAuthDialogs()));
		try {
			runEdt(() -> {
				JButton login = button(panel, HeaderAuthPanel.LOGIN_TEXT);
				assertTrue(login.isVisible());
				assertTrue(login.isEnabled());
				assertEquals(HeaderAuthPanel.EXPIRED_TOOLTIP, login.getToolTipText());
				assertFalse(label(panel).isVisible());
				assertFalse(button(panel, HeaderAuthPanel.LOGOUT_TEXT).isVisible());
			});
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void errorShowsLoginWithLastErrorMessageTooltip() throws Exception {
		String message = "Não foi possível escutar na porta 8765 (127.0.0.1): porta em uso";
		FakeAuthService service = new FakeAuthService(SessionState.ERROR, null, message);
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, new FakeAuthDialogs()));
		try {
			runEdt(() -> {
				JButton login = button(panel, HeaderAuthPanel.LOGIN_TEXT);
				assertTrue(login.isVisible());
				assertTrue(login.isEnabled());
				assertEquals(message, login.getToolTipText());
				assertFalse(label(panel).isVisible());
				assertFalse(button(panel, HeaderAuthPanel.LOGOUT_TEXT).isVisible());
			});
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void loginClickStartsLoginAndShowsCancellableProgress() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.UNAUTHENTICATED, null, null);
		CompletableFuture<Object> loginFuture = new CompletableFuture<>();
		service.setLoginFuture(loginFuture);
		FakeAuthDialogs dialogs = new FakeAuthDialogs();
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, dialogs));
		try {
			runEdt(() -> button(panel, HeaderAuthPanel.LOGIN_TEXT).doClick());
			assertEquals(1, service.loginCalls());
			assertEquals(1, dialogs.progressCount());
			assertSame(panel, dialogs.lastOwner());
			assertSame(loginFuture, dialogs.lastLoginFuture());
			assertTrue(dialogs.cancelLastLogin());
			assertTrue(loginFuture.isCancelled());
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void passwordModePromptsCredentialsAndStartsPasswordLogin() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.UNAUTHENTICATED, null, null);
		service.setLoginMode(com.dsg.nexusmod.oauth.OAuthLoginMode.PASSWORD);
		CompletableFuture<Object> loginFuture = new CompletableFuture<>();
		service.setPasswordFuture(loginFuture);
		FakeAuthDialogs dialogs = new FakeAuthDialogs();
		dialogs.setCredentials(new PasswordCredentials("denis", "senha-teste"));
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, dialogs));
		try {
			runEdt(() -> button(panel, HeaderAuthPanel.LOGIN_TEXT).doClick());

			assertEquals(1, dialogs.credentialPrompts());
			assertEquals(0, service.loginCalls());
			assertEquals(1, service.passwordCalls().size());
			assertEquals("denis", service.passwordCalls().get(0).username());
			assertEquals("senha-teste", service.passwordCalls().get(0).password());
			assertEquals(1, dialogs.progressCount());
			assertSame(loginFuture, dialogs.lastLoginFuture());
			assertEquals(AuthDialogs.PASSWORD_PROGRESS_MESSAGE, dialogs.progressMessages().get(0));
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void passwordModeCancelledPromptDoesNotStartLogin() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.UNAUTHENTICATED, null, null);
		service.setLoginMode(com.dsg.nexusmod.oauth.OAuthLoginMode.PASSWORD);
		FakeAuthDialogs dialogs = new FakeAuthDialogs();
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, dialogs));
		try {
			runEdt(() -> button(panel, HeaderAuthPanel.LOGIN_TEXT).doClick());

			assertEquals(1, dialogs.credentialPrompts());
			assertEquals(0, service.loginCalls());
			assertTrue(service.passwordCalls().isEmpty());
			assertEquals(0, dialogs.progressCount());
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void logoutClickCallsLogoutWithoutBlockingEdt() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.AUTHENTICATED, MARIA, null);
		CompletableFuture<Void> logoutFuture = new CompletableFuture<>();
		service.setLogoutFuture(logoutFuture);
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, new FakeAuthDialogs()));
		try {
			runEdt(() -> button(panel, HeaderAuthPanel.LOGOUT_TEXT).doClick());
			assertEquals(1, service.logoutCalls());
			assertFalse(logoutFuture.isDone());
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void stateChangeListenerUpdatesPanelOnEdt() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.UNAUTHENTICATED, null, null);
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, new FakeAuthDialogs()));
		try {
			CountDownLatch edtBlocked = new CountDownLatch(1);
			CountDownLatch release = new CountDownLatch(1);
			SwingUtilities.invokeLater(() -> {
				edtBlocked.countDown();
				try {
					release.await(5, TimeUnit.SECONDS);
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			});
			assertTrue(edtBlocked.await(5, TimeUnit.SECONDS));

			service.fireStateChange(SessionState.AUTHENTICATED, MARIA, null);
			assertTrue(button(panel, HeaderAuthPanel.LOGIN_TEXT).isVisible(),
					"atualização não pode ocorrer fora da EDT");

			release.countDown();
			flushEdt();

			runEdt(() -> {
				JLabel status = label(panel);
				assertTrue(status.isVisible());
				assertEquals("Maria", status.getText());
				assertEquals("maria@example.com", status.getToolTipText());
				assertTrue(button(panel, HeaderAuthPanel.LOGOUT_TEXT).isVisible());
				assertFalse(button(panel, HeaderAuthPanel.LOGIN_TEXT).isVisible());
			});
		} finally {
			runEdt(panel::dispose);
		}
	}

	@Test
	void disposeCancelsSubscriptionAndIgnoresLateNotifications() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.UNAUTHENTICATED, null, null);
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, new FakeAuthDialogs()));
		try {
			assertEquals(1, service.listenerCount());

			CountDownLatch edtBlocked = new CountDownLatch(1);
			CountDownLatch release = new CountDownLatch(1);
			SwingUtilities.invokeLater(() -> {
				edtBlocked.countDown();
				try {
					release.await(5, TimeUnit.SECONDS);
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			});
			assertTrue(edtBlocked.await(5, TimeUnit.SECONDS));

			service.fireStateChange(SessionState.AUTHENTICATED, MARIA, null);
			panel.dispose();
			panel.dispose();
			release.countDown();
			flushEdt();

			assertEquals(0, service.listenerCount());
			assertEquals(1, service.closeCalls());

			service.fireStateChange(SessionState.ERROR, null, "falha");
			flushEdt();

			runEdt(() -> {
				assertTrue(button(panel, HeaderAuthPanel.LOGIN_TEXT).isVisible());
				assertFalse(label(panel).isVisible());
			});
		} finally {
			runEdt(panel::dispose);
		}
	}

	private static JButton button(HeaderAuthPanel panel, String text) {
		for (Component component : panel.getComponents()) {
			if (component instanceof JButton button && text.equals(button.getText())) {
				return button;
			}
		}
		throw new AssertionError("Botão não encontrado: " + text);
	}

	private static JLabel label(HeaderAuthPanel panel) {
		for (Component component : panel.getComponents()) {
			if (component instanceof JLabel label) {
				return label;
			}
		}
		throw new AssertionError("Rótulo de status não encontrado");
	}

	private static void runEdt(Runnable action) throws Exception {
		callEdt(() -> {
			action.run();
			return null;
		});
	}

	private static <T> T callEdt(Supplier<T> supplier) throws Exception {
		return runOnEdt(supplier);
	}

	private static <T> T runOnEdt(Supplier<T> supplier) throws Exception {
		AtomicReference<T> result = new AtomicReference<>();
		AtomicReference<Throwable> failure = new AtomicReference<>();
		SwingUtilities.invokeAndWait(() -> {
			try {
				result.set(supplier.get());
			} catch (Throwable t) {
				failure.set(t);
			}
		});
		Throwable error = failure.get();
		if (error != null) {
			if (error instanceof Exception exception) {
				throw exception;
			}
			if (error instanceof Error err) {
				throw err;
			}
			throw new AssertionError(error);
		}
		return result.get();
	}

	private static void flushEdt() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
		});
	}
}
