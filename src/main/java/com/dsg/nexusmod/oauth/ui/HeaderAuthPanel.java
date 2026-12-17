package com.dsg.nexusmod.oauth.ui;

import java.awt.FlowLayout;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.dsg.nexusmod.oauth.OAuthLoginMode;
import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.session.SessionState;
import com.dsg.nexusmod.oauth.session.StateChange;

/**
 * Painel de autenticação exibido no cabeçalho da aplicação: botão Entrar,
 * estado de autenticação e nome do usuário com botão Sair.
 */
public class HeaderAuthPanel extends JPanel {

	private static final Logger log = LoggerFactory.getLogger(HeaderAuthPanel.class);

	public static final String LOGIN_TEXT = "Entrar";
	public static final String LOGOUT_TEXT = "Sair";
	public static final String AUTHENTICATING_TEXT = "Autenticando…";
	static final String EXPIRED_TOOLTIP = "Sessão expirada";
	static final String DEFAULT_ERROR_TOOLTIP = "Falha na autenticação";

	private final AuthService service;
	private final AuthDialogs dialogs;
	private final JButton loginButton;
	private final JButton logoutButton;
	private final JLabel statusLabel;
	private final AutoCloseable subscription;
	private final AtomicBoolean disposed = new AtomicBoolean();

	public HeaderAuthPanel(AuthService service, AuthDialogs dialogs) {
		super(new FlowLayout(FlowLayout.RIGHT, 8, 0));
		this.service = Objects.requireNonNull(service, "service");
		this.dialogs = Objects.requireNonNull(dialogs, "dialogs");
		setOpaque(false);

		statusLabel = new JLabel();
		statusLabel.setVisible(false);
		statusLabel.getAccessibleContext().setAccessibleName("Status de autenticação");

		loginButton = new JButton(LOGIN_TEXT);
		loginButton.getAccessibleContext().setAccessibleName("Entrar na conta");
		loginButton.addActionListener(event -> startLogin());

		logoutButton = new JButton(LOGOUT_TEXT);
		logoutButton.setVisible(false);
		logoutButton.setEnabled(false);
		logoutButton.getAccessibleContext().setAccessibleName("Sair da conta");
		logoutButton.addActionListener(event -> startLogout());

		add(statusLabel);
		add(loginButton);
		add(logoutButton);

		applyState(service.state(), service.currentUser(), service.lastError());

		AutoCloseable listener = null;
		try {
			listener = service.addStateListener(this::onStateChange);
		} catch (RuntimeException e) {
			log.warn("Falha ao registrar listener de estado OAuth no painel: {}", e.getClass().getSimpleName());
		}
		subscription = listener;
	}

	public void dispose() {
		if (!disposed.compareAndSet(false, true)) {
			return;
		}
		if (subscription != null) {
			try {
				subscription.close();
			} catch (Exception e) {
				log.debug("Falha ao remover listener de estado OAuth do painel: {}", e.getClass().getSimpleName());
			}
		}
	}

	private void startLogin() {
		if (disposed.get()) {
			return;
		}
		boolean passwordMode;
		try {
			passwordMode = service.loginMode() == OAuthLoginMode.PASSWORD;
		} catch (RuntimeException e) {
			passwordMode = false;
		}
		if (passwordMode) {
			startPasswordLogin();
			return;
		}
		CompletableFuture<?> future;
		try {
			future = service.login();
		} catch (RuntimeException e) {
			dialogs.showError(this, AuthErrorMessages.friendlyMessage(e));
			return;
		}
		if (future == null) {
			future = CompletableFuture.completedFuture(null);
		}
		dialogs.showLoginProgress(this, future);
	}

	private void startPasswordLogin() {
		Optional<PasswordCredentials> credentials;
		try {
			credentials = dialogs.promptCredentials(this);
		} catch (RuntimeException e) {
			dialogs.showError(this, AuthErrorMessages.friendlyMessage(e));
			return;
		}
		if (credentials == null || credentials.isEmpty()) {
			return;
		}
		PasswordCredentials value = credentials.get();
		CompletableFuture<?> future;
		try {
			future = service.loginWithPassword(value.username(), value.password());
		} catch (RuntimeException e) {
			dialogs.showError(this, AuthErrorMessages.friendlyMessage(e));
			return;
		}
		if (future == null) {
			future = CompletableFuture.completedFuture(null);
		}
		dialogs.showLoginProgress(this, future, AuthDialogs.PASSWORD_PROGRESS_MESSAGE);
	}

	private void startLogout() {
		if (disposed.get()) {
			return;
		}
		try {
			CompletableFuture<Void> future = service.logout();
			if (future != null) {
				future.whenComplete((ignored, error) -> {
					if (error != null) {
						log.debug("Logout OAuth concluído com falha: {}", error.getClass().getSimpleName());
					}
				});
			}
		} catch (RuntimeException e) {
			log.warn("Falha ao iniciar logout OAuth: {}", e.getClass().getSimpleName());
		}
	}

	private void onStateChange(StateChange change) {
		if (disposed.get() || change == null) {
			return;
		}
		SessionState state = change.state();
		OAuthUser user = change.user();
		String lastError = change.lastError();
		SwingUtilities.invokeLater(() -> {
			if (disposed.get()) {
				return;
			}
			applyState(state, user, lastError);
		});
	}

	private void applyState(SessionState rawState, OAuthUser user, String lastError) {
		SessionState state = rawState == null ? SessionState.UNAUTHENTICATED : rawState;
		switch (state) {
			case UNAUTHENTICATED -> {
				hideStatus();
				loginButton.setVisible(true);
				loginButton.setEnabled(true);
				loginButton.setToolTipText(null);
				logoutButton.setVisible(false);
				logoutButton.setEnabled(false);
			}
			case AUTHENTICATING -> {
				statusLabel.setVisible(true);
				statusLabel.setText(AUTHENTICATING_TEXT);
				statusLabel.setToolTipText(null);
				loginButton.setVisible(true);
				loginButton.setEnabled(false);
				loginButton.setToolTipText(null);
				logoutButton.setVisible(false);
				logoutButton.setEnabled(false);
			}
			case AUTHENTICATED -> {
				statusLabel.setVisible(true);
				statusLabel.setText(displayName(user));
				statusLabel.setToolTipText(email(user));
				loginButton.setVisible(false);
				loginButton.setEnabled(false);
				loginButton.setToolTipText(null);
				logoutButton.setVisible(true);
				logoutButton.setEnabled(true);
				logoutButton.setToolTipText(null);
			}
			case EXPIRED -> {
				hideStatus();
				loginButton.setVisible(true);
				loginButton.setEnabled(true);
				loginButton.setToolTipText(EXPIRED_TOOLTIP);
				logoutButton.setVisible(false);
				logoutButton.setEnabled(false);
			}
			case ERROR -> {
				hideStatus();
				loginButton.setVisible(true);
				loginButton.setEnabled(true);
				loginButton.setToolTipText(errorTooltip(lastError));
				logoutButton.setVisible(false);
				logoutButton.setEnabled(false);
			}
		}
		revalidate();
		repaint();
	}

	private void hideStatus() {
		statusLabel.setVisible(false);
		statusLabel.setText("");
		statusLabel.setToolTipText(null);
	}

	private static String displayName(OAuthUser user) {
		if (user != null) {
			if (AuthErrorMessages.hasText(user.displayName())) {
				return user.displayName();
			}
			if (AuthErrorMessages.hasText(user.email())) {
				return user.email();
			}
			if (AuthErrorMessages.hasText(user.subject())) {
				return user.subject();
			}
		}
		return "Autenticado";
	}

	private static String email(OAuthUser user) {
		if (user != null && AuthErrorMessages.hasText(user.email())) {
			return user.email();
		}
		return null;
	}

	private static String errorTooltip(String lastError) {
		if (AuthErrorMessages.hasText(lastError)) {
			return AuthErrorMessages.sanitize(lastError);
		}
		return DEFAULT_ERROR_TOOLTIP;
	}
}
