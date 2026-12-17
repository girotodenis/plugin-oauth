package com.dsg.nexusmod.oauth.ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dialog;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.awt.Window;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;

/**
 * Implementação Swing padrão de {@link AuthDialogs}.
 */
public final class SwingAuthDialogs implements AuthDialogs {

	public static final String PROGRESS_MESSAGE = AuthDialogs.BROWSER_PROGRESS_MESSAGE;

	private static final String DIALOG_TITLE = "Autenticação OAuth";
	private static final String CREDENTIALS_TITLE = "Entrar com usuário e senha";

	@Override
	public void showLoginProgress(Component owner, CompletableFuture<?> loginFuture, String messageText) {
		Objects.requireNonNull(loginFuture, "loginFuture");
		String text = messageText == null || messageText.isBlank() ? PROGRESS_MESSAGE : messageText;
		if (!SwingUtilities.isEventDispatchThread()) {
			SwingUtilities.invokeLater(() -> showLoginProgress(owner, loginFuture, text));
			return;
		}
		Window ownerWindow = owner == null ? null : SwingUtilities.getWindowAncestor(owner);
		JDialog dialog = new JDialog(ownerWindow, DIALOG_TITLE, Dialog.ModalityType.APPLICATION_MODAL);
		dialog.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);

		JLabel message = new JLabel(text);
		message.getAccessibleContext().setAccessibleName(text);
		JButton cancelButton = new JButton("Cancelar");
		cancelButton.getAccessibleContext().setAccessibleName("Cancelar autenticação");

		LoginProgress progress = new LoginProgress(loginFuture, dialog::dispose,
				error -> showError(owner, error));
		cancelButton.addActionListener(event -> {
			cancelButton.setEnabled(false);
			progress.cancel();
		});
		dialog.addWindowListener(new WindowAdapter() {
			@Override
			public void windowClosing(WindowEvent event) {
				progress.cancel();
			}
		});

		JPanel content = new JPanel(new BorderLayout(12, 12));
		content.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));
		content.add(message, BorderLayout.CENTER);
		JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
		buttons.add(cancelButton);
		content.add(buttons, BorderLayout.SOUTH);
		dialog.setContentPane(content);
		dialog.pack();
		dialog.setLocationRelativeTo(ownerWindow != null ? ownerWindow : owner);
		dialog.setVisible(true);
	}

	@Override
	public Optional<PasswordCredentials> promptCredentials(Component owner) {
		if (!SwingUtilities.isEventDispatchThread()) {
			return invokeAndWait(owner);
		}
		JTextField usernameField = new JTextField(20);
		JPasswordField passwordField = new JPasswordField(20);
		while (true) {
			JPanel panel = new JPanel(new GridLayout(0, 1, 0, 6));
			panel.add(new JLabel("Usuário"));
			panel.add(usernameField);
			panel.add(new JLabel("Senha"));
			panel.add(passwordField);
			int option = JOptionPane.showConfirmDialog(owner, panel, CREDENTIALS_TITLE,
					JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
			if (option != JOptionPane.OK_OPTION) {
				Arrays.fill(passwordField.getPassword(), '\0');
				return Optional.empty();
			}
			String username = usernameField.getText() == null ? "" : usernameField.getText().trim();
			char[] passwordChars = passwordField.getPassword();
			String password = new String(passwordChars);
			Arrays.fill(passwordChars, '\0');
			if (!username.isEmpty() && !password.isEmpty()) {
				return Optional.of(new PasswordCredentials(username, password));
			}
			showError(owner, "Informe usuário e senha.");
		}
	}

	private Optional<PasswordCredentials> invokeAndWait(Component owner) {
		AtomicReference<Optional<PasswordCredentials>> holder = new AtomicReference<>(Optional.empty());
		try {
			SwingUtilities.invokeAndWait(() -> holder.set(promptCredentials(owner)));
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			return Optional.empty();
		} catch (java.lang.reflect.InvocationTargetException e) {
			Throwable cause = e.getCause() == null ? e : e.getCause();
			if (cause instanceof RuntimeException runtime) {
				throw runtime;
			}
			throw new IllegalStateException(cause);
		}
		return holder.get();
	}

	@Override
	public void showError(Component owner, String message) {
		if (!SwingUtilities.isEventDispatchThread()) {
			SwingUtilities.invokeLater(() -> showError(owner, message));
			return;
		}
		String text = AuthErrorMessages.hasText(message) ? message : AuthErrorMessages.DEFAULT_ERROR;
		JOptionPane.showMessageDialog(owner, text, DIALOG_TITLE, JOptionPane.ERROR_MESSAGE);
	}
}
