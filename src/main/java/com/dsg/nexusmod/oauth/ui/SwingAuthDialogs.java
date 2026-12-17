package com.dsg.nexusmod.oauth.ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dialog;
import java.awt.FlowLayout;
import java.awt.Window;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;

/**
 * Implementação Swing padrão de {@link AuthDialogs}.
 */
public final class SwingAuthDialogs implements AuthDialogs {

	public static final String PROGRESS_MESSAGE = "Aguardando autenticação no navegador…";

	private static final String DIALOG_TITLE = "Autenticação OAuth";

	@Override
	public void showLoginProgress(Component owner, CompletableFuture<?> loginFuture) {
		Objects.requireNonNull(loginFuture, "loginFuture");
		if (!SwingUtilities.isEventDispatchThread()) {
			SwingUtilities.invokeLater(() -> showLoginProgress(owner, loginFuture));
			return;
		}
		Window ownerWindow = owner == null ? null : SwingUtilities.getWindowAncestor(owner);
		JDialog dialog = new JDialog(ownerWindow, DIALOG_TITLE, Dialog.ModalityType.APPLICATION_MODAL);
		dialog.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);

		JLabel message = new JLabel(PROGRESS_MESSAGE);
		message.getAccessibleContext().setAccessibleName(PROGRESS_MESSAGE);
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
	public void showError(Component owner, String message) {
		if (!SwingUtilities.isEventDispatchThread()) {
			SwingUtilities.invokeLater(() -> showError(owner, message));
			return;
		}
		String text = AuthErrorMessages.hasText(message) ? message : AuthErrorMessages.DEFAULT_ERROR;
		JOptionPane.showMessageDialog(owner, text, DIALOG_TITLE, JOptionPane.ERROR_MESSAGE);
	}
}
