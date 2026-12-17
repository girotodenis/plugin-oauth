package com.dsg.nexusmod.oauth.testing;

import java.awt.Component;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;

import com.dsg.nexusmod.oauth.ui.AuthDialogs;

public final class FakeAuthDialogs implements AuthDialogs {

	private final List<Component> progressOwners = new CopyOnWriteArrayList<>();
	private final List<CompletableFuture<?>> progressFutures = new CopyOnWriteArrayList<>();
	private final List<String> errors = new CopyOnWriteArrayList<>();

	@Override
	public void showLoginProgress(Component owner, CompletableFuture<?> loginFuture) {
		progressOwners.add(owner);
		progressFutures.add(loginFuture);
	}

	@Override
	public void showError(Component owner, String message) {
		errors.add(message);
	}

	public int progressCount() {
		return progressFutures.size();
	}

	public CompletableFuture<?> lastLoginFuture() {
		if (progressFutures.isEmpty()) {
			return null;
		}
		return progressFutures.get(progressFutures.size() - 1);
	}

	public Component lastOwner() {
		if (progressOwners.isEmpty()) {
			return null;
		}
		return progressOwners.get(progressOwners.size() - 1);
	}

	public boolean cancelLastLogin() {
		CompletableFuture<?> future = lastLoginFuture();
		return future != null && future.cancel(true);
	}

	public List<String> errors() {
		return List.copyOf(errors);
	}
}
