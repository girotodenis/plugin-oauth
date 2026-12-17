package com.dsg.nexusmod.oauth.testing;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.token.IdTokenValidator;

public final class FakeIdTokenValidator extends IdTokenValidator {

	private final List<ValidationCall> calls = new CopyOnWriteArrayList<>();
	private volatile OAuthUser user = new OAuthUser("sub-1", "Usuário Teste", "usuario@example.com");
	private volatile RuntimeException failure;

	public FakeIdTokenValidator() {
		super();
	}

	public void setUser(OAuthUser user) {
		this.user = user;
	}

	public void failWith(RuntimeException failure) {
		this.failure = failure;
	}

	@Override
	public OAuthUser validate(String idToken, String expectedIssuer, String expectedClientId, String expectedNonce) {
		calls.add(new ValidationCall(idToken, expectedIssuer, expectedClientId, expectedNonce));
		if (failure != null) {
			throw failure;
		}
		return user;
	}

	public List<ValidationCall> calls() {
		return List.copyOf(calls);
	}

	public record ValidationCall(String idToken, String expectedIssuer, String expectedClientId, String expectedNonce) {
	}
}
