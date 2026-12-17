package com.dsg.nexusmod.oauth.testing;

import java.net.URI;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import com.dsg.nexusmod.oauth.oidc.OAuthException;
import com.dsg.nexusmod.oauth.oidc.OidcDiscovery;
import com.dsg.nexusmod.oauth.oidc.OidcMetadata;

public final class FakeOidcDiscovery extends OidcDiscovery {

	private final AtomicInteger calls = new AtomicInteger();
	private final List<String> issuers = new CopyOnWriteArrayList<>();
	private volatile OidcMetadata metadata;
	private volatile RuntimeException failure;

	public FakeOidcDiscovery() {
		super();
	}

	public static OidcMetadata metadata(String issuer) {
		try {
			URI base = new URI(issuer);
			URI token = base.resolve("/protocol/openid-connect/token");
			URI authorization = base.resolve("/protocol/openid-connect/auth");
			URI revocation = base.resolve("/protocol/openid-connect/revoke");
			return new OidcMetadata(issuer, authorization, token, revocation, null, null);
		} catch (Exception e) {
			throw new IllegalStateException(e);
		}
	}

	public void setMetadata(OidcMetadata metadata) {
		this.metadata = metadata;
	}

	public void failWith(RuntimeException failure) {
		this.failure = failure;
	}

	@Override
	public CompletableFuture<OidcMetadata> discover(String issuerUrl) {
		calls.incrementAndGet();
		issuers.add(issuerUrl);
		if (failure != null) {
			return CompletableFuture.failedFuture(new OAuthException("network_error", failure.getMessage(), failure));
		}
		OidcMetadata current = metadata;
		if (current == null) {
			current = metadata(issuerUrl);
		}
		return CompletableFuture.completedFuture(current);
	}

	public int calls() {
		return calls.get();
	}

	public List<String> issuers() {
		return List.copyOf(issuers);
	}
}
