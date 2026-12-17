package com.dsg.nexusmod.oauth.pkce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

class PkceTest {

	@Test
	void challengeMatchesRfc7636Example() {
		String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

		assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", Pkce.challengeS256(verifier));
	}

	@Test
	void verifierIsUrlSafeAndWithinRfcLength() {
		Set<String> generated = new HashSet<>();
		for (int i = 0; i < 20; i++) {
			String verifier = Pkce.codeVerifier();
			assertTrue(verifier.length() >= 43 && verifier.length() <= 128);
			assertTrue(verifier.matches("[A-Za-z0-9\\-_]+"));
			generated.add(verifier);
		}
		assertEquals(20, generated.size());
	}

	@Test
	void stateAndNonceAreRandomUrlSafeTokens() {
		String first = Pkce.state();
		String second = Pkce.state();
		String nonce = Pkce.nonce();

		assertNotEquals(first, second);
		assertNotEquals(first, nonce);
		assertTrue(first.matches("[A-Za-z0-9\\-_]{40,}"));
		assertTrue(nonce.matches("[A-Za-z0-9\\-_]{40,}"));
	}
}
