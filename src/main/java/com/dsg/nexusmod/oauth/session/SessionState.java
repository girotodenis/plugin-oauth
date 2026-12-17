package com.dsg.nexusmod.oauth.session;

/**
 * Estados públicos da sessão OAuth.
 */
public enum SessionState {
	UNAUTHENTICATED,
	AUTHENTICATING,
	AUTHENTICATED,
	EXPIRED,
	ERROR
}
