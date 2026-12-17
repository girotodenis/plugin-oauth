package com.dsg.nexusmod.oauth;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.pf4j.Extension;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.dsg.nexusmod.di.Inject;
import com.dsg.nexusmod.events.Observer;
import com.dsg.nexusmod.events.ObserverExtension;
import com.dsg.nexusmod.osgi.PluginServices;
import com.dsg.nexusmod.rpc.PluginRpcRequest;
import com.dsg.nexusmod.ui.SettingsContributor;
import com.dsg.nexusmod.ui.SettingsField;
import com.dsg.nexusmod.ui.lifecycle.OnDispose;
import com.dsg.nexusmod.ui.lifecycle.OnInit;

@Extension
public class OAuthExtension implements SettingsContributor, ObserverExtension {

	private static final Logger log = LoggerFactory.getLogger(OAuthExtension.class);

	// O PF4J instancia a extensão uma vez por ponto de extensão implementado;
	// compartilha o runtime entre essas instâncias do mesmo plugin.
	private static final Object SHARED_LOCK = new Object();
	private static final Map<PluginServices, SharedRuntime> SHARED_RUNTIMES = new IdentityHashMap<>();

	@Inject
	private PluginServices services;

	private volatile OAuthRuntime runtime;

	@OnInit
	public void onInit() {
		PluginServices currentServices = services;
		if (currentServices == null) {
			log.warn("PluginServices não injetado; runtime OAuth não será iniciado");
			return;
		}
		OAuthRuntime toStart;
		synchronized (SHARED_LOCK) {
			if (runtime != null) {
				return;
			}
			SharedRuntime shared = SHARED_RUNTIMES.get(currentServices);
			if (shared == null) {
				shared = new SharedRuntime(new OAuthRuntime(currentServices));
				SHARED_RUNTIMES.put(currentServices, shared);
			}
			shared.owners.add(this);
			runtime = shared.runtime;
			toStart = shared.runtime;
		}
		toStart.start();
	}

	@OnDispose
	public void onDispose() {
		OAuthRuntime current = runtime;
		runtime = null;
		if (current == null) {
			return;
		}
		boolean shutdownNow;
		synchronized (SHARED_LOCK) {
			SharedRuntime shared = SHARED_RUNTIMES.get(services);
			if (shared != null && shared.runtime == current) {
				shared.owners.remove(this);
				shutdownNow = shared.owners.isEmpty();
				if (shutdownNow) {
					SHARED_RUNTIMES.remove(services);
				}
			} else {
				shutdownNow = true;
			}
		}
		if (shutdownNow) {
			current.shutdown();
		}
	}

	private static final class SharedRuntime {

		private final OAuthRuntime runtime;
		private final Set<OAuthExtension> owners = Collections.newSetFromMap(new IdentityHashMap<>());

		private SharedRuntime(OAuthRuntime runtime) {
			this.runtime = runtime;
		}
	}

	@Observer(async = true)
	public void onRpcRequest(PluginRpcRequest request) {
		OAuthRuntime current = runtime;
		if (current == null) {
			log.debug("Requisição RPC OAuth ignorada: runtime indisponível");
			return;
		}
		current.handleRpc(request);
	}

	@Override
	public String id() {
		return OAuthSettings.NAMESPACE;
	}

	@Override
	public String title() {
		return "OAuth (Keycloak)";
	}

	@Override
	public String iconDescription() {
		return "OptionPane.informationIcon";
	}

	@Override
	public List<SettingsField> fields() {
		return List.of(
				SettingsField.text(OAuthSettings.ISSUER_URL,
						"Issuer URL (ex.: https://keycloak.exemplo.com/realms/meu-realm)",
						OAuthSettings.DEFAULT_ISSUER_URL),
				SettingsField.text(OAuthSettings.CLIENT_ID, "Client ID", OAuthSettings.DEFAULT_CLIENT_ID),
				SettingsField.text(OAuthSettings.SCOPES, "Scopes", OAuthSettings.DEFAULT_SCOPES),
				SettingsField.text(OAuthSettings.REDIRECT_PORT, "Porta local do callback (loopback)",
						OAuthSettings.DEFAULT_REDIRECT_PORT),
				SettingsField.text(OAuthSettings.REFRESH_SKEW_SECONDS, "Margem para renovar o token (segundos)",
						OAuthSettings.DEFAULT_REFRESH_SKEW_SECONDS),
				SettingsField.bool(OAuthSettings.REMEMBER_SESSION,
						"Lembrar sessão entre execuções (arquivo criptografado)",
						Boolean.parseBoolean(OAuthSettings.DEFAULT_REMEMBER_SESSION)),
				SettingsField.bool(OAuthSettings.LOGOUT_IN_BROWSER,
						"Encerrar também a sessão do navegador no logout",
						Boolean.parseBoolean(OAuthSettings.DEFAULT_LOGOUT_IN_BROWSER)));
	}
}
