package com.dsg.nexusmod.oauth;

import org.pf4j.Plugin;
import org.pf4j.PluginWrapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class OAuthPluginActivator extends Plugin {

	private static final Logger log = LoggerFactory.getLogger(OAuthPluginActivator.class);

	public OAuthPluginActivator(PluginWrapper wrapper) {
		super(wrapper);
	}

	@Override
	public void start() {
		log.info("Plugin OAuth iniciado");
	}
}
