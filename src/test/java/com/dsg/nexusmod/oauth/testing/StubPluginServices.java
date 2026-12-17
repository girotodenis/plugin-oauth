package com.dsg.nexusmod.oauth.testing;

import java.nio.file.Path;

import com.dsg.nexusmod.events.EventBus;
import com.dsg.nexusmod.osgi.AppSettingsRepository;
import com.dsg.nexusmod.osgi.HostEnvironment;
import com.dsg.nexusmod.osgi.PluginInstallService;
import com.dsg.nexusmod.osgi.PluginScope;
import com.dsg.nexusmod.osgi.PluginServices;
import com.dsg.nexusmod.osgi.PluginSettingsRepository;
import com.dsg.nexusmod.osgi.UnitOfWork;
import com.dsg.nexusmod.ui.SettingsService;
import com.dsg.nexusmod.updates.PluginUpdateService;

public final class StubPluginServices implements PluginServices {

	private final SettingsService settings;
	private final EventBus events;
	private final HostEnvironment environment;

	public StubPluginServices(SettingsService settings, EventBus events) {
		this(settings, events, HostEnvironment.forAppHome(
				Path.of(System.getProperty("java.io.tmpdir"), "nexusmod-oauth-test-home")));
	}

	public StubPluginServices(SettingsService settings, EventBus events, HostEnvironment environment) {
		this.settings = settings;
		this.events = events;
		this.environment = environment;
	}

	@Override
	public PluginSettingsRepository pluginSettings() {
		return null;
	}

	@Override
	public AppSettingsRepository appSettings() {
		return null;
	}

	@Override
	public UnitOfWork unitOfWork() {
		return null;
	}

	@Override
	public SettingsService settings() {
		return settings;
	}

	@Override
	public PluginInstallService install() {
		return null;
	}

	@Override
	public HostEnvironment environment() {
		return environment;
	}

	@Override
	public EventBus events() {
		return events;
	}

	@Override
	public PluginUpdateService updates() {
		return null;
	}

	@Override
	public PluginScope scope() {
		return null;
	}
}
