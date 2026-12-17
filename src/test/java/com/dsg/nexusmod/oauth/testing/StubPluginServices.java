package com.dsg.nexusmod.oauth.testing;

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

	public StubPluginServices(SettingsService settings, EventBus events) {
		this.settings = settings;
		this.events = events;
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
		return null;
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
