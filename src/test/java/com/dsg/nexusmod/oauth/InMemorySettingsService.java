package com.dsg.nexusmod.oauth;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.dsg.nexusmod.ui.SettingsContributor;
import com.dsg.nexusmod.ui.SettingsService;

final class InMemorySettingsService implements SettingsService {

	private final Map<String, Map<String, String>> values = new HashMap<>();
	private final List<SettingsContributor> contributors = new ArrayList<>();

	@Override
	public String get(String pluginId, String key, String defaultValue) {
		Map<String, String> map = values.get(pluginId);
		if (map == null || !map.containsKey(key)) {
			return defaultValue;
		}
		return map.get(key);
	}

	@Override
	public void set(String pluginId, String key, String value) {
		values.computeIfAbsent(pluginId, k -> new HashMap<>()).put(key, value);
	}

	@Override
	public Map<String, String> getAll(String pluginId) {
		return Map.copyOf(values.getOrDefault(pluginId, Map.of()));
	}

	@Override
	public void register(SettingsContributor contributor) {
		contributors.add(contributor);
	}

	@Override
	public void unregister(SettingsContributor contributor) {
		contributors.remove(contributor);
	}

	@Override
	public List<SettingsContributor> getContributors() {
		return List.copyOf(contributors);
	}
}
