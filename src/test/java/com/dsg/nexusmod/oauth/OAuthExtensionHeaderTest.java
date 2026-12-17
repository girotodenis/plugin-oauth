package com.dsg.nexusmod.oauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JPanel;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.oauth.model.OAuthUser;
import com.dsg.nexusmod.oauth.session.SessionState;
import com.dsg.nexusmod.oauth.testing.FakeAuthDialogs;
import com.dsg.nexusmod.oauth.testing.FakeAuthService;
import com.dsg.nexusmod.oauth.testing.FakeEventBus;
import com.dsg.nexusmod.oauth.testing.StubPluginServices;
import com.dsg.nexusmod.oauth.ui.HeaderAuthPanel;
import com.dsg.nexusmod.ui.HeaderContributionDefinition;
import com.dsg.nexusmod.ui.HeaderContributionProvider;

class OAuthExtensionHeaderTest {

	@Test
	void extensionImplementsHeaderContributionProvider() {
		assertTrue(HeaderContributionProvider.class.isAssignableFrom(OAuthExtension.class));
	}

	@Test
	void exposesHeaderContributionDefinitionWithExpectedMetadata() {
		OAuthExtension extension = new OAuthExtension();
		List<HeaderContributionDefinition> contributions = extension.headerContributions();

		assertEquals(1, contributions.size());
		HeaderContributionDefinition definition = contributions.get(0);
		assertEquals("oauth.header.auth", definition.id());
		assertEquals("OAuth", definition.title());
		assertEquals(100, definition.order());
		assertNotNull(definition.factory());
		assertNotNull(definition.disposer());
	}

	@Test
	void factoryWithoutRuntimeReturnsHiddenEmptyPanel() throws Exception {
		OAuthExtension extension = new OAuthExtension();
		HeaderContributionDefinition definition = extension.headerContributions().get(0);
		Object panel = callEdt(definition.factory()::get);

		assertInstanceOf(JPanel.class, panel);
		assertFalse(panel instanceof HeaderAuthPanel);
		assertFalse(((JPanel) panel).isVisible());
	}

	@Test
	void factoryWithRuntimeCreatesHeaderPanel() throws Exception {
		OAuthExtension extension = new OAuthExtension();
		StubPluginServices services = new StubPluginServices(new InMemorySettingsService(), new FakeEventBus());
		injectServices(extension, services);
		extension.onInit();
		try {
			HeaderContributionDefinition definition = extension.headerContributions().get(0);
			Object component = callEdt(definition.factory()::get);
			assertInstanceOf(HeaderAuthPanel.class, component);

			runEdt(() -> definition.disposer().accept(component));
			definition.disposer().accept("não é um painel");
		} finally {
			extension.onDispose();
		}
	}

	@Test
	void disposerDisposesHeaderAuthPanel() throws Exception {
		FakeAuthService service = new FakeAuthService(SessionState.UNAUTHENTICATED,
				new OAuthUser("sub", "Maria", "maria@example.com"), null);
		FakeAuthDialogs dialogs = new FakeAuthDialogs();
		AtomicBoolean disposed = new AtomicBoolean();
		HeaderAuthPanel panel = callEdt(() -> new HeaderAuthPanel(service, dialogs) {
			@Override
			public void dispose() {
				disposed.set(true);
				super.dispose();
			}
		});

		OAuthExtension extension = new OAuthExtension();
		extension.headerContributions().get(0).disposer().accept(panel);

		assertTrue(disposed.get());
		assertEquals(0, service.listenerCount());
		assertEquals(1, service.closeCalls());
	}

	private static void injectServices(OAuthExtension extension, StubPluginServices services) throws Exception {
		Field field = OAuthExtension.class.getDeclaredField("services");
		field.setAccessible(true);
		field.set(extension, services);
	}

	private static void runEdt(Runnable action) throws Exception {
		callEdt(() -> {
			action.run();
			return null;
		});
	}

	private static <T> T callEdt(java.util.function.Supplier<T> supplier) throws Exception {
		AtomicReference<T> result = new AtomicReference<>();
		AtomicReference<Throwable> failure = new AtomicReference<>();
		SwingUtilities.invokeAndWait(() -> {
			try {
				result.set(supplier.get());
			} catch (Throwable t) {
				failure.set(t);
			}
		});
		Throwable error = failure.get();
		if (error != null) {
			if (error instanceof Exception exception) {
				throw exception;
			}
			if (error instanceof Error err) {
				throw err;
			}
			throw new AssertionError(error);
		}
		return result.get();
	}
}
