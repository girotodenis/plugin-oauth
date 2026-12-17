package com.dsg.nexusmod.oauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.events.Observer;
import com.dsg.nexusmod.events.ObserverExtension;
import com.dsg.nexusmod.json.JsonNull;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.oauth.rpc.OAuthRpcProtocol;
import com.dsg.nexusmod.oauth.testing.FakeEventBus;
import com.dsg.nexusmod.oauth.testing.StubPluginServices;
import com.dsg.nexusmod.rpc.PluginCapabilityChanged;
import com.dsg.nexusmod.rpc.PluginRpcClient;
import com.dsg.nexusmod.rpc.PluginRpcRequest;
import com.dsg.nexusmod.rpc.PluginRpcResponse;

class OAuthExtensionRpcTest {

	@Test
	void extensionImplementsObserverExtensionWithAsyncObserverMethod() throws Exception {
		assertTrue(ObserverExtension.class.isAssignableFrom(OAuthExtension.class));
		Method method = OAuthExtension.class.getMethod("onRpcRequest", PluginRpcRequest.class);
		Observer observer = method.getAnnotation(Observer.class);
		assertNotNull(observer);
		assertTrue(observer.async());
	}

	@Test
	void observerRespondsViaEventBusWithoutBlockingPublisher() throws Exception {
		FakeEventBus bus = new FakeEventBus();
		InMemorySettingsService settings = new InMemorySettingsService();
		OAuthExtension extension = new OAuthExtension();
		injectServices(extension, new StubPluginServices(settings, bus));
		extension.onInit();

		try {
			CountDownLatch observerStarted = new CountDownLatch(1);
			CountDownLatch releaseObserver = new CountDownLatch(1);
			bus.onRequest(request -> Thread.ofVirtual().name("oauth-observer-test").start(() -> {
				observerStarted.countDown();
				try {
					releaseObserver.await(5, TimeUnit.SECONDS);
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					return;
				}
				extension.onRpcRequest(request);
			}));

			try (PluginRpcClient client = new PluginRpcClient(bus)) {
				long start = System.nanoTime();
				CompletableFuture<PluginRpcResponse> future = client.call(OAuthRpcProtocol.CAPABILITY, "state",
						JsonObject.empty(), Duration.ofSeconds(5));
				long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

				assertTrue(elapsedMillis < 500, "publicador não deve ser bloqueado pelo observer");
				assertTrue(observerStarted.await(5, TimeUnit.SECONDS));
				assertFalse(future.isDone());
				releaseObserver.countDown();
				PluginRpcResponse response = future.get(5, TimeUnit.SECONDS);
				assertTrue(response.success());
				assertEquals("UNAUTHENTICATED", response.payload().getString("state").orElseThrow());
				assertInstanceOf(JsonNull.class, response.payload().get("user"));
			}

			List<PluginCapabilityChanged> capabilities = bus.publishedOf(PluginCapabilityChanged.class);
			assertFalse(capabilities.isEmpty());
			assertTrue(capabilities.get(0).available());
		} finally {
			extension.onDispose();
		}

		List<PluginCapabilityChanged> capabilities = bus.publishedOf(PluginCapabilityChanged.class);
		assertFalse(capabilities.get(capabilities.size() - 1).available());
	}

	@Test
	void instancesForSamePluginServicesShareRuntimeUntilAllAreDisposed() throws Exception {
		FakeEventBus bus = new FakeEventBus();
		StubPluginServices services = new StubPluginServices(new InMemorySettingsService(), bus);
		OAuthExtension first = new OAuthExtension();
		OAuthExtension second = new OAuthExtension();
		try {
			injectServices(first, services);
			injectServices(second, services);
			first.onInit();
			second.onInit();

			List<PluginCapabilityChanged> capabilities = bus.publishedOf(PluginCapabilityChanged.class);
			assertEquals(1, capabilities.size());
			assertTrue(capabilities.get(0).available());

			first.onDispose();
			assertEquals(1, bus.publishedOf(PluginCapabilityChanged.class).size());

			second.onDispose();
			List<PluginCapabilityChanged> afterAll = bus.publishedOf(PluginCapabilityChanged.class);
			assertEquals(2, afterAll.size());
			assertFalse(afterAll.get(1).available());
		} finally {
			first.onDispose();
			second.onDispose();
		}
	}

	@Test
	void onRpcRequestWithoutRuntimeIsIgnored() {
		OAuthExtension extension = new OAuthExtension();
		extension.onRpcRequest(new PluginRpcRequest(OAuthRpcProtocol.CAPABILITY, "state", UUID.randomUUID().toString(),
				JsonObject.empty(), 1000));
		extension.onDispose();
	}

	private static void injectServices(OAuthExtension extension, StubPluginServices services) throws Exception {
		Field field = OAuthExtension.class.getDeclaredField("services");
		field.setAccessible(true);
		field.set(extension, services);
	}
}
