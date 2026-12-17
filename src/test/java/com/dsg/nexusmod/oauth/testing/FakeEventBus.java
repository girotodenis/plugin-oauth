package com.dsg.nexusmod.oauth.testing;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

import com.dsg.nexusmod.events.EventBus;
import com.dsg.nexusmod.events.Subscription;
import com.dsg.nexusmod.rpc.PluginRpcRequest;

/**
 * EventBus fake em memória, síncrono na thread do publicador, com gancho
 * opcional para simular o observer assíncrono do host ao receber requisições.
 */
public final class FakeEventBus implements EventBus {

	private final List<TestSubscription> subscriptions = new CopyOnWriteArrayList<>();
	private final List<Object> published = new CopyOnWriteArrayList<>();
	private volatile Consumer<PluginRpcRequest> requestHandler;

	public void onRequest(Consumer<PluginRpcRequest> handler) {
		this.requestHandler = handler;
	}

	@Override
	public <T> Subscription subscribe(Class<T> eventType, Consumer<T> listener) {
		if (eventType == null || listener == null) {
			throw new IllegalArgumentException("eventType e listener não podem ser nulos");
		}
		TestSubscription subscription = new TestSubscription(eventType, listener);
		subscriptions.add(subscription);
		return subscription;
	}

	@Override
	public <T> void publish(T event) {
		if (event == null) {
			return;
		}
		published.add(event);
		if (event instanceof PluginRpcRequest request && requestHandler != null) {
			requestHandler.accept(request);
		}
		for (TestSubscription subscription : subscriptions) {
			subscription.deliver(event);
		}
	}

	public List<Object> published() {
		return List.copyOf(published);
	}

	@SuppressWarnings("unchecked")
	public <T> List<T> publishedOf(Class<T> type) {
		return published.stream().filter(type::isInstance).map(event -> (T) event).toList();
	}

	public long subscriptionCount(Class<?> eventType) {
		return subscriptions.stream().filter(subscription -> subscription.eventType == eventType).count();
	}

	private final class TestSubscription implements Subscription {

		private final Class<?> eventType;
		private final Consumer<Object> listener;
		private volatile boolean active = true;

		@SuppressWarnings("unchecked")
		private TestSubscription(Class<?> eventType, Consumer<?> listener) {
			this.eventType = eventType;
			this.listener = (Consumer<Object>) listener;
		}

		private void deliver(Object event) {
			if (active && eventType.isInstance(event)) {
				listener.accept(eventType.cast(event));
			}
		}

		@Override
		public void unsubscribe() {
			if (active) {
				active = false;
				subscriptions.remove(this);
			}
		}
	}
}
