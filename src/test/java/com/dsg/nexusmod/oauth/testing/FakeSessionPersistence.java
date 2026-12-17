package com.dsg.nexusmod.oauth.testing;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.dsg.nexusmod.oauth.session.SessionPersistence;
import com.dsg.nexusmod.oauth.session.SessionSnapshot;

public final class FakeSessionPersistence implements SessionPersistence {

	private final AtomicReference<SessionSnapshot> stored = new AtomicReference<>();
	private final List<SessionSnapshot> saved = new ArrayList<>();
	private final AtomicInteger loadCalls = new AtomicInteger();
	private final AtomicInteger saveCalls = new AtomicInteger();
	private final AtomicInteger clearCalls = new AtomicInteger();
	private final AtomicReference<Thread> lastLoadThread = new AtomicReference<>();
	private volatile RuntimeException failure;

	public synchronized void store(SessionSnapshot snapshot) {
		stored.set(snapshot);
	}

	public void failWith(RuntimeException failure) {
		this.failure = failure;
	}

	@Override
	public Optional<SessionSnapshot> load() {
		loadCalls.incrementAndGet();
		lastLoadThread.set(Thread.currentThread());
		if (failure != null) {
			throw failure;
		}
		return Optional.ofNullable(stored.get());
	}

	@Override
	public synchronized void save(SessionSnapshot snapshot) {
		saveCalls.incrementAndGet();
		saved.add(snapshot);
		stored.set(snapshot);
		if (failure != null) {
			throw failure;
		}
	}

	@Override
	public synchronized void clear() {
		clearCalls.incrementAndGet();
		stored.set(null);
		if (failure != null) {
			throw failure;
		}
	}

	public int loadCalls() {
		return loadCalls.get();
	}

	public int saveCalls() {
		return saveCalls.get();
	}

	public int clearCalls() {
		return clearCalls.get();
	}

	public List<SessionSnapshot> saved() {
		synchronized (this) {
			return List.copyOf(saved);
		}
	}

	public SessionSnapshot stored() {
		return stored.get();
	}

	public Thread lastLoadThread() {
		return lastLoadThread.get();
	}
}
