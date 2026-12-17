package com.dsg.nexusmod.oauth.testing;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

public final class TestClock extends Clock {

	private final AtomicReference<Instant> instant;

	public TestClock(Instant initial) {
		this.instant = new AtomicReference<>(initial);
	}

	public void set(Instant value) {
		instant.set(value);
	}

	public void advanceSeconds(long seconds) {
		instant.updateAndGet(current -> current.plusSeconds(seconds));
	}

	public void advanceMillis(long millis) {
		instant.updateAndGet(current -> current.plusMillis(millis));
	}

	@Override
	public ZoneId getZone() {
		return ZoneOffset.UTC;
	}

	@Override
	public Clock withZone(ZoneId zone) {
		return this;
	}

	@Override
	public Instant instant() {
		return instant.get();
	}
}
