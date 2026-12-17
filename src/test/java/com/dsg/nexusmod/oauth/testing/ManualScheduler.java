package com.dsg.nexusmod.oauth.testing;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Delayed;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Executor de teste: executa tarefas normais em uma thread daemon e captura as
 * tarefas agendadas para controle manual (delay e disparo).
 */
public final class ManualScheduler extends ScheduledThreadPoolExecutor {

	private final List<ManualTask> scheduled = new CopyOnWriteArrayList<>();

	public ManualScheduler() {
		super(1, runnable -> {
			Thread thread = new Thread(runnable, "manual-scheduler");
			thread.setDaemon(true);
			return thread;
		});
	}

	@Override
	public void execute(Runnable command) {
		super.schedule(command, 0, TimeUnit.NANOSECONDS);
	}

	@Override
	public ScheduledFuture<?> schedule(Runnable command, long delay, TimeUnit unit) {
		ManualTask task = new ManualTask(command, null, unit.toMillis(delay));
		scheduled.add(task);
		return task;
	}

	@Override
	public <V> ScheduledFuture<V> schedule(java.util.concurrent.Callable<V> callable, long delay, TimeUnit unit) {
		ManualTask task = new ManualTask(null, callable, unit.toMillis(delay));
		scheduled.add(task);
		return new WrappedScheduledFuture<>(task);
	}

	public List<ManualTask> allScheduled() {
		return List.copyOf(scheduled);
	}

	public List<ManualTask> activeScheduled() {
		return scheduled.stream().filter(task -> !task.isDone()).toList();
	}

	public ManualTask lastActiveScheduled() {
		List<ManualTask> active = activeScheduled();
		if (active.isEmpty()) {
			return null;
		}
		return active.get(active.size() - 1);
	}

	public void fire(ManualTask task) {
		if (task == null) {
			return;
		}
		task.fire(this);
	}

	public void fireLastActive() {
		fire(lastActiveScheduled());
	}

	public void awaitIdle() throws InterruptedException {
		// Submete uma barreira e aguarda para garantir que tarefas anteriores terminaram.
		java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);
		execute(latch::countDown);
		latch.await(5, TimeUnit.SECONDS);
	}

	public static final class ManualTask implements ScheduledFuture<Object> {

		private final Runnable command;
		private final java.util.concurrent.Callable<?> callable;
		private final long delayMillis;
		private volatile boolean cancelled;
		private volatile boolean done;

		private ManualTask(Runnable command, java.util.concurrent.Callable<?> callable, long delayMillis) {
			this.command = command;
			this.callable = callable;
			this.delayMillis = delayMillis;
		}

		public long delayMillis() {
			return delayMillis;
		}

		private void fire(ScheduledExecutorService executor) {
			synchronized (this) {
				if (done || cancelled) {
					return;
				}
				done = true;
			}
			if (command != null) {
				executor.execute(command);
			} else if (callable != null) {
				executor.submit(() -> {
					try {
						callable.call();
					} catch (Exception ignored) {
						// tarefa de teste
					}
				});
			}
		}

		@Override
		public boolean cancel(boolean mayInterruptIfRunning) {
			synchronized (this) {
				if (done || cancelled) {
					return false;
				}
				cancelled = true;
				return true;
			}
		}

		@Override
		public boolean isCancelled() {
			return cancelled;
		}

		@Override
		public boolean isDone() {
			return done || cancelled;
		}

		@Override
		public Object get() {
			return null;
		}

		@Override
		public Object get(long timeout, TimeUnit unit) {
			return null;
		}

		@Override
		public long getDelay(TimeUnit unit) {
			return unit.convert(delayMillis, TimeUnit.MILLISECONDS);
		}

		@Override
		public int compareTo(Delayed other) {
			return Long.compare(getDelay(TimeUnit.MILLISECONDS), other.getDelay(TimeUnit.MILLISECONDS));
		}
	}

	private static final class WrappedScheduledFuture<V> implements ScheduledFuture<V> {

		private final ManualTask delegate;

		private WrappedScheduledFuture(ManualTask delegate) {
			this.delegate = delegate;
		}

		@Override
		public long getDelay(TimeUnit unit) {
			return delegate.getDelay(unit);
		}

		@Override
		public int compareTo(Delayed other) {
			return delegate.compareTo(other);
		}

		@Override
		public boolean cancel(boolean mayInterruptIfRunning) {
			return delegate.cancel(mayInterruptIfRunning);
		}

		@Override
		public boolean isCancelled() {
			return delegate.isCancelled();
		}

		@Override
		public boolean isDone() {
			return delegate.isDone();
		}

		@Override
		public V get() {
			return null;
		}

		@Override
		public V get(long timeout, TimeUnit unit) {
			return null;
		}
	}
}
