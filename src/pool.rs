//! Connection pool. Transport-agnostic: the factory mints connections, so
//! plain TCP, TLS, or anything else pools the same way.

use std::future::Future;
use std::num::NonZeroU8;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chrono_machines::{Exponential, Retry, Strategy};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::connection::BoltConnection;
use crate::error::{BoltError, Result};

const BACKOFF: Exponential =
    match Exponential::new(Duration::from_millis(100), 2.0, Duration::from_secs(2), 1.0) {
        Some(shape) => shape,
        None => panic!("invalid backoff shape"),
    };

pub(crate) const fn retry_policy(attempts: u8) -> Retry {
    let budget = match NonZeroU8::new(attempts) {
        Some(n) => n,
        None => NonZeroU8::MIN,
    };
    Retry::new(Strategy::Exponential(BACKOFF), Some(budget))
}

type Factory =
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<BoltConnection>> + Send>> + Send + Sync;

#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub max_size: usize,
    /// Idle connections older than this are closed on checkout.
    pub idle_timeout: Option<Duration>,
    /// Connections older than this are recycled instead of reused.
    pub max_lifetime: Option<Duration>,
    /// Connect attempts before giving up (exponential backoff between tries).
    /// Only [transient](BoltError::is_transient) errors are retried.
    pub connect_attempts: u8,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_size: 8,
            idle_timeout: Some(Duration::from_mins(5)),
            max_lifetime: Some(Duration::from_hours(1)),
            connect_attempts: 3,
        }
    }
}

struct Idle {
    conn: BoltConnection,
    created_at: Instant,
    idled_at: Instant,
}

#[derive(Clone)]
pub struct Pool {
    inner: Arc<PoolInner>,
}

struct PoolInner {
    factory: Box<Factory>,
    config: PoolConfig,
    /// A plain mutex: held only to push or pop, never across an await, so
    /// `Drop` can always take it instead of giving the connection up.
    idle: Mutex<Vec<Idle>>,
    /// Closed by [`Pool::close`]; checkouts then fail.
    permits: Arc<Semaphore>,
    acquire_timeout: Mutex<Option<Duration>>,
}

impl PoolInner {
    fn idle(&self) -> MutexGuard<'_, Vec<Idle>> {
        // Push/pop cannot leave the Vec inconsistent; a panic elsewhere while
        // holding the lock poisons nothing that matters.
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Pool {
    /// `max_size` connections with default timeouts/backoff.
    pub fn new<F, Fut>(max_size: usize, factory: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<BoltConnection>> + Send + 'static,
    {
        Self::with_config(
            PoolConfig {
                max_size,
                ..PoolConfig::default()
            },
            factory,
        )
    }

    pub fn with_config<F, Fut>(config: PoolConfig, factory: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<BoltConnection>> + Send + 'static,
    {
        Self {
            inner: Arc::new(PoolInner {
                factory: Box::new(move || Box::pin(factory())),
                permits: Arc::new(Semaphore::new(config.max_size.max(1))),
                config,
                idle: Mutex::new(Vec::new()),
                acquire_timeout: Mutex::new(None),
            }),
        }
    }

    /// Bound every [`get`](Self::get): waiting for a free slot, probing an
    /// idle connection and connecting (retries included) must all finish
    /// within `timeout`, or the checkout fails with [`BoltError::Timeout`].
    /// Without one, a checkout waits as long as it takes. Applies to every
    /// clone of this pool.
    #[must_use]
    pub fn with_acquire_timeout(self, timeout: Duration) -> Self {
        *self
            .inner
            .acquire_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(timeout);
        self
    }

    /// Close the pool: checkouts fail with [`BoltError::Closed`] from now
    /// on (waiting ones included), idle connections get a GOODBYE, and
    /// connections still checked out are closed when they come back.
    pub async fn close(&self) {
        self.inner.permits.close();
        let idle = std::mem::take(&mut *self.inner.idle());
        for idle in idle {
            // Best effort; a dead peer must not hold up shutdown.
            let _ = tokio::time::timeout(Duration::from_secs(1), idle.conn.close()).await;
        }
    }

    /// Whether [`close`](Self::close) was called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.permits.is_closed()
    }

    /// Checkout. Idle connections are aged out (idle/lifetime) then RESET-probed;
    /// dead ones are discarded and a fresh one is minted with backoff.
    pub async fn get(&self) -> Result<PooledConnection> {
        let limit = *self
            .inner
            .acquire_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match limit {
            Some(limit) => tokio::time::timeout(limit, self.checkout())
                .await
                .map_err(|_| BoltError::Timeout("pool checkout"))?,
            None => self.checkout().await,
        }
    }

    async fn checkout(&self) -> Result<PooledConnection> {
        let permit = self
            .inner
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| BoltError::Closed("pool closed".into()))?;

        loop {
            let Some(idle) = self.inner.idle().pop() else {
                break;
            };
            if self.expired(idle.created_at, idle.idled_at) {
                continue;
            }
            let mut conn = idle.conn;
            if conn.is_reusable() && conn.reset().await.is_ok() {
                return Ok(self.wrap(conn, idle.created_at, permit));
            }
        }

        let conn = self.mint().await?;
        Ok(self.wrap(conn, Instant::now(), permit))
    }

    fn expired(&self, created_at: Instant, idled_at: Instant) -> bool {
        let cfg = &self.inner.config;
        cfg.idle_timeout.is_some_and(|t| idled_at.elapsed() > t)
            || cfg.max_lifetime.is_some_and(|t| created_at.elapsed() > t)
    }

    async fn mint(&self) -> Result<BoltConnection> {
        let mut retry = retry_policy(self.inner.config.connect_attempts);
        loop {
            match (self.inner.factory)().await {
                Ok(conn) => return Ok(conn),
                // Bad credentials, TLS or config: retrying only delays the error.
                Err(e) if !e.is_transient() => return Err(e),
                Err(e) => {
                    let Ok(delay) = retry.failed(rand::random()) else {
                        return Err(e);
                    };
                    bolt_debug!(attempt = retry.failures(), ?delay, error = %e, "connect failed; backing off");
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    fn wrap(
        &self,
        conn: BoltConnection,
        created_at: Instant,
        permit: OwnedSemaphorePermit,
    ) -> PooledConnection {
        PooledConnection {
            conn: Some(conn),
            created_at,
            inner: self.inner.clone(),
            _permit: permit,
        }
    }
}

/// A checked-out connection; returns to the pool on drop if it is still
/// usable. One dropped with a reply outstanding (its query was cancelled) or
/// with its framing lost is closed instead.
pub struct PooledConnection {
    conn: Option<BoltConnection>,
    created_at: Instant,
    inner: Arc<PoolInner>,
    _permit: OwnedSemaphorePermit,
}

impl PooledConnection {
    /// Take the connection out of pool management permanently.
    ///
    /// # Panics
    /// If already detached (impossible through the public API).
    #[must_use]
    pub fn detach(mut self) -> BoltConnection {
        self.conn.take().expect("connection already detached")
    }
}

impl Deref for PooledConnection {
    type Target = BoltConnection;
    fn deref(&self) -> &BoltConnection {
        self.conn.as_ref().expect("connection already detached")
    }
}

impl DerefMut for PooledConnection {
    fn deref_mut(&mut self) -> &mut BoltConnection {
        self.conn.as_mut().expect("connection already detached")
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if !conn.is_reusable() {
                bolt_debug!("discarding a connection left mid-exchange");
                return;
            }
            if self.inner.permits.is_closed() {
                return; // pool closed while this was checked out
            }
            self.inner.idle().push(Idle {
                conn,
                created_at: self.created_at,
                idled_at: Instant::now(),
            });
        }
    }
}

#[cfg(test)]
mod test;
