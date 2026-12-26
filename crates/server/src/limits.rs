//! Short-lived state kept in memory: unfinished attempts and attempt counters.

use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use uuid::Uuid;

const CAPACITY: usize = 10_000;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // The maps stay consistent even if another request panicked.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Removes outdated entries, and the least valuable one if the map is still full.
fn make_room<K: Clone + Eq + Hash, V, O: Ord>(
    map: &mut HashMap<K, V>,
    started: impl Fn(&V) -> Instant,
    value_of: impl Fn(&V) -> O,
    lifetime: Duration,
) {
    if map.len() < CAPACITY {
        return;
    }
    map.retain(|_, value| started(value).elapsed() < lifetime);
    if map.len() >= CAPACITY {
        let least = map
            .iter()
            .min_by_key(|(_, value)| value_of(value))
            .map(|(key, _)| key.clone());
        if let Some(key) = least {
            map.remove(&key);
        }
    }
}

/// Exchanges waiting for their next message. Each can be used once.
pub(crate) struct Attempts<T> {
    lifetime: Duration,
    map: Mutex<HashMap<Uuid, (Instant, T)>>,
}

impl<T> Attempts<T> {
    pub(crate) fn new(lifetime: Duration) -> Self {
        Self {
            lifetime,
            map: Mutex::default(),
        }
    }

    pub(crate) fn insert(&self, value: T) -> Uuid {
        let id = Uuid::new_v4();
        let mut map = lock(&self.map);
        make_room(
            &mut map,
            |(started, _)| *started,
            |(started, _)| *started,
            self.lifetime,
        );
        map.insert(id, (Instant::now(), value));
        id
    }

    /// Allows another try of an exchange that was taken.
    pub(crate) fn put_back(&self, id: Uuid, value: T) {
        let mut map = lock(&self.map);
        make_room(
            &mut map,
            |(started, _)| *started,
            |(started, _)| *started,
            self.lifetime,
        );
        map.insert(id, (Instant::now(), value));
    }

    /// Reads a result that stays valid until it is taken.
    pub(crate) fn peek(&self, id: Uuid) -> Option<T>
    where
        T: Clone,
    {
        let map = lock(&self.map);
        let (started, value) = map.get(&id)?;
        (started.elapsed() < self.lifetime).then(|| value.clone())
    }

    pub(crate) fn take(&self, id: Uuid) -> Option<T> {
        let (started, value) = lock(&self.map).remove(&id)?;
        (started.elapsed() < self.lifetime).then_some(value)
    }
}

/// Counts attempts per key within a fixed window.
pub(crate) struct Limiter {
    window: Duration,
    map: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Limiter {
    pub(crate) fn new(window: Duration) -> Self {
        Self {
            window,
            map: Mutex::default(),
        }
    }

    /// Counts one attempt and returns whether it is still allowed.
    pub(crate) fn allow(&self, key: &str, maximum: u32) -> bool {
        let mut map = lock(&self.map);
        // High counters stay: otherwise a flood of other names would reset them.
        make_room(
            &mut map,
            |(started, _)| *started,
            |(started, count)| (*count, *started),
            self.window,
        );
        let entry = map
            .entry(key.to_owned())
            .or_insert_with(|| (Instant::now(), 0));
        if entry.0.elapsed() >= self.window {
            *entry = (Instant::now(), 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= maximum
    }

    /// Takes back one attempt that turned out to be legitimate.
    pub(crate) fn forgive(&self, key: &str) {
        if let Some((_, count)) = lock(&self.map).get_mut(key) {
            *count = count.saturating_sub(1);
        }
    }

    /// Forgets a key after success.
    pub(crate) fn reset(&self, key: &str) {
        lock(&self.map).remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempts_work_once_and_expire() {
        let attempts = Attempts::new(Duration::from_secs(60));
        let id = attempts.insert(7);
        assert_eq!(attempts.take(Uuid::new_v4()), None);
        assert_eq!(attempts.take(id), Some(7));
        assert_eq!(attempts.take(id), None);

        let expired = Attempts::new(Duration::ZERO);
        let id = expired.insert(7);
        assert_eq!(expired.take(id), None);
    }

    #[test]
    fn limiter_blocks_and_recovers() {
        let limiter = Limiter::new(Duration::from_secs(60));
        assert_eq!(
            [(); 4].map(|()| limiter.allow("a", 3)),
            [true, true, true, false]
        );
        assert!(limiter.allow("b", 3));
        limiter.reset("a");
        assert!(limiter.allow("a", 3));

        let instant = Limiter::new(Duration::ZERO);
        assert!((0..10).all(|_| instant.allow("a", 1)));
    }

    #[test]
    fn a_flood_does_not_reset_counters() {
        let limiter = Limiter::new(Duration::from_secs(60));
        for _ in 0..3 {
            limiter.allow("victim", 3);
        }
        for index in 0..CAPACITY * 2 {
            limiter.allow(&index.to_string(), 3);
        }
        assert!(!limiter.allow("victim", 3));
        limiter.forgive("victim");
        limiter.forgive("victim");
        assert!(limiter.allow("victim", 3));
    }

    #[test]
    fn memory_is_bounded() {
        let limiter = Limiter::new(Duration::from_secs(60));
        for index in 0..CAPACITY + 50 {
            limiter.allow(&index.to_string(), 1);
        }
        assert!(lock(&limiter.map).len() <= CAPACITY);
    }
}
