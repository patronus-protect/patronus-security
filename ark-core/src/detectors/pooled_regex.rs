// SPDX-License-Identifier: MIT OR Apache-2.0
//! Regexes whose search caches share one memory budget.
//!
//! A search needs a cache (the states of the lazy DFA, the thread lists of the
//! NFA engines) that grows with the texts it reads. `regex::Regex` keeps one
//! per regex and thread for as long as the regex lives, which adds up to
//! several hundred MB over the rule catalogues. A [`PooledRegex`] keeps its
//! caches between searches too, but once the caches of all of them exceed
//! [`CACHE_BUDGET_BYTES`], they are freed and grow again as searches need
//! them. A cache only saves work: it never changes what a search finds.
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex, MutexGuard, PoisonError, TryLockError, Weak,
};

use regex_automata::{
    meta::{self, Cache},
    util::captures::Captures,
    Input, Match,
};
use regex_syntax::hir::Hir;

use super::dlp::prefilter::RULE_DFA_CACHE_BYTES;

/// Heap memory that the caches of all [`PooledRegex`] may hold together, over
/// all threads. With 64 MB, varied texts freed the caches so often that 16
/// parallel scans of 4 KiB texts were a third slower.
const CACHE_BUDGET_BYTES: usize = 256 << 20;

static BUDGET: Budget = Budget::new(CACHE_BUDGET_BYTES);

/// The caches of a set of regexes and the memory they hold.
#[derive(Debug)]
struct Budget {
    limit: usize,
    bytes: AtomicUsize,
    pools: Mutex<Vec<Weak<Pool>>>,
}

/// The idle caches of one regex, each with the bytes counted for it.
#[derive(Debug)]
struct Pool {
    budget: &'static Budget,
    idle: Mutex<Vec<(Box<Cache>, usize)>>,
}

/// The guarded value; a panic elsewhere leaves a list of caches intact.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Budget {
    const fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes: AtomicUsize::new(0),
            pools: Mutex::new(Vec::new()),
        }
    }

    fn pool(&'static self) -> Arc<Pool> {
        let pool = Arc::new(Pool {
            budget: self,
            idle: Mutex::default(),
        });
        let mut pools = lock(&self.pools);
        if pools.len() == pools.capacity() {
            pools.retain(|pool| pool.strong_count() > 0);
        }
        pools.push(Arc::downgrade(&pool));
        pool
    }

    /// Frees every idle cache, unless another thread is doing so.
    fn free_idle(&self) {
        let pools = match self.pools.try_lock() {
            Ok(pools) => pools,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        for pool in pools.iter().filter_map(Weak::upgrade) {
            pool.free_idle();
        }
    }
}

impl Pool {
    fn free_idle(&self) {
        let idle = std::mem::take(&mut *lock(&self.idle));
        let bytes = idle.iter().map(|(_, bytes)| bytes).sum();
        self.budget.bytes.fetch_sub(bytes, Ordering::Relaxed);
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.free_idle();
    }
}

/// A regex with the syntax and semantics of `regex::Regex` that can also be
/// searched anchored.
#[derive(Debug)]
pub(crate) struct PooledRegex {
    regex: meta::Regex,
    pool: Arc<Pool>,
}

impl PooledRegex {
    pub fn new(pattern: &str) -> Self {
        Self::build(pattern, &BUDGET)
    }

    /// The regex of a rule on symbols ([`super::alphabet`]), whose text is
    /// not UTF-8.
    pub fn on_symbols(rule: &Hir) -> Self {
        let regex = meta::Builder::new()
            .configure(Self::config().utf8_empty(false))
            .build_from_hir(rule)
            .expect("a valid rule");
        Self::pooled(regex, &BUDGET)
    }

    fn config() -> meta::Config {
        // The lazy DFA of a long bounded rule needs room for its states; a
        // full cache would fall back to a slow search.
        meta::Config::new().hybrid_cache_capacity(RULE_DFA_CACHE_BYTES)
    }

    fn build(pattern: &str, budget: &'static Budget) -> Self {
        let regex = meta::Builder::new()
            .configure(Self::config())
            .build(pattern)
            .expect("a valid rule pattern");
        Self::pooled(regex, budget)
    }

    fn pooled(regex: meta::Regex, budget: &'static Budget) -> Self {
        Self {
            regex,
            pool: budget.pool(),
        }
    }

    pub fn regex(&self) -> &meta::Regex {
        &self.regex
    }

    pub fn is_match(&self, input: Input<'_>) -> bool {
        self.with_cache(|cache| self.regex.search_half_with(cache, &input.earliest(true)))
            .is_some()
    }

    pub fn find(&self, input: &Input<'_>) -> Option<Match> {
        self.with_cache(|cache| self.regex.search_with(cache, input))
    }

    /// The start of the leftmost match from `at`, as `Regex::find_at`.
    pub fn start_at(&self, text: &str, at: usize) -> Option<usize> {
        self.find(&Input::new(text).range(at..))
            .map(|found| found.start())
    }

    pub fn captures(&self, input: &Input<'_>) -> Option<Captures> {
        let mut groups = self.regex.create_captures();
        self.with_cache(|cache| self.regex.search_captures_with(cache, input, &mut groups));
        groups.is_match().then_some(groups)
    }

    /// Runs `search` with an idle cache of this regex or a new one. No lock is
    /// held during the search.
    fn with_cache<R>(&self, search: impl FnOnce(&mut Cache) -> R) -> R {
        let idle = lock(&self.pool.idle).pop();
        let (mut cache, counted) = idle.unwrap_or_else(|| (Box::new(self.regex.create_cache()), 0));
        let result = search(&mut cache);
        let bytes = cache.memory_usage();
        lock(&self.pool.idle).push((cache, bytes));
        let budget = self.pool.budget;
        if bytes != counted {
            // Wrapping arithmetic: a cache can also have become smaller.
            let change = bytes.wrapping_sub(counted);
            budget.bytes.fetch_add(change, Ordering::Relaxed);
        }
        // Also for an unchanged cache: a sweep misses the caches in use.
        if budget.bytes.load(Ordering::Relaxed) > budget.limit {
            budget.free_idle();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATTERN: &str = r"(?i)(?P<verb>send|schicke)\s+(?:\w+\s+){0,3}keys?";

    fn regex(limit: usize) -> PooledRegex {
        let budget = Box::leak(Box::new(Budget::new(limit)));
        PooledRegex::build(PATTERN, budget)
    }

    fn idle_bytes(regex: &PooledRegex) -> usize {
        let idle = lock(&regex.pool.idle);
        idle.iter().map(|(cache, _)| cache.memory_usage()).sum()
    }

    fn counted(regex: &PooledRegex) -> usize {
        regex.pool.budget.bytes.load(Ordering::Relaxed)
    }

    #[test]
    fn caches_within_the_budget_are_kept_and_counted() {
        let regex = regex(usize::MAX);
        for text in ["", "send the key", "Schicke über größere Keys, send x"] {
            regex.captures(&Input::new(text));
            assert!(idle_bytes(&regex) > 0);
            assert_eq!(counted(&regex), idle_bytes(&regex));
        }
        assert_eq!(lock(&regex.pool.idle).len(), 1);
        let budget = regex.pool.budget;
        drop(regex);
        assert_eq!(budget.bytes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_search_over_the_budget_frees_every_idle_cache() {
        let first = regex(usize::MAX);
        first.start_at("send the key", 0);
        let limit = counted(&first) + 1;
        let budget = Box::leak(Box::new(Budget::new(limit)));
        let [first, second] = [(); 2].map(|()| PooledRegex::build(PATTERN, budget));
        first.start_at("send the key", 0);
        assert!(idle_bytes(&first) > 0);
        second.start_at("send the key", 0);
        assert_eq!(idle_bytes(&first) + idle_bytes(&second), 0);
        assert_eq!(counted(&first), 0);
    }

    #[test]
    fn a_cache_in_use_when_the_budget_was_exceeded_is_freed_on_return() {
        let regex = regex(usize::MAX / 4);
        let budget = regex.pool.budget;
        regex.start_at("send the key", 0);
        let counted = idle_bytes(&regex);
        regex.with_cache(|_| budget.bytes.fetch_add(budget.limit, Ordering::Relaxed));
        assert_eq!(idle_bytes(&regex), 0);
        assert!(counted > 0);
        assert_eq!(budget.bytes.load(Ordering::Relaxed), budget.limit);
    }

    /// A regex whose caches are freed after every search finds the same, also
    /// when several threads search it.
    #[test]
    fn freed_caches_change_no_match() {
        let text = "Größe: SEND the keys, schicke mir die Key; send no; send \u{212a}eys";
        let search = |regex: &PooledRegex| {
            let mut found = Vec::new();
            let mut at = 0;
            while let Some(groups) = regex.captures(&Input::new(text).range(at..)) {
                at = groups.get_group(0).unwrap().end;
                found.push(groups.iter().collect::<Vec<_>>());
            }
            found
        };
        let expected = search(&regex(usize::MAX));
        assert_eq!(expected.len(), 3);
        let freed = regex(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| assert_eq!(search(&freed), expected));
            }
        });
        assert!(freed.is_match(Input::new(text)));
        freed.pool.free_idle();
        assert_eq!(counted(&freed), 0);
    }
}
