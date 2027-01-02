// SPDX-License-Identifier: MIT OR Apache-2.0
//! Process-wide registry of loaded models: scanners and gateways in one
//! process that load the same model (same key) share one instance instead of
//! loading it again. An entry lives as long as one holder keeps it; the
//! registry itself holds only weak references.
use std::{
    any::{Any, TypeId},
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak},
};

/// A model, once it is loaded. Its lock is held while it loads.
type Entry = Arc<Mutex<Option<Weak<dyn Any + Send + Sync>>>>;

static MODELS: LazyLock<Mutex<HashMap<(TypeId, String), Entry>>> = LazyLock::new(Default::default);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The loaded `T` under `key`, loading it with `load` when no holder keeps
/// one. A load holds the lock of its key only: one model loads once even when
/// two hosts start together, and different models load at the same time.
pub fn shared<T, E>(key: &str, load: impl FnOnce() -> Result<T, E>) -> Result<Arc<T>, E>
where
    T: Send + Sync + 'static,
{
    let entry = {
        let mut models = lock(&MODELS);
        // An entry that a load holds is in use; its lock is not waited for.
        models.retain(|_, entry| {
            Arc::strong_count(entry) > 1
                || lock(entry)
                    .as_ref()
                    .is_some_and(|model| model.strong_count() > 0)
        });
        let slot = (TypeId::of::<T>(), key.to_owned());
        Arc::clone(models.entry(slot).or_default())
    };
    let mut loaded = lock(&entry);
    if let Some(model) = loaded
        .as_ref()
        .and_then(Weak::upgrade)
        .and_then(|model| model.downcast::<T>().ok())
    {
        return Ok(model);
    }
    let model = Arc::new(load()?);
    let weak: Weak<T> = Arc::downgrade(&model);
    *loaded = Some(weak);
    Ok(model)
}

#[cfg(test)]
mod tests {
    use super::shared;
    use std::sync::{mpsc, Arc, Barrier};
    use std::time::Duration;

    #[test]
    fn equal_keys_share_one_instance_while_it_is_held() {
        let mut loads = 0;
        let mut load = || {
            loads += 1;
            Ok::<_, ()>(String::from("model"))
        };
        let first = shared("shared_models::equal", &mut load).unwrap();
        let second = shared("shared_models::equal", &mut load).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let other = shared("shared_models::other", &mut load).unwrap();
        assert!(!Arc::ptr_eq(&first, &other));
        drop((first, second));
        let reloaded = shared("shared_models::equal", &mut load).unwrap();
        assert_eq!(*reloaded, "model");
        assert_eq!(loads, 3, "a released model loads again");
    }

    #[test]
    fn a_failed_load_is_returned_and_not_kept() {
        assert_eq!(
            shared::<u8, _>("shared_models::fails", || Err("bad")),
            Err("bad")
        );
        assert_eq!(
            *shared("shared_models::fails", || Ok::<u8, ()>(7)).unwrap(),
            7
        );
    }

    #[test]
    fn different_models_load_at_the_same_time_and_one_model_once() {
        let (started, other) = (mpsc::channel(), mpsc::channel());
        let load = |key: &str, started: mpsc::Sender<()>, other: mpsc::Receiver<()>| {
            shared(key, || {
                started.send(()).unwrap();
                other.recv_timeout(Duration::from_secs(20)).map(|()| 7)
            })
            .map(|model| *model)
        };
        std::thread::scope(|scope| {
            let first = scope.spawn(|| load("shared_models::a", started.0, other.1));
            assert_eq!(load("shared_models::b", other.0, started.1), Ok(7));
            assert_eq!(first.join().unwrap(), Ok(7));
        });

        let barrier = Barrier::new(4);
        let models: Vec<Arc<String>> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        shared("shared_models::once", || Ok::<_, ()>(String::from("model")))
                            .unwrap()
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(models.iter().all(|model| Arc::ptr_eq(model, &models[0])));
    }
}
