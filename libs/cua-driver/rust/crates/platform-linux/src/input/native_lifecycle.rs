//! Native input edge admission and checked cleanup, shared by the real X11 backend.
use std::collections::HashSet;

/// Evidence from checked release calls and synchronization. The containing
/// native session is responsible for closing and draining under its backend lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedInputCleanup {
    pub released_keys: usize,
    pub released_buttons: usize,
    pub drained: bool,
    pub synchronized: bool,
}

/// An authorization adapter validates each bounded native mutation. Its state
/// lock must be released before native I/O so revocation can proceed.
pub trait NativeInputDispatchGuard<E> {
    fn with_native_event(&self, operation: &mut dyn FnMut() -> Result<(), E>) -> Result<(), E>;
}

/// Execute one authority-checked edge and retain uncertain downs for cleanup.
pub fn authorized_native_edge<E>(
    authority: &dyn NativeInputDispatchGuard<E>,
    held: &mut HashSet<u8>,
    code: u8,
    press: bool,
    operation: &mut dyn FnMut() -> Result<(), E>,
) -> Result<(), E> {
    authority.with_native_event(&mut || {
        if press {
            held.insert(code);
        }
        operation()?;
        if !press {
            held.remove(&code);
        }
        Ok(())
    })
}

/// Native cleanup seam: implementations must check the server response for
/// every release and synchronization. Used by the X11 lease, not a test hook.
pub trait NativeCleanupBackend<E> {
    fn release_key(&mut self, code: u8) -> Result<(), E>;
    fn release_button(&mut self, button: u8) -> Result<(), E>;
    fn synchronize(&mut self) -> Result<(), E>;
}

/// Preserve failed edges for retry. Even checked releases remain uncertain
/// when synchronization fails, so that attempt cannot discard held tracking.
pub fn checked_native_cleanup<E>(
    backend: &mut dyn NativeCleanupBackend<E>,
    keys: &mut HashSet<u8>,
    buttons: &mut HashSet<u8>,
) -> Result<CheckedInputCleanup, E> {
    let mut first_error = None;
    let mut released_keys = Vec::new();
    let mut released_buttons = Vec::new();
    for key in keys.iter().copied() {
        match backend.release_key(key) {
            Ok(()) => released_keys.push(key),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    for button in buttons.iter().copied() {
        match backend.release_button(button) {
            Ok(()) => released_buttons.push(button),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    match backend.synchronize() {
        Ok(()) => {
            for key in &released_keys {
                keys.remove(key);
            }
            for button in &released_buttons {
                buttons.remove(button);
            }
        }
        Err(error) => {
            first_error.get_or_insert(error);
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    Ok(CheckedInputCleanup {
        released_keys: released_keys.len(),
        released_buttons: released_buttons.len(),
        drained: true,
        synchronized: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    struct CleanupProbe {
        calls: Vec<String>,
        failed_key: Option<u8>,
        failed_sync: bool,
    }
    impl NativeCleanupBackend<&'static str> for CleanupProbe {
        fn release_key(&mut self, key: u8) -> Result<(), &'static str> {
            self.calls.push(format!("key:{key}"));
            if self.failed_key == Some(key) {
                return Err("key refused");
            }
            Ok(())
        }
        fn release_button(&mut self, button: u8) -> Result<(), &'static str> {
            self.calls.push(format!("button:{button}"));
            Ok(())
        }
        fn synchronize(&mut self) -> Result<(), &'static str> {
            self.calls.push("sync".into());
            if self.failed_sync {
                return Err("sync refused");
            }
            Ok(())
        }
    }

    #[test]
    fn checked_cleanup_attempts_remaining_edges_after_failure() {
        let mut backend = CleanupProbe {
            calls: vec![],
            failed_key: Some(1),
            failed_sync: false,
        };
        let mut keys = HashSet::from([1, 2]);
        let mut buttons = HashSet::from([3]);
        let error = checked_native_cleanup(&mut backend, &mut keys, &mut buttons).unwrap_err();
        assert_eq!(error, "key refused");
        assert_eq!(keys, HashSet::from([1]));
        assert!(buttons.is_empty());
        assert_eq!(backend.calls.last().unwrap(), "sync");
        assert_eq!(backend.calls.len(), 4);
        assert!(backend.calls.contains(&"key:1".into()));
        assert!(backend.calls.contains(&"key:2".into()));
        assert!(backend.calls.contains(&"button:3".into()));
        // Retry must perform actual remaining releases and a new checked sync.
        backend.calls.clear();
        backend.failed_key = None;
        assert_eq!(
            checked_native_cleanup(&mut backend, &mut keys, &mut buttons).unwrap(),
            CheckedInputCleanup {
                released_keys: 1,
                released_buttons: 0,
                drained: true,
                synchronized: true,
            }
        );
        assert_eq!(backend.calls, ["key:1", "sync"]);
        assert!(keys.is_empty());
    }

    #[test]
    fn checked_cleanup_requires_synchronization() {
        let mut backend = CleanupProbe {
            calls: vec![],
            failed_key: None,
            failed_sync: true,
        };
        let mut keys = HashSet::from([1]);
        let mut buttons = HashSet::from([2]);
        let error = checked_native_cleanup(&mut backend, &mut keys, &mut buttons).unwrap_err();
        assert_eq!(error, "sync refused");
        assert_eq!(keys, HashSet::from([1]));
        assert_eq!(buttons, HashSet::from([2]));
        backend.calls.clear();
        backend.failed_sync = false;
        assert_eq!(
            checked_native_cleanup(&mut backend, &mut keys, &mut buttons).unwrap(),
            CheckedInputCleanup {
                released_keys: 1,
                released_buttons: 1,
                drained: true,
                synchronized: true,
            }
        );
        assert_eq!(backend.calls, ["key:1", "button:2", "sync"]);
        assert!(keys.is_empty());
        assert!(buttons.is_empty());
    }

    #[test]
    fn successful_retry_never_discards_failed_edges_before_sync() {
        let mut backend = CleanupProbe {
            calls: vec![],
            failed_key: Some(1),
            failed_sync: true,
        };
        let mut keys = HashSet::from([1, 2]);
        let mut buttons = HashSet::from([3]);
        assert_eq!(
            checked_native_cleanup(&mut backend, &mut keys, &mut buttons).unwrap_err(),
            "key refused"
        );
        assert_eq!(keys, HashSet::from([1, 2]));
        assert_eq!(buttons, HashSet::from([3]));
        backend.failed_key = None;
        assert_eq!(
            checked_native_cleanup(&mut backend, &mut keys, &mut buttons).unwrap_err(),
            "sync refused"
        );
        assert_eq!(keys, HashSet::from([1, 2]));
        assert_eq!(buttons, HashSet::from([3]));
        backend.failed_sync = false;
        backend.calls.clear();
        assert!(
            checked_native_cleanup(&mut backend, &mut keys, &mut buttons)
                .unwrap()
                .synchronized
        );
        assert_eq!(backend.calls.len(), 4);
        assert_eq!(backend.calls.last().unwrap(), "sync");
        assert!(keys.is_empty());
        assert!(buttons.is_empty());
    }

    struct GenerationProbe(std::cell::Cell<bool>);
    impl NativeInputDispatchGuard<&'static str> for GenerationProbe {
        fn with_native_event(
            &self,
            operation: &mut dyn FnMut() -> Result<(), &'static str>,
        ) -> Result<(), &'static str> {
            if self.0.get() {
                Err("revoked")
            } else {
                operation()
            }
        }
    }

    #[test]
    fn revoked_next_native_edge_does_not_run_and_retains_cleanup_state() {
        let authority = GenerationProbe(std::cell::Cell::new(false));
        let mut held = HashSet::new();
        let mut calls = 0;
        authorized_native_edge(&authority, &mut held, 7, true, &mut || {
            calls += 1;
            Ok(())
        })
        .unwrap();
        authority.0.set(true);
        let error = authorized_native_edge(&authority, &mut held, 7, false, &mut || {
            calls += 1;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error, "revoked");
        assert_eq!(calls, 1);
        assert!(held.contains(&7));
    }

    #[test]
    fn failed_native_down_is_retained_for_checked_cleanup() {
        let authority = GenerationProbe(std::cell::Cell::new(false));
        let mut held = HashSet::new();
        let error = authorized_native_edge(&authority, &mut held, 8, true, &mut || {
            Err("native refused")
        })
        .unwrap_err();
        assert_eq!(error, "native refused");
        assert!(held.contains(&8));
    }
}
