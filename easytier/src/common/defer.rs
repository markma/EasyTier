#[doc(hidden)]
pub struct Defer<F: FnOnce()> {
    // internal struct used by defer! macro
    func: Option<F>,
}

impl<F: FnOnce()> Defer<F> {
    pub fn new(func: F) -> Self {
        Self { func: Some(func) }
    }
}

impl<F: FnOnce()> Drop for Defer<F> {
    fn drop(&mut self) {
        if let Some(f) = self.func.take() {
            f()
        }
    }
}

#[macro_export]
macro_rules! defer {
	( $($tt:tt)* ) => {
		let _deferred = $crate::common::defer::Defer::new(|| { $($tt)* });
	};
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Arc;

    #[test]
    fn test_defer_runs_on_drop() {
        let called = Arc::new(AtomicBool::new(false));
        let called_clone = called.clone();

        {
            let _d = Defer::new(move || {
                called_clone.store(true, Ordering::SeqCst);
            });
            assert!(!called.load(Ordering::SeqCst));
        }

        assert!(called.load(Ordering::SeqCst));
    }

    #[test]
    fn test_defer_runs_in_reverse_order() {
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));

        {
            let o1 = order.clone();
            let _d1 = Defer::new(move || o1.lock().unwrap().push(1));
            let o2 = order.clone();
            let _d2 = Defer::new(move || o2.lock().unwrap().push(2));
            let o3 = order.clone();
            let _d3 = Defer::new(move || o3.lock().unwrap().push(3));
        }

        // Rust drops local variables in reverse declaration order
        assert_eq!(*order.lock().unwrap(), vec![3, 2, 1]);
    }

    #[test]
    fn test_defer_macro() {
        let counter = Arc::new(AtomicU32::new(0));

        {
            let c = counter.clone();
            defer! { c.fetch_add(1, Ordering::SeqCst); }
            assert_eq!(counter.load(Ordering::SeqCst), 0);
        }

        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_defer_with_multiple_statements() {
        let a = Arc::new(AtomicU32::new(0));
        let b = Arc::new(AtomicU32::new(0));

        {
            let a_clone = a.clone();
            let b_clone = b.clone();
            defer! {
                a_clone.store(10, Ordering::SeqCst);
                b_clone.store(20, Ordering::SeqCst);
            }
        }

        assert_eq!(a.load(Ordering::SeqCst), 10);
        assert_eq!(b.load(Ordering::SeqCst), 20);
    }
}
