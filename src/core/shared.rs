//! A part of the state that copies share until one of them writes.
//!
//! A block is checked on copies of the state, and its root is folded from the
//! root of every module. Copied and hashed in full each time, a module costs
//! every block what it holds, used or not: rows somebody paid for once slowed
//! every block after. [`Shared`] makes the copy of an untouched module a
//! counter and keeps its root until somebody writes to it.

use std::ops::{Deref, DerefMut};
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// `T` behind a shared pointer that is copied on the first write, together
/// with the root of the value as it stands.
#[derive(Clone, Default)]
pub struct Shared<T> {
    value: Arc<T>,
    /// Emptied by every mutable borrow, the only way the value can change.
    root: OnceLock<[u8; 32]>,
    /// Emptied with the root.
    totals: OnceLock<[u64; 3]>,
}

impl<T> Shared<T> {
    /// The root `of` gives for the value, computed once per write. One value
    /// has one root here: every caller passes the same function.
    pub(crate) fn root_of(&self, of: impl FnOnce(&T) -> [u8; 32]) -> [u8; 32] {
        *self.root.get_or_init(|| of(&self.value))
    }

    /// Three sums `of` reads off the value, computed once per write: what a
    /// node measures over every row on every block. They must depend on the
    /// value alone, and every caller passes the same function.
    pub(crate) fn totals_of(&self, of: impl FnOnce(&T) -> [u64; 3]) -> [u64; 3] {
        *self.totals.get_or_init(|| of(&self.value))
    }
}

impl<T: Clone> Shared<T> {
    /// A step every block takes: `change` runs, and the value is taken for
    /// written, only when `due` finds something for it to do.
    pub(crate) fn change_if(&mut self, due: impl FnOnce(&T) -> bool, change: impl FnOnce(&mut T)) {
        if due(&self.value) {
            change(self);
        }
    }

    #[cfg(test)]
    pub(crate) fn is_shared_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.value, &other.value)
    }
}

impl<T> From<T> for Shared<T> {
    fn from(value: T) -> Self {
        Self {
            value: Arc::new(value),
            root: OnceLock::new(),
            totals: OnceLock::new(),
        }
    }
}

impl<T> Deref for Shared<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T: Clone> DerefMut for Shared<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.root.take();
        self.totals.take();
        Arc::make_mut(&mut self.value)
    }
}

impl<T: PartialEq> PartialEq for Shared<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T: Eq> Eq for Shared<T> {}

impl<T: std::fmt::Debug> std::fmt::Debug for Shared<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.value.fmt(f)
    }
}

impl<T: Serialize> Serialize for Shared<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.value.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Shared<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(Self::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(value: &[u8]) -> [u8; 32] {
        crate::core::hash::hash_fields_bytes(&[value])
    }

    #[test]
    fn a_copy_is_shared_until_somebody_writes() {
        let mut first = Shared::from(vec![1u8]);
        let second = first.clone();
        assert!(Arc::ptr_eq(&first.value, &second.value));
        first.push(2);
        assert_eq!((&*first, &*second), (&vec![1, 2], &vec![1]));
    }

    #[test]
    fn a_root_is_computed_once_and_dies_with_the_value() {
        let mut held = Shared::from(vec![1u8]);
        let before = held.root_of(|v| root(v));
        let copy = held.clone();
        assert_eq!(copy.root_of(|_| unreachable!("the copy knows it")), before);
        held.push(2);
        assert_eq!(held.root_of(|v| root(v)), root(&[1, 2]));
        assert_eq!(copy.root_of(|v| root(v)), before);
        // So do the sums read off it.
        assert_eq!(held.totals_of(|v| [v.len() as u64, 0, 0]), [2, 0, 0]);
        assert_eq!(held.totals_of(|_| unreachable!("known")), [2, 0, 0]);
        held.push(3);
        assert_eq!(held.totals_of(|v| [v.len() as u64, 0, 0]), [3, 0, 0]);
        // Assignment replaces the root with the value.
        held = copy;
        assert_eq!(held.root_of(|v| root(v)), before);
    }

    #[test]
    fn the_bytes_are_those_of_the_value() {
        let held = Shared::from(vec![1u8, 2]);
        let bytes = bincode::serialize(&held).unwrap();
        assert_eq!(bytes, bincode::serialize(&vec![1u8, 2]).unwrap());
        assert_eq!(
            bincode::deserialize::<Shared<Vec<u8>>>(&bytes).unwrap(),
            held
        );
    }
}
