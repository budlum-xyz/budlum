//! Pointers: a name of an account for the latest of a row of objects.
//!
//! A new value names the one it follows, so two writers of one account never
//! lose each other's work and every reader finds the same row. The registry
//! keeps the row back to its last whole value: every
//! [`WHOLE_EVERY`]th one is written without leaning on those before it.

use super::{Address, BudRegistry, ObjectKey, RegistryError};
use crate::bud::table::WHOLE_EVERY;

/// The most pointers one account keeps.
const MAX_POINTERS_PER_OWNER: usize = 1_024;

/// Where one pointer stands.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Pointer {
    /// The last whole value and every value after it, the latest last.
    pub row: Vec<ObjectKey>,
    /// How many values came before the latest.
    pub serial: u64,
    /// The epoch the pointer last moved.
    pub epoch: u64,
}

impl BudRegistry {
    /// The pointer `tag` of `owner`, while the object it names is live. What
    /// it named expired: the pointer is gone, and the next value is a first.
    #[must_use]
    pub fn pointer(&self, owner: &Address, tag: &[u8; 32]) -> Option<&Pointer> {
        self.pointers
            .get(&(*owner, *tag))
            .filter(|p| p.row.last().is_some_and(|o| self.names_live(o)))
    }

    fn names_live(&self, object: &ObjectKey) -> bool {
        self.resolve_live_object(object).is_some()
    }

    /// `SetPointer`: move `signer`'s pointer `tag` from `prev`, the value it
    /// has, to `object`, a live object of the signer.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadRecord`] before `pointer_1` opens, for a zero tag,
    /// a `prev` that is not the pointer's value, a whole value that leans on
    /// others, and past [`MAX_POINTERS_PER_OWNER`]; [`RegistryError::UnknownObject`]
    /// and [`RegistryError::NotAuthorized`] for the object.
    pub fn set_pointer(
        &mut self,
        tag: [u8; 32],
        signer: Address,
        object: &ObjectKey,
        prev: Option<ObjectKey>,
        epoch: u64,
    ) -> Result<(), RegistryError> {
        if !self.params.pointer_1_at(epoch) {
            return Err(RegistryError::BadRecord("pointers open with pointer_1"));
        }
        if tag == [0; 32] {
            return Err(RegistryError::BadRecord("zero pointer tag"));
        }
        let (live, entry) = self
            .resolve_live_object(object)
            .ok_or(RegistryError::UnknownObject)?;
        if entry.owner != signer {
            return Err(RegistryError::NotAuthorized);
        }
        let leans = entry.record.reference.base.is_some() || entry.record.reference.map.is_some();
        let (mut row, serial) = match self.pointer(&signer, &tag) {
            None => (Vec::new(), 0),
            Some(p) => (p.row.clone(), p.serial.saturating_add(1)),
        };
        if row.last() != prev.as_ref() {
            return Err(RegistryError::BadRecord(
                "a pointer moves only from the value it has",
            ));
        }
        if row.contains(&live) {
            return Err(RegistryError::BadRecord("the pointer had this value"));
        }
        if serial.is_multiple_of(WHOLE_EVERY) {
            if leans && serial > 0 {
                return Err(RegistryError::BadRecord("a whole value leans on nothing"));
            }
            row.clear();
        }
        let key = (signer, tag);
        if !self.pointers.contains_key(&key) {
            let own = (signer, [0; 32])..=(signer, [0xFF; 32]);
            if self.pointers.range(own).count() >= MAX_POINTERS_PER_OWNER {
                return Err(RegistryError::BadRecord("too many pointers"));
            }
        }
        row.push(live);
        self.pointers.insert(key, Pointer { row, serial, epoch });
        Ok(())
    }

    /// The values a reader that has `have` still needs, oldest first: those
    /// after it, or the row from its last whole value on.
    #[must_use]
    pub fn since(
        &self,
        owner: &Address,
        tag: &[u8; 32],
        have: Option<&ObjectKey>,
    ) -> Option<(&Pointer, &[ObjectKey])> {
        let p = self.pointer(owner, tag)?;
        let from = have
            .and_then(|h| p.row.iter().position(|o| o == h))
            .map_or(0, |i| i + 1);
        Some((p, p.row.get(from..).unwrap_or_default()))
    }

    /// Forget the pointers whose last value is gone.
    pub(super) fn drop_dead_pointers(&mut self) {
        let mut pointers = std::mem::take(&mut self.pointers);
        pointers.retain(|_, p| p.row.last().is_some_and(|o| self.names_live(o)));
        self.pointers = pointers;
    }
}
