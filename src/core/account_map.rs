//! The account table of the state.
//!
//! Anybody opens an account for the price of a transfer, so the table is a
//! [`ChunkMap`]: a copy of the state shares the accounts it does not write.

use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::account::Account;
use crate::core::address::Address;
use crate::core::chunk_map::ChunkMap;

/// Accounts by address, in address order.
#[derive(Clone, Default)]
pub struct AccountMap {
    rows: ChunkMap<Address, Account>,
    /// What was written since [`Self::take_changes`].
    changes: Changes,
}

/// What a cached tree over the accounts has to catch up with. The map records
/// it itself, so no writer can forget to.
#[derive(Debug, Clone, Default)]
pub(crate) struct Changes {
    /// An account came or went: every later position moved.
    pub(crate) reshaped: bool,
    /// The accounts lent out to be written or replaced.
    pub(crate) written: HashSet<Address>,
}

impl AccountMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The changes since the last call.
    pub(crate) fn take_changes(&mut self) -> Changes {
        std::mem::take(&mut self.changes)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.rows.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    #[must_use]
    pub fn get(&self, address: &Address) -> Option<&Account> {
        self.rows.get(address)
    }

    #[must_use]
    pub fn contains_key(&self, address: &Address) -> bool {
        self.rows.contains_key(address)
    }

    /// The account behind `address`, to write to.
    pub fn get_mut(&mut self, address: &Address) -> Option<&mut Account> {
        let account = self.rows.get_mut(address)?;
        self.changes.written.insert(*address);
        Some(account)
    }

    /// The account behind `address`, opened empty if there is none.
    pub fn get_or_open(&mut self, address: &Address) -> &mut Account {
        self.changes.written.insert(*address);
        self.changes.reshaped |= !self.contains_key(address);
        self.rows
            .get_or_insert_with(address, || Account::new(*address))
    }

    pub fn insert(&mut self, address: Address, account: Account) -> Option<Account> {
        let before = self.rows.insert(address, account);
        self.changes.written.insert(address);
        self.changes.reshaped |= before.is_none();
        before
    }

    pub fn remove(&mut self, address: &Address) -> Option<Account> {
        let removed = self.rows.remove(address);
        self.changes.reshaped |= removed.is_some();
        removed
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Address, &Account)> {
        self.rows.iter()
    }

    pub fn keys(&self) -> impl Iterator<Item = &Address> {
        self.iter().map(|(address, _)| address)
    }

    pub fn values(&self) -> impl Iterator<Item = &Account> {
        self.iter().map(|(_, account)| account)
    }

    /// `of` over every account, in address order, on every core.
    pub(crate) fn par_map<R: Send>(&self, of: impl Fn(&Address, &Account) -> R + Sync) -> Vec<R> {
        self.rows.par_map(of)
    }
}

impl FromIterator<(Address, Account)> for AccountMap {
    fn from_iter<I: IntoIterator<Item = (Address, Account)>>(accounts: I) -> Self {
        let mut map = Self::new();
        for (address, account) in accounts {
            map.insert(address, account);
        }
        map
    }
}

impl PartialEq for AccountMap {
    fn eq(&self, other: &Self) -> bool {
        self.rows == other.rows
    }
}

impl Eq for AccountMap {}

impl std::fmt::Debug for AccountMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.rows.fmt(f)
    }
}

impl Serialize for AccountMap {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.rows.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AccountMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        ChunkMap::deserialize(deserializer).map(|rows| Self {
            rows,
            changes: Changes {
                reshaped: true,
                written: HashSet::new(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn at(n: u64) -> Address {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        Address::from(bytes)
    }

    /// Every write of a long, mixed run gives what a `BTreeMap` gives, with
    /// the same bytes, and no chunk outgrows its size.
    #[test]
    fn it_is_the_plain_map_in_chunks() {
        let mut map = AccountMap::new();
        let mut plain: BTreeMap<Address, Account> = BTreeMap::new();
        let mut n = 7u64;
        for step in 0..6_000u64 {
            n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let who = at((n >> 40) % 2_000);
            match step % 4 {
                0 => {
                    map.get_or_open(&who).balance += step;
                    plain
                        .entry(who)
                        .or_insert_with(|| Account::new(who))
                        .balance += step;
                }
                1 => {
                    let mut account = Account::new(who);
                    account.nonce = step;
                    assert_eq!(map.insert(who, account.clone()), plain.insert(who, account));
                }
                2 => {
                    let (a, b) = (map.get_mut(&who), plain.get_mut(&who));
                    assert_eq!(a, b);
                    if let (Some(a), Some(b)) = (a, b) {
                        a.balance = step;
                        b.balance = step;
                    }
                }
                _ => assert_eq!(map.remove(&who), plain.remove(&who)),
            }
            assert_eq!(map.len(), plain.len());
            assert_eq!(map.get(&who), plain.get(&who));
        }
        assert!(map.iter().eq(plain.iter()));
        let sizes = map.rows.chunk_sizes();
        assert!(sizes.len() > 2 && sizes.iter().all(|size| (1..=256).contains(size)));
        assert_eq!(
            map.par_map(|who, account| (*who, account.nonce)),
            plain.iter().map(|(k, v)| (*k, v.nonce)).collect::<Vec<_>>()
        );
        let bytes = bincode::serialize(&map).unwrap();
        assert_eq!(bytes, bincode::serialize(&plain).unwrap());
        assert_eq!(bincode::deserialize::<AccountMap>(&bytes).unwrap(), map);
    }

    #[test]
    fn a_write_copies_one_chunk_and_leaves_the_copy_alone() {
        let map: AccountMap = (0..5_000).map(|n| (at(n), Account::new(at(n)))).collect();
        let mut written = map.clone();
        written.get_or_open(&at(3)).balance = 9;
        assert_eq!(map.rows.chunks_apart(&written.rows), 1);
        assert_eq!(map.get(&at(3)).unwrap().balance, 0);
        assert_eq!(written.get(&at(3)).unwrap().balance, 9);
    }

    #[test]
    fn a_look_changes_nothing_and_every_write_is_told() {
        let mut map = AccountMap::new();
        map.get_or_open(&at(1));
        let told = map.take_changes();
        assert!(told.reshaped && told.written.contains(&at(1)));
        assert!(map.get_mut(&at(2)).is_none() && map.remove(&at(2)).is_none());
        let told = map.take_changes();
        assert!(!told.reshaped && told.written.is_empty());
        map.get_mut(&at(1)).unwrap().balance = 1;
        let told = map.take_changes();
        assert!(!told.reshaped && told.written.contains(&at(1)));
        map.remove(&at(1));
        assert!(map.take_changes().reshaped);
    }
}
