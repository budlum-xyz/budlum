pub mod types;

use crate::budlumxyz::types::{AppCategory, AppRecord, BudlumxyzError};
use crate::core::address::Address;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// M5: the anti-sybil minimum app registration fee, consistent with the BNS
/// `base_cost`. On hub app-registration transactions the executor REQUIRES
/// this amount through `tx.amount` and deducts exactly this much, symmetrically
/// with the H1 "exact cost" pattern.
pub const BUDLUMXYZ_REGISTER_MIN_FEE: u64 = 100;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BudlumxyzRegistry {
    /// `App_id` -> record
    pub apps: BTreeMap<u64, AppRecord>,
    pub next_app_id: u64,
    /// Authorized governors who can mark apps as governance-verified.
    ///
    /// Empty set = nobody is a governor. No governance action populates this
    /// yet, so on a real network the set is empty and
    /// [`Self::mark_verified_by_governance`] refuses every
    /// caller. The badge itself still moves, through
    /// [`Self::mark_verified_by_proposal`], on the authority of
    /// a counted vote rather than an address.
    #[serde(default)]
    pub authorized_governors: std::collections::BTreeSet<Address>,
}

/// Longest app name in bytes.
///
/// Convenience: pub so an app registration caller can refuse past
/// the same bound the registry validates in this module.
pub const MAX_APP_NAME_BYTES: usize = 64;
/// Longest app URL in bytes.
///
/// Convenience: pub so an app registration caller can refuse past
/// the same bound the registry validates in this module.
pub const MAX_APP_URL_BYTES: usize = 256;
/// Hard ceiling on total registered hub apps so consensus state and snapshot
/// encoding stay deterministically bounded.
const MAX_HUB_APPS: usize = 65_536;
/// Per-developer registration cap so one funded sender cannot flood the hub
/// directory or bury unrelated developers behind list-response truncation.
const MAX_HUB_APPS_PER_DEVELOPER: usize = 64;

const fn is_bidi_or_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn is_valid_app_url(url: &str) -> bool {
    // The whole string is judged, never a prefix, and the default is refusal. Looking for a
    // scheme only before the first `/` and accepting everything else made acceptance the
    // function's default branch: markup, an entity-encoded `javascript&colon;` and a
    // protocol-relative `//host/path` were all stored and then served to every client by
    // `bud_hubGetApps`.
    if url.is_empty() || url.len() > MAX_APP_URL_BYTES || url != url.trim() {
        return false;
    }
    // Characters that never belong in a stored URL: control, bidi-override/invisible format,
    // and whitespace characters, and the ones that open or close markup and attribute values
    // where a client prints the URL.
    if url.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || is_bidi_or_invisible_format(c)
            || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\')
    }) {
        return false;
    }
    // Only an absolute URL on one of the three content and transport schemes (`https://`,
    // `bud://`, `ipfs://`) with a well-formed, userinfo-free authority is accepted.
    // `javascript:`, `data:`, `vbscript:`, `file:`, `blob:`, `http:`, `https://good@evil`,
    // `https://?q`, `https://:443`, `https://..`, a bare label and a relative path all fail.
    let Some((scheme, target)) = url.split_once("://") else {
        return false;
    };
    if !(scheme.eq_ignore_ascii_case("https")
        || scheme.eq_ignore_ascii_case("bud")
        || scheme.eq_ignore_ascii_case("ipfs"))
    {
        return false;
    }
    let authority_end = target.find(['/', '?', '#']).unwrap_or(target.len());
    let Some(authority) = target.get(..authority_end) else {
        return false;
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.starts_with(':')
        || authority.starts_with('.')
        || authority.ends_with('.')
        || authority.contains("..")
    {
        return false;
    }
    let host = if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return false;
        };
        let Some(after) = authority.get(close.saturating_add(1)..) else {
            return false;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        let Some(ipv6) = authority.get(1..close) else {
            return false;
        };
        ipv6
    } else if let Some((h, port)) = authority.split_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        authority
    };
    !host.is_empty()
}

#[cfg(test)]
fn new_test_hub() -> BudlumxyzRegistry {
    Default::default()
}

impl BudlumxyzRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn register_app(
        &mut self,
        name: String,
        developer: Address,
        category: AppCategory,
        website_url: String,
        manifest_id: Option<crate::storage::bud3::ContentId>,
        epoch: u64,
    ) -> Result<u64, BudlumxyzError> {
        if name.trim().is_empty()
            || name.len() > MAX_APP_NAME_BYTES
            || name
                .chars()
                .any(|c| c.is_control() || is_bidi_or_invisible_format(c))
            || !is_valid_app_url(&website_url)
        {
            return Err(BudlumxyzError::InvalidData);
        }
        let next_id = self
            .next_app_id
            .checked_add(1)
            .ok_or(BudlumxyzError::InvalidData)?;
        let id = self.next_app_id;
        // The same shape as `NftRegistry::mint`: `insert` overwrites, and the
        // record it would overwrite belongs to a different developer. That
        // developer's app disappears from `apps` while `next_app_id` moves
        // on, so the id now resolves to somebody else's listing.
        //
        // `next_app_id` only increments, so this cannot happen within one
        // run. The hub registry is restored wholesale from
        // `StateSnapshotV2`, where `apps` and `next_app_id` are separate
        // fields, and a snapshot whose counter sits below its highest live id
        // produces exactly this.
        let developer_count = self
            .apps
            .values()
            .filter(|app| app.developer == developer)
            .count();
        if self.apps.len() >= MAX_HUB_APPS || developer_count >= MAX_HUB_APPS_PER_DEVELOPER {
            return Err(BudlumxyzError::InvalidData);
        }
        if self.apps.contains_key(&id) {
            return Err(BudlumxyzError::DuplicateAppId);
        }
        let record = AppRecord {
            id,
            name,
            developer,
            category,
            website_url,
            manifest_id,
            registered_at_epoch: epoch,
            developer_attested: false,
            verified: false,
        };
        self.apps.insert(id, record);
        self.next_app_id = next_id;
        Ok(id)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn update_app(
        &mut self,
        id: u64,
        caller: &Address,
        new_url: Option<String>,
        new_manifest: Option<crate::storage::bud3::ContentId>,
    ) -> Result<(), BudlumxyzError> {
        if let Some(ref url) = new_url {
            if !is_valid_app_url(url) {
                return Err(BudlumxyzError::InvalidData);
            }
        }
        let app = self.apps.get_mut(&id).ok_or(BudlumxyzError::NotFound)?;
        if &app.developer != caller {
            return Err(BudlumxyzError::NotDeveloper);
        }
        if new_url.is_some() || new_manifest.is_some() {
            // The badges refer to the content that was reviewed; changed
            // content has to earn them again.
            app.verified = false;
            app.developer_attested = false;
        }
        if let Some(url) = new_url {
            app.website_url = url;
        }
        if let Some(manifest) = new_manifest {
            app.manifest_id = Some(manifest);
        }
        Ok(())
    }

    /// Developer self-attestation (ownership proof only).
    ///
    /// This does **not** set `verified` (DAO/governance badge).
    /// UI/indexers must not treat `developer_attested` as third-party audit.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn attest_app_as_developer(
        &mut self,
        id: u64,
        caller: &Address,
    ) -> Result<(), BudlumxyzError> {
        let app = self.apps.get_mut(&id).ok_or(BudlumxyzError::NotFound)?;
        if &app.developer != caller {
            return Err(BudlumxyzError::NotDeveloper);
        }
        app.developer_attested = true;
        Ok(())
    }

    /// Award the `verified` badge to an explicitly configured governor.
    ///
    /// # The empty set now denies
    ///
    /// It used to admit. The check read
    /// `if !set.is_empty() && !set.contains(caller)`, so an empty set skipped
    /// the membership test and accepted everyone. Since no governance action
    /// populates `authorized_governors`, the set is empty on every real
    /// network and the gate stood open; it was harmless only because nothing
    /// in production called this.
    ///
    /// Relying on unreachability to contain a fail-open check means the
    /// hazard arrives with whoever wires the first caller, and it arrives
    /// silently, because an open gate returns `Ok`. The default is inverted
    /// here instead: with no governor configured, nobody is a governor.
    ///
    /// Turning this back on takes populating the set, which is the same work
    /// as before, minus the trap.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn mark_verified_by_governance(
        &mut self,
        id: u64,
        caller: &Address,
    ) -> Result<(), BudlumxyzError> {
        if !self.authorized_governors.contains(caller) {
            return Err(BudlumxyzError::NotAuthorized);
        }
        let app = self.apps.get_mut(&id).ok_or(BudlumxyzError::NotFound)?;
        app.verified = true;
        Ok(())
    }

    /// Award the badge on the authority of a passed governance proposal.
    ///
    /// Separate entry point from [`Self::mark_verified_by_governance`],
    /// which takes a caller and checks it against `authorized_governors`.
    /// There is no caller here: the authority is the vote itself, already
    /// counted, already delayed by the activation window, and already
    /// recorded as a `Proposal` in the state root. Reusing the caller-checked
    /// path would mean inventing an address to satisfy a check that a passed
    /// proposal has no way to fail.
    ///
    /// # Errors
    ///
    /// [`BudlumxyzError::NotFound`] if the proposal names an app that does
    /// not exist. Checked at execution rather than at submission, because an
    /// app can be registered while the vote is open.
    pub fn mark_verified_by_proposal(
        &mut self,
        id: u64,
        expected_developer: &crate::core::address::Address,
        expected_manifest_id: Option<crate::storage::bud3::ContentId>,
        expected_website_url_hash: &[u8; 32],
    ) -> Result<(), BudlumxyzError> {
        use sha2::{Digest, Sha256};
        let app = self.apps.get_mut(&id).ok_or(BudlumxyzError::NotFound)?;
        // Refuse to award `verified` unless the current record still matches
        // the app snapshot the vote reviewed. The developer could have
        // changed `website_url` or `manifest_id` after the proposal passed;
        // awarding the badge to different content would make the governance
        // approval attach to something the voters never evaluated (HIGH,
        // CWE-345).
        let current_url_hash: [u8; 32] = Sha256::digest(app.website_url.as_bytes()).into();
        if &app.developer != expected_developer
            || app.manifest_id != expected_manifest_id
            || current_url_hash != *expected_website_url_hash
        {
            return Err(BudlumxyzError::InvalidData);
        }
        app.verified = true;
        Ok(())
    }

    #[must_use]
    pub fn list_apps(&self) -> Vec<AppRecord> {
        self.apps.values().cloned().collect()
    }
}

impl BudlumxyzRegistry {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty() && self.authorized_governors.is_empty() && self.next_app_id == 0
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        // V3: the app map and the governor set carry their counts and a
        // boundary between the two sections, so an app row cannot be read
        // as a governor entry or the other way round.
        hasher.update(b"BDLM_HUB_REGISTRY_V3");
        hasher.update(self.next_app_id.to_le_bytes());
        hasher.update((self.apps.len() as u64).to_le_bytes());
        for (id, app) in &self.apps {
            hasher.update(id.to_le_bytes());
            hasher.update(app.developer.0);
            // Length-prefixed so the commitment is injective over the
            // variable-length strings: without a prefix, distinct
            // (name, website_url) pairs can collide at the hash boundary
            // (HIGH, CWE-347).
            let name_bytes = app.name.as_bytes();
            hasher.update((name_bytes.len() as u64).to_le_bytes());
            hasher.update(name_bytes);
            hasher.update([u8::from(app.developer_attested), u8::from(app.verified)]);
            let category_tag = match app.category.clone() {
                AppCategory::SocialFi => 0u8,
                AppCategory::DeFi => 1u8,
                AppCategory::Storage => 2u8,
                AppCategory::Gaming => 3u8,
                AppCategory::Infrastructure => 4u8,
                AppCategory::Other => 5u8,
            };
            hasher.update([category_tag]);
            let url_bytes = app.website_url.as_bytes();
            hasher.update((url_bytes.len() as u64).to_le_bytes());
            hasher.update(url_bytes);
            match app.manifest_id {
                Some(manifest_id) => {
                    hasher.update([1u8]);
                    hasher.update(manifest_id.digest);
                }
                None => hasher.update([0u8]),
            }
            hasher.update(app.registered_at_epoch.to_le_bytes());
        }
        let mut governors: Vec<_> = self.authorized_governors.iter().copied().collect();
        governors.sort();
        hasher.update(b"governors:");
        hasher.update((governors.len() as u64).to_le_bytes());
        for governor in governors {
            hasher.update(governor.0);
        }
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::address::Address;
    use crate::storage::bud3::ContentId;

    #[test]
    fn register_and_attest_flow() {
        let mut reg = BudlumxyzRegistry::new();
        let dev = Address::from([1u8; 32]);
        let id = reg
            .register_app(
                "TestApp".into(),
                dev,
                AppCategory::SocialFi,
                "https://example.bud".into(),
                Some(ContentId::from_public_digest([2u8; 32], 0)),
                1,
            )
            .expect("a fresh registry has no id to collide with");
        assert_eq!(id, 0);
        assert!(!reg.apps[&id].developer_attested);
        assert!(!reg.apps[&id].verified);
        assert!(reg.attest_app_as_developer(id, &dev).is_ok());
        assert!(reg.apps[&id].developer_attested);
        let other = Address::from([9u8; 32]);
        assert!(matches!(
            reg.attest_app_as_developer(id, &other),
            Err(BudlumxyzError::NotDeveloper)
        ));
        // Authorized_governors is empty → anyone can verify.
        // Add a different governor so dev is NOT authorized.
        let gov = Address::from([7u8; 32]);
        reg.authorized_governors.insert(gov);
        assert!(matches!(
            reg.mark_verified_by_governance(id, &dev),
            Err(BudlumxyzError::NotAuthorized)
        ));
        assert!(!reg.apps[&id].verified);
        assert!(matches!(
            reg.update_app(id, &other, Some("https://x.bud".into()), None),
            Err(BudlumxyzError::NotDeveloper)
        ));
        assert_eq!(reg.list_apps().len(), 1);
    }

    /// The two badges must stay two badges.
    ///
    /// `developer_attested` says "the address that registered this record
    /// claims it", which costs a signature the registrant already had.
    /// `verified` says "a vote examined it". Collapsing them would let any
    /// developer mint the badge that is supposed to mean somebody else
    /// looked, which is the failure this split exists to prevent.
    ///
    /// Both bits are hashed into the registry state root, so a path that
    /// sets one must not quietly set the other.
    #[test]
    fn self_attestation_does_not_award_the_governance_badge() {
        let mut reg = BudlumxyzRegistry::new();
        let dev = Address::from([1u8; 32]);
        let id = reg
            .register_app(
                "App".into(),
                dev,
                AppCategory::DeFi,
                "https://example.bud".into(),
                None,
                1,
            )
            .expect("a fresh registry has no id to collide with");

        reg.attest_app_as_developer(id, &dev)
            .expect("the registrant is the developer");
        assert!(reg.apps[&id].developer_attested);
        assert!(
            !reg.apps[&id].verified,
            "self-attestation must not reach the badge that means a vote \
             examined the record"
        );

        // The proposal path is the only writer of `verified`, and it takes
        // no caller: the authority is the counted vote, not an address. It
        // still checks the reviewed snapshot, so the badge cannot be
        // retargeted to content the vote never evaluated.
        let url_hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(b"https://example.bud").into()
        };
        reg.mark_verified_by_proposal(id, &dev, None, &url_hash)
            .expect("the app exists, so the proposal names something real");
        assert!(reg.apps[&id].verified);
        assert!(
            reg.apps[&id].developer_attested,
            "governance verification must not clear the developer's own claim"
        );
    }

    /// A proposal naming an app that does not exist must fail, not create one.
    ///
    /// The vote can be opened against any id, and nothing stops an id from
    /// being wrong or from an app being removed while the vote runs. Silent
    /// insertion here would let governance conjure a verified record that no
    /// developer ever registered.
    #[test]
    fn a_proposal_for_a_missing_app_is_refused() {
        let mut reg = BudlumxyzRegistry::new();
        assert!(matches!(
            reg.mark_verified_by_proposal(404, &Address::from([1u8; 32]), None, &[0u8; 32]),
            Err(BudlumxyzError::NotFound)
        ));
        assert!(
            reg.list_apps().is_empty(),
            "a refused proposal must not leave a record behind"
        );
    }

    #[test]
    fn governance_verify_requires_authorized_governor() {
        let mut reg = BudlumxyzRegistry::new();
        let dev = Address::from([1u8; 32]);
        let gov = Address::from([5u8; 32]);
        let id = reg
            .register_app(
                "G".into(),
                dev,
                AppCategory::Other,
                "https://g.bud".into(),
                None,
                1,
            )
            .expect("a fresh registry has no id to collide with");
        reg.authorized_governors.insert(gov);
        assert!(reg.mark_verified_by_governance(id, &gov).is_ok());
        assert!(reg.apps[&id].verified);
        assert!(matches!(
            reg.mark_verified_by_governance(id, &dev),
            Err(BudlumxyzError::NotAuthorized)
        ));
    }

    #[test]
    fn update_by_developer_succeeds() {
        let mut reg = BudlumxyzRegistry::new();
        let dev = Address::from([1u8; 32]);
        let id = reg
            .register_app(
                "U".into(),
                dev,
                AppCategory::DeFi,
                "https://u.bud".into(),
                None,
                1,
            )
            .expect("a fresh registry has no id to collide with");
        assert!(reg
            .update_app(
                id,
                &dev,
                Some("https://new.bud".into()),
                Some(ContentId::from_public_digest([3u8; 32], 0))
            )
            .is_ok());
        assert_eq!(reg.apps[&id].website_url, "https://new.bud");
        assert_eq!(
            reg.apps[&id].manifest_id,
            Some(ContentId::from_public_digest([3u8; 32], 0))
        );
    }

    #[test]
    fn register_refuses_bad_text() {
        let mut reg = BudlumxyzRegistry::new();
        let dev = Address::from([1u8; 32]);
        let long = "a".repeat(MAX_APP_NAME_BYTES + 1);
        for (name, url) in [
            (String::new(), "https://u.bud".to_string()),
            (long, "https://u.bud".to_string()),
            ("ok".to_string(), String::new()),
            ("bad\nname".to_string(), "https://u.bud".to_string()),
        ] {
            assert!(reg
                .register_app(name, dev, AppCategory::DeFi, url, None, 1)
                .is_err());
        }
        assert!(reg.apps.is_empty());
    }

    #[test]
    fn update_clears_the_badges() {
        let mut reg = BudlumxyzRegistry::new();
        let dev = Address::from([1u8; 32]);
        let id = reg
            .register_app(
                "B".into(),
                dev,
                AppCategory::DeFi,
                "https://b.bud".into(),
                None,
                1,
            )
            .expect("a fresh registry has no id to collide with");
        reg.attest_app_as_developer(id, &dev).unwrap();
        reg.apps.get_mut(&id).unwrap().verified = true;
        reg.update_app(id, &dev, Some("https://new.bud".into()), None)
            .unwrap();
        assert!(!reg.apps[&id].verified);
        assert!(!reg.apps[&id].developer_attested);
    }

    #[test]
    fn root_changes_when_mutable_metadata_changes() {
        let mut reg = BudlumxyzRegistry::new();
        let dev = Address::from([1u8; 32]);
        let id = reg
            .register_app(
                "Rooted".into(),
                dev,
                AppCategory::Infrastructure,
                "https://old.example".into(),
                None,
                1,
            )
            .expect("a fresh registry has no id to collide with");
        let root_before = reg.root();
        reg.update_app(
            id,
            &dev,
            Some("https://new.example".into()),
            Some(ContentId::from_public_digest([4u8; 32], 0)),
        )
        .unwrap();
        assert_ne!(root_before, reg.root());
    }

    #[test]
    fn root_changes_when_governor_set_changes() {
        let mut reg = BudlumxyzRegistry::new();
        let root_before = reg.root();
        reg.authorized_governors.insert(Address::from([8u8; 32]));
        assert_ne!(root_before, reg.root());
    }

    /// The app section and the governor section are counted and separated,
    /// so bytes cannot move from one into the other. An empty registry with
    /// one governor and a registry whose app row happens to end in the same
    /// 32 bytes hash differently, and the counts are committed on their own.
    #[test]
    fn root_separates_apps_from_governors() {
        let empty = BudlumxyzRegistry::new();
        let mut only_governor = empty.clone();
        only_governor
            .authorized_governors
            .insert(Address::from([8u8; 32]));
        let mut only_app = empty;
        only_app
            .register_app(
                "app".into(),
                Address::from([8u8; 32]),
                AppCategory::Other,
                "https://example.invalid".into(),
                None,
                1,
            )
            .unwrap();
        assert_ne!(only_governor.root(), only_app.root());
        let mut both = only_app.clone();
        both.authorized_governors.insert(Address::from([8u8; 32]));
        assert_ne!(
            only_app.root(),
            both.root(),
            "the governor count is committed"
        );
        assert_ne!(
            only_governor.root(),
            both.root(),
            "the app count is committed"
        );
    }

    /// An unconfigured governor set must deny, not admit.
    ///
    /// The check used to read `!set.is_empty() && !set.contains(caller)`, so
    /// an empty set skipped the membership test entirely. No governance
    /// action populates the set, so on every real network it was empty and
    /// the gate was open; the only thing containing it was that nothing
    /// called the function.
    ///
    /// Containment by unreachability fails the moment someone wires a
    /// caller, and it fails quietly, because an open gate returns `Ok`. The
    /// default now denies, and this pins that.
    #[test]
    fn an_unconfigured_governor_set_denies_everyone() {
        let mut reg = BudlumxyzRegistry::new();
        let id = reg
            .register_app(
                "app".into(),
                Address::from([1u8; 32]),
                AppCategory::Other,
                "https://example.invalid".into(),
                None,
                0,
            )
            .expect("a fresh registry has no id to collide with");

        assert!(reg.authorized_governors.is_empty());
        let stranger = Address::from([0xEE; 32]);
        assert!(
            matches!(
                reg.mark_verified_by_governance(id, &stranger),
                Err(BudlumxyzError::NotAuthorized)
            ),
            "with no governor configured there is no governor, so the badge \
             must not move"
        );
        assert!(
            !reg.apps[&id].verified,
            "a refused authorization must leave no trace in the state root"
        );

        // Configuring a governor is what grants the authority, and it grants
        // it to that address alone.
        let gov = Address::from([7u8; 32]);
        reg.authorized_governors.insert(gov);
        assert!(matches!(
            reg.mark_verified_by_governance(id, &stranger),
            Err(BudlumxyzError::NotAuthorized)
        ));
        reg.mark_verified_by_governance(id, &gov)
            .expect("the configured governor is authorized");
        assert!(reg.apps[&id].verified);
    }

    #[test]
    fn registering_onto_a_live_app_id_is_refused() {
        let mut reg = BudlumxyzRegistry::new();
        let first = Address::from([1u8; 32]);
        let second = Address::from([2u8; 32]);

        let id = reg
            .register_app(
                "First".into(),
                first,
                AppCategory::SocialFi,
                "https://first.bud".into(),
                None,
                1,
            )
            .expect("a fresh registry has no id to collide with");

        // The shape a restored snapshot can carry: counter behind contents.
        reg.next_app_id = id;

        let err = reg
            .register_app(
                "Second".into(),
                second,
                AppCategory::DeFi,
                "https://second.bud".into(),
                None,
                2,
            )
            .expect_err("registering onto a live id must be refused");
        assert!(
            matches!(err, BudlumxyzError::DuplicateAppId),
            "the refusal must name the collision, got: {err:?}"
        );

        // The first developer still owns the listing. Without the refusal,
        // `apps[&id]` would name `second` and `First` would be gone.
        let app = reg.apps.get(&id).expect("the original app must survive");
        assert_eq!(app.developer, first);
        assert_eq!(app.name, "First");
    }

    /// The refusal must stay narrow, or it is a ban on registering.
    #[test]
    fn consecutive_registrations_still_work() {
        let mut reg = BudlumxyzRegistry::new();
        let dev = Address::from([3u8; 32]);

        let a = reg
            .register_app(
                "A".into(),
                dev,
                AppCategory::Other,
                "https://a.bud".into(),
                None,
                1,
            )
            .expect("first registration");
        let b = reg
            .register_app(
                "B".into(),
                dev,
                AppCategory::Other,
                "https://b.bud".into(),
                None,
                1,
            )
            .expect("second registration");
        assert_ne!(a, b, "an incrementing counter must keep producing new ids");
    }

    /// The default of the URL gate is refusal. The check used to look for a scheme only before the
    /// first `/` and let every other string through, so markup, an entity-encoded scheme, a
    /// protocol-relative URL and a bare label were stored and served to every client by
    /// `bud_hubGetApps`. Only an absolute URL on `https://`, `bud://` or `ipfs://` with a target
    /// is accepted, and the whole string is judged.
    #[test]
    fn app_registry_rejects_xss_schemes_and_overlong_updates() {
        let mut reg = BudlumxyzRegistry::new();
        let dev = Address::from([4u8; 32]);
        for bad in [
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "  javascript:alert(1)",
            "javascript&#58;alert(1)",
            "javascript&colon;alert(1)",
            "&#x6a;avascript:alert(1)",
            "data&#x3a;text/html,<script>alert(1)</script>",
            "<script>alert(1)</script>",
            "https://example.bud/<script>",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "http://insecure.example",
            "https://",
            "//evil.example/x",
            "/relative/path",
            "u",
            "example.bud",
            "javascript\u{ff1a}alert(1)",
            "https:/one-slash.example",
            "https:///no-host",
            "bud://",
            "ipfs://",
            " https://padded.example",
            "https://padded.example ",
            "https://with space.example",
            "https://a.example/\"onmouseover=\"x",
            "https://a.example/<b>",
            "https://a.example/`x`",
            "https://a.example\\evil.example",
            "ftp://files.example",
            "mailto://someone@example.org",
        ] {
            assert!(
                reg.register_app("App".into(), dev, AppCategory::Other, bad.into(), None, 1,)
                    .is_err(),
                "{bad:?} must be refused on register_app"
            );
        }
        let id = reg
            .register_app(
                "Clean".into(),
                dev,
                AppCategory::Other,
                "https://clean.bud".into(),
                None,
                1,
            )
            .unwrap();
        assert!(reg
            .update_app(id, &dev, Some("javascript:alert(1)".into()), None)
            .is_err());
        let overlong = format!("https://{}", "a".repeat(MAX_APP_URL_BYTES));
        assert!(reg.update_app(id, &dev, Some(overlong), None).is_err());
        assert_eq!(reg.apps[&id].website_url, "https://clean.bud");
        assert!(
            reg.apps.len() == 1,
            "a refused registration leaves no record"
        );

        // The refusals are narrow: the three schemes, in any case, with a path, a query or a
        // fragment, are accepted on update.
        for good in [
            "https://a.example",
            "HTTPS://A.EXAMPLE/Path?x=1&y=2#frag",
            "bud://name.bud",
            "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
        ] {
            assert!(
                reg.update_app(id, &dev, Some(good.into()), None).is_ok(),
                "{good:?} must be accepted on update_app"
            );
            assert_eq!(reg.apps[&id].website_url, good);
        }
    }

    #[test]
    fn authorized_governors_serialize_in_canonical_order() {
        let empty = new_test_hub();
        let mut a = empty.clone();
        a.authorized_governors.insert(Address::from([9u8; 32]));
        a.authorized_governors.insert(Address::from([1u8; 32]));
        a.authorized_governors.insert(Address::from([5u8; 32]));

        let mut b = empty;
        b.authorized_governors.insert(Address::from([1u8; 32]));
        b.authorized_governors.insert(Address::from([5u8; 32]));
        b.authorized_governors.insert(Address::from([9u8; 32]));

        assert_eq!(
            serde_json::to_vec(&a).expect("serialize a"),
            serde_json::to_vec(&b).expect("serialize b")
        );
    }

    #[test]
    fn register_app_caps_listings_per_developer_without_blocking_others() {
        let mut reg = new_test_hub();
        let spammer = Address::from([0xAAu8; 32]);
        let honest = Address::from([0xBBu8; 32]);
        for idx in 0..MAX_HUB_APPS_PER_DEVELOPER {
            reg.register_app(
                format!("App {idx}"),
                spammer,
                AppCategory::DeFi,
                format!("https://app-{idx}.example"),
                None,
                1,
            )
            .expect("within per-developer cap");
        }
        assert!(reg
            .register_app(
                "Overflow".to_string(),
                spammer,
                AppCategory::DeFi,
                "https://overflow.example".to_string(),
                None,
                1,
            )
            .is_err());
        let ok_id = reg
            .register_app(
                "Honest App".to_string(),
                honest,
                AppCategory::Infrastructure,
                "https://honest.example".to_string(),
                None,
                1,
            )
            .expect("independent developer still admitted");
        assert_eq!(reg.apps[&ok_id].developer, honest);
    }

    #[test]
    fn register_app_refuses_userinfo_empty_host_and_bidi_spoofing() {
        let mut reg = new_test_hub();
        let dev = Address::from([0x44; 32]);
        for bad_url in [
            "https://budlum.xyz@evil.example/wallet",
            "https://?redirect=evil.example",
            "https://#fragment",
            "https://:443/path",
            "https://../etc",
            "https://.evil.example",
            "https://budlum\u{202E}zyx.example",
            "https://[::1]:notaport/app",
        ] {
            assert!(
                reg.register_app(
                    "Wallet".into(),
                    dev,
                    AppCategory::DeFi,
                    bad_url.into(),
                    None,
                    1,
                )
                .is_err(),
                "must reject spoofed URL: {bad_url:?}"
            );
        }
        assert!(
            reg.register_app(
                "Bud\u{202E}mul".into(),
                dev,
                AppCategory::DeFi,
                "https://wallet.budlum.xyz".into(),
                None,
                1,
            )
            .is_err(),
            "must reject bidi override in app name"
        );
        assert!(reg
            .register_app(
                "Budlum Wallet".into(),
                dev,
                AppCategory::DeFi,
                "https://wallet.budlum.xyz:8443/app".into(),
                None,
                1,
            )
            .is_ok());
    }
}
