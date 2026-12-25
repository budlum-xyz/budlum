//! Upload tickets: a payment channel from an uploader to one gateway.
//!
//! Opening a ticket locks its atoms in a keyless account of its own. The
//! uploader signs a running total as it goes, and the gateway redeems the
//! last one it holds, once. A registration may be paid from the ticket. What
//! is left goes back to the uploader when the gateway closes the ticket or
//! its time runs out.
//!
//! A ticket's id binds the uploader and the nonce of the transaction that
//! opened it, so no id is ever used twice and a signature over one ticket
//! says nothing about another.

use super::*;
use crate::bud::fees::split_storage_fee;
use crate::bud::placement::Durability;

const ID_TAG: &[u8] = b"BDLM_BUD_TICKET_V1";
const ESCROW_TAG: &[u8] = b"BDLM_BUD_TICKET_ESCROW_V1";
const CLAIM_TAG: &[u8] = b"BDLM_BUD_TICKET_CLAIM_V1";
/// Seconds a ticket stays open.
const TICKET_SECS: u64 = 7 * 24 * 60 * 60;
/// Tickets one account keeps open.
const MAX_TICKETS_PER_OWNER: usize = 64;

/// The id of the ticket `owner` opens with its transaction `nonce`.
#[must_use]
pub fn ticket_id(owner: &Address, nonce: u64) -> [u8; 32] {
    hash_fields_bytes(&[ID_TAG, owner, &nonce.to_le_bytes()])
}

/// The keyless account that holds a ticket's atoms.
#[must_use]
pub fn ticket_account(ticket: &[u8; 32]) -> Address {
    hash_fields_bytes(&[ESCROW_TAG, ticket])
}

/// What the uploader signed last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TicketClaim {
    /// Atoms owed for the volume members the gateway took, all together.
    Members(u64),
    /// Bytes the gateway took in sessions, all together: it is owed its
    /// share of what storing them would have cost, for those that were not
    /// registered from the ticket.
    Bytes(u64),
}

impl TicketClaim {
    /// What the uploader signs, under
    /// [`crate::crypto::ctx::UPLOAD_TICKET_V1`].
    #[must_use]
    pub fn digest(&self, chain_id: u64, ticket: &[u8; 32], gateway: &Address) -> [u8; 32] {
        let (kind, total) = match self {
            Self::Members(atoms) => (0u8, *atoms),
            Self::Bytes(bytes) => (1u8, *bytes),
        };
        hash_fields_bytes(&[
            CLAIM_TAG,
            &chain_id.to_le_bytes(),
            ticket,
            gateway,
            &[kind],
            &total.to_le_bytes(),
        ])
    }
}

/// The terms a ticket is opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TicketTerms {
    /// The most bytes the gateway takes on it.
    pub max_bytes: u64,
    /// The longest lifetime of what is stored on it.
    pub lifetime_epochs: u64,
    /// The durability class of what is stored on it.
    pub class: Durability,
    /// The gateway it pays.
    pub gateway: Address,
    /// The atoms it locks.
    pub max_fee: u64,
}

/// An open ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UploadTicket {
    /// Who opened it, and who gets the rest back.
    pub owner: Address,
    /// Its terms.
    pub terms: TicketTerms,
    /// The atoms still locked.
    pub left: u64,
    /// Object bytes registered from it.
    pub registered: u64,
    /// The last epoch it is open in.
    pub ends: u64,
}

impl UploadTicket {
    pub(super) fn encoded(&self) -> Vec<u8> {
        let mut out = self.owner.to_vec();
        out.extend_from_slice(&self.terms.gateway);
        out.push(self.terms.class as u8);
        for n in [
            self.terms.max_bytes,
            self.terms.lifetime_epochs,
            self.terms.max_fee,
            self.left,
            self.registered,
            self.ends,
        ] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out
    }
}

/// Atoms a ticket that ran out gives back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TicketRefund {
    /// The ticket.
    pub ticket: [u8; 32],
    /// Who gets them.
    pub owner: Address,
    /// How many.
    pub atoms: u64,
}

/// What closing a ticket pays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketPayout {
    /// The ticket.
    pub ticket: [u8; 32],
    /// Atoms to the gateway.
    pub to_gateway: u64,
    /// The uploader and what it gets back.
    pub owner: Address,
    /// The rest.
    pub to_owner: u64,
}

impl BudRegistry {
    /// An open ticket.
    #[must_use]
    pub fn ticket(&self, id: &[u8; 32]) -> Option<&UploadTicket> {
        self.shelf.tickets.get(id)
    }

    /// `OpenUploadTicket`: returns the ticket's id. The executor moves
    /// `max_fee` to its account.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] for terms no ticket has.
    pub fn open_ticket(
        &mut self,
        owner: Address,
        nonce: u64,
        terms: TicketTerms,
        epoch: u64,
    ) -> Result<[u8; 32], RegistryError> {
        if terms.max_bytes == 0 || terms.lifetime_epochs == 0 || terms.max_fee == 0 {
            return Err(RegistryError::BadTicket("a term is zero"));
        }
        if terms.gateway == [0u8; 32] || terms.gateway == owner {
            return Err(RegistryError::BadTicket("it names no other gateway"));
        }
        let open = self
            .shelf
            .tickets
            .values()
            .filter(|t| t.owner == owner)
            .count();
        if open >= MAX_TICKETS_PER_OWNER {
            return Err(RegistryError::BadTicket("the account has its most tickets"));
        }
        let id = ticket_id(&owner, nonce);
        if self.shelf.tickets.contains_key(&id) {
            return Err(RegistryError::BadTicket("it is open"));
        }
        self.shelf.tickets.insert(
            id,
            UploadTicket {
                owner,
                terms,
                left: terms.max_fee,
                registered: 0,
                ends: epoch.saturating_add(self.params.epochs_for(TICKET_SECS)),
            },
        );
        Ok(id)
    }

    /// Whether `owner` may pay `fee` for `bytes` of content from the ticket.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] naming what does not fit.
    pub fn check_ticket(
        &self,
        id: &[u8; 32],
        owner: &Address,
        gateway: Option<Address>,
        (class, bytes): (Durability, u64),
        lifetime_epochs: u64,
        fee: u64,
    ) -> Result<(), RegistryError> {
        let t = self
            .ticket(id)
            .filter(|t| t.owner == *owner)
            .ok_or(RegistryError::BadTicket("the signer has no such ticket"))?;
        if gateway != Some(t.terms.gateway) {
            return Err(RegistryError::BadTicket("the upload names another gateway"));
        }
        if class != t.terms.class {
            return Err(RegistryError::BadTicket("another durability class"));
        }
        if lifetime_epochs > t.terms.lifetime_epochs {
            return Err(RegistryError::BadTicket("a longer lifetime"));
        }
        if t.registered.saturating_add(bytes) > t.terms.max_bytes {
            return Err(RegistryError::BadTicket("more bytes than it takes"));
        }
        if fee > t.left {
            return Err(RegistryError::BadTicket("the fee is above what is left"));
        }
        Ok(())
    }

    /// Take `fee` for `bytes` registered from the ticket.
    pub fn spend_ticket(&mut self, id: &[u8; 32], bytes: u64, fee: u64) {
        if let Some(t) = self.shelf.tickets.get_mut(id) {
            t.left = t.left.saturating_sub(fee);
            t.registered = t.registered.saturating_add(bytes);
        }
    }

    /// What `claim` is worth on the ticket.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] when the uploader signed more than the
    /// ticket holds, or [`RegistryError::FeeOverflow`].
    pub fn ticket_worth(
        &self,
        ticket: &UploadTicket,
        claim: TicketClaim,
    ) -> Result<u64, RegistryError> {
        let owed = match claim {
            TicketClaim::Members(atoms) => atoms,
            TicketClaim::Bytes(bytes) => {
                if bytes > ticket.terms.max_bytes {
                    return Err(RegistryError::BadTicket("more bytes than it takes"));
                }
                let unpaid = bytes.saturating_sub(ticket.registered);
                if unpaid == 0 {
                    return Ok(0);
                }
                let profile = super::super::limits::Profile::P0;
                let uneven = self
                    .custody_rule_2()
                    .then(|| self.uneven_for(ticket.terms.class));
                let placed = FeeRecord::from_layout(unpaid, &profile, uneven.as_ref());
                let fee = storage_fee_for_epochs(
                    placed.user_physical_bytes,
                    ticket.terms.lifetime_epochs,
                    &self.params.fee_schedule(),
                )
                .map_err(fee_error)?;
                split_storage_fee(fee).gateway_share.min(ticket.left)
            }
        };
        if owed > ticket.left {
            return Err(RegistryError::BadTicket("the claim is above what is left"));
        }
        Ok(owed)
    }

    /// `CloseUploadTicket`, signed by the gateway: the claim is paid and the
    /// rest goes back. The executor checked the uploader's signature.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] or [`RegistryError::NotAuthorized`].
    pub fn close_ticket(
        &mut self,
        signer: &Address,
        id: &[u8; 32],
        claim: TicketClaim,
    ) -> Result<TicketPayout, RegistryError> {
        let ticket = *self
            .ticket(id)
            .ok_or(RegistryError::BadTicket("no such ticket"))?;
        if ticket.terms.gateway != *signer {
            return Err(RegistryError::NotAuthorized);
        }
        let to_gateway = self.ticket_worth(&ticket, claim)?;
        self.shelf.tickets.remove(id);
        Ok(TicketPayout {
            ticket: *id,
            to_gateway,
            owner: ticket.owner,
            to_owner: ticket.left.saturating_sub(to_gateway),
        })
    }

    /// Close every ticket whose time ran out.
    pub(super) fn expire_tickets(&mut self, epoch: u64) {
        let ended: Vec<[u8; 32]> = self
            .shelf
            .tickets
            .iter()
            .filter(|(_, t)| t.ends < epoch)
            .map(|(id, _)| *id)
            .collect();
        for id in ended {
            if let Some(t) = self.shelf.tickets.remove(&id) {
                self.shelf.refunds.push(TicketRefund {
                    ticket: id,
                    owner: t.owner,
                    atoms: t.left,
                });
            }
        }
    }

    /// What the epoch step gives back, taken once.
    pub fn take_ticket_refunds(&mut self) -> Vec<TicketRefund> {
        std::mem::take(&mut self.shelf.refunds)
    }
}
