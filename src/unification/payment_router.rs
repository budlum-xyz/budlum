//! Universal Multi-Token Atomic Payment Router, POS/Card Rails & Cross-Domain
//! Liquidation Coordinator (`S-1`, `D-5`, `D-6`).
//!
//! Enables two universal financial primitives across every registered domain:
//!
//! 1. **Simultaneous Multi-Token Atomic Payments**: A merchant, POS terminal,
//!    or card network requests an exact target token on a specific chain (for
//!    example `100 USDC` on Ethereum or Solana). The payer settles seamlessly
//!    in a single atomic step from any mix of tokens held across any chains
//!    (`BUD`, `ETH`, `SOL`, `ATOM`, `APT`, `BTC`, stablecoins) without knowing
//!    which chain holds which leg. Ceiling integer math (`mul_div_ceil`)
//!    prevents rounding-to-zero exploits, deadlines and slippage limits are
//!    enforced deterministically, and settled intent IDs cannot be replayed.
//! 2. **Cross-Domain Liquidations**: Repay unhealthy debt on Domain A by
//!    atomically seizing collateral assets spread across Domains B, C, and D
//!    with oracle-freshness checks, strict close-factor caps, and capped
//!    liquidation bonuses.
//!
//! WIRING: wired through `bud_quoteUniversalPayment` in `src/rpc/server.rs`
//! and re-exported by `src/unification/mod.rs`.

use crate::domain::types::{DomainId, Hash32};
use crate::unification::{
    hash_domain_fields, mul_div_ceil, mul_div_floor, unification_merkle_root, validate_safe_label,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Fixed-point basis-points denominator (`10_000` bps = 100%).
pub const BPS_DENOM: u128 = 10_000;

/// Fixed-point quote rate scale (`10^18` target base units per source base unit).
pub const RATE_SCALE: u128 = 1_000_000_000_000_000_000;

/// Hard slippage ceiling (`1_000` bps = 10%) preventing runaway quote abuse.
pub const MAX_SLIPPAGE_BPS: u16 = 1_000;

/// Maximum source token legs combined inside one atomic split-tender payment.
pub const MAX_SPLIT_TENDER_LEGS: usize = 16;

/// Maximum quotes inspected in one routing request.
pub const MAX_PAYMENT_QUOTES: usize = 64;

/// Maximum settled intent IDs retained in one router replay table.
pub const MAX_SETTLED_INTENTS: usize = 65_536;

/// Maximum liquidation bonus (`1_500` bps = 15%).
pub const MAX_LIQUIDATION_BONUS_BPS: u16 = 1_500;

/// Maximum close factor (`5_000` bps = 50%) for non-bad-debt positions.
pub const MAX_CLOSE_FACTOR_BPS: u16 = 5_000;

/// Maximum oracle price age accepted before liquidation refuses stale prices.
pub const MAX_ORACLE_AGE_SECS: u64 = 120;

/// Settlement rail attached to a [`UniversalPaymentIntent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rail", rename_all = "snake_case")]
pub enum PaymentRail {
    /// Native blockchain transfer / contract settlement.
    OnChain,
    /// Physical or virtual point-of-sale terminal (`ISO-4217` currency code).
    PosTerminal {
        terminal_id: String,
        merchant_code: String,
        iso_currency_code: String,
    },
    /// Card network authorization bridge (`Visa`, `Mastercard`, `Troy`, etc.).
    CardNetwork {
        network: String,
        auth_reference: String,
        iso_currency_code: String,
    },
}

impl PaymentRail {
    fn validate(&self) -> Result<(), PaymentError> {
        match self {
            Self::OnChain => Ok(()),
            Self::PosTerminal {
                terminal_id,
                merchant_code,
                iso_currency_code,
            } => {
                validate_safe_label("terminal_id", terminal_id, 48)
                    .map_err(PaymentError::InvalidIntent)?;
                validate_safe_label("merchant_code", merchant_code, 32)
                    .map_err(PaymentError::InvalidIntent)?;
                validate_iso_currency(iso_currency_code)?;
                Ok(())
            }
            Self::CardNetwork {
                network,
                auth_reference,
                iso_currency_code,
            } => {
                validate_safe_label("network", network, 32).map_err(PaymentError::InvalidIntent)?;
                validate_safe_label("auth_reference", auth_reference, 64)
                    .map_err(PaymentError::InvalidIntent)?;
                validate_iso_currency(iso_currency_code)?;
                Ok(())
            }
        }
    }

    fn commitment_hash(&self) -> Hash32 {
        match self {
            Self::OnChain => hash_domain_fields(b"BDLM_RAIL_ONCHAIN", &[]),
            Self::PosTerminal {
                terminal_id,
                merchant_code,
                iso_currency_code,
            } => hash_domain_fields(
                b"BDLM_RAIL_POS",
                &[
                    terminal_id.as_bytes(),
                    merchant_code.as_bytes(),
                    iso_currency_code.as_bytes(),
                ],
            ),
            Self::CardNetwork {
                network,
                auth_reference,
                iso_currency_code,
            } => hash_domain_fields(
                b"BDLM_RAIL_CARD",
                &[
                    network.as_bytes(),
                    auth_reference.as_bytes(),
                    iso_currency_code.as_bytes(),
                ],
            ),
        }
    }
}

fn validate_iso_currency(code: &str) -> Result<(), PaymentError> {
    if code.len() == 3 && code.bytes().all(|b| b.is_ascii_uppercase()) {
        Ok(())
    } else {
        Err(PaymentError::InvalidIntent(String::from(
            "iso_currency_code must be a 3-letter uppercase ISO-4217 code",
        )))
    }
}

/// Payment request submitted by a merchant, POS terminal, or cross-chain dApp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniversalPaymentIntent {
    pub payer_id: Hash32,
    pub merchant_id: Hash32,
    pub nonce: u64,
    pub target_domain: DomainId,
    pub target_asset_id: Hash32,
    pub target_amount: u128,
    pub max_slippage_bps: u16,
    pub deadline_unix_secs: u64,
    pub invoice_hash: Hash32,
    pub rail: PaymentRail,
}

impl UniversalPaymentIntent {
    /// Deterministic replay-protection digest uniquely identifying this intent.
    #[must_use]
    pub fn intent_id(&self) -> Hash32 {
        let nonce_bytes = self.nonce.to_le_bytes();
        let domain_bytes = self.target_domain.to_le_bytes();
        let amt_bytes = self.target_amount.to_le_bytes();
        let slip_bytes = self.max_slippage_bps.to_le_bytes();
        let dl_bytes = self.deadline_unix_secs.to_le_bytes();
        let rail_hash = self.rail.commitment_hash();
        hash_domain_fields(
            b"BDLM_PAYMENT_INTENT_V1",
            &[
                &self.payer_id,
                &self.merchant_id,
                &nonce_bytes,
                &domain_bytes,
                &self.target_asset_id,
                &amt_bytes,
                &slip_bytes,
                &dl_bytes,
                &self.invoice_hash,
                &rail_hash,
            ],
        )
    }

    fn validate(&self, now_unix_secs: u64) -> Result<(), PaymentError> {
        if self.payer_id == [0u8; 32] {
            return Err(PaymentError::InvalidIntent(String::from(
                "payer_id must be non-zero",
            )));
        }
        if self.merchant_id == [0u8; 32] {
            return Err(PaymentError::InvalidIntent(String::from(
                "merchant_id must be non-zero",
            )));
        }
        if self.target_domain == 0 {
            return Err(PaymentError::InvalidIntent(String::from(
                "target_domain must be non-zero",
            )));
        }
        if self.target_asset_id == [0u8; 32] {
            return Err(PaymentError::InvalidIntent(String::from(
                "target_asset_id must be non-zero",
            )));
        }
        if self.target_amount == 0 {
            return Err(PaymentError::InvalidIntent(String::from(
                "target_amount must be non-zero",
            )));
        }
        if self.max_slippage_bps > MAX_SLIPPAGE_BPS {
            return Err(PaymentError::InvalidIntent(format!(
                "max_slippage_bps cannot exceed {MAX_SLIPPAGE_BPS}"
            )));
        }
        if now_unix_secs > self.deadline_unix_secs {
            return Err(PaymentError::Expired {
                now: now_unix_secs,
                deadline: self.deadline_unix_secs,
            });
        }
        self.rail.validate()
    }
}

/// One asset balance held by the payer on a specific blockchain domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainTokenBalance {
    pub domain_id: DomainId,
    pub asset_id: Hash32,
    pub symbol: String,
    pub available_amount: u128,
}

/// Deterministic liquidity quote converting a source `(domain, asset)` into the
/// merchant's `(target_domain, target_asset)` while keeping both domains'
/// native token rules untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidityQuote {
    pub quote_id: Hash32,
    pub source_domain: DomainId,
    pub source_asset_id: Hash32,
    pub target_domain: DomainId,
    pub target_asset_id: Hash32,
    /// Target base units received per `RATE_SCALE` source base units.
    pub rate_scaled: u128,
    /// Maximum target units this liquidity source can deliver.
    pub max_target_liquidity: u128,
    /// Protocol / liquidity spread charged in basis points (`<= MAX_SLIPPAGE_BPS`).
    pub fee_bps: u16,
    /// Expiry timestamp in Unix seconds.
    pub valid_until_unix_secs: u64,
}

/// One executed leg in a simultaneous multi-token atomic split-tender payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitTenderLeg {
    pub source_domain: DomainId,
    pub source_asset_id: Hash32,
    pub source_symbol: String,
    pub source_debited: u128,
    pub target_delivered: u128,
    pub fee_bps: u16,
    pub direct_same_domain: bool,
    pub quote_id: Option<Hash32>,
}

impl SplitTenderLeg {
    #[must_use]
    fn commitment_hash(&self) -> Hash32 {
        let dom = self.source_domain.to_le_bytes();
        let src = self.source_debited.to_le_bytes();
        let dst = self.target_delivered.to_le_bytes();
        let fee = self.fee_bps.to_le_bytes();
        let direct = [u8::from(self.direct_same_domain)];
        let qid_present = [u8::from(self.quote_id.is_some())];
        let qid = self.quote_id.unwrap_or([0u8; 32]);
        hash_domain_fields(
            b"BDLM_SPLIT_LEG_V1",
            &[
                &dom,
                &self.source_asset_id,
                self.source_symbol.as_bytes(),
                &src,
                &dst,
                &fee,
                &direct,
                &qid_present,
                &qid,
            ],
        )
    }
}

/// Cryptographic proof that all source legs settled atomically into the exact
/// requested target asset on the target domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniversalPaymentReceipt {
    pub intent_id: Hash32,
    pub target_domain: DomainId,
    pub target_asset_id: Hash32,
    pub target_amount_delivered: u128,
    pub legs: Vec<SplitTenderLeg>,
    pub legs_merkle_root: Hash32,
    /// Deterministic 12-character uppercase POS / card authorization code when
    /// settling a POS terminal or card-network rail.
    pub pos_auth_code: Option<String>,
    pub receipt_hash: Hash32,
}

fn derive_pos_auth_code(
    intent_id: &Hash32,
    legs_merkle_root: &Hash32,
    rail: &PaymentRail,
) -> Option<String> {
    match rail {
        PaymentRail::OnChain => None,
        PaymentRail::PosTerminal { .. } | PaymentRail::CardNetwork { .. } => {
            let code_hash =
                hash_domain_fields(b"BDLM_POS_AUTH_CODE_V1", &[intent_id, legs_merkle_root]);
            let prefix = code_hash.get(..6).unwrap_or(&code_hash);
            Some(hex::encode(prefix).to_ascii_uppercase())
        }
    }
}

fn derive_payment_receipt_hash(
    intent_id: &Hash32,
    target_domain: DomainId,
    target_asset_id: &Hash32,
    target_amount_delivered: u128,
    legs_merkle_root: &Hash32,
) -> Hash32 {
    let dom_bytes = target_domain.to_le_bytes();
    let amt_bytes = target_amount_delivered.to_le_bytes();
    hash_domain_fields(
        b"BDLM_PAYMENT_RECEIPT_V1",
        &[
            intent_id,
            &dom_bytes,
            target_asset_id,
            &amt_bytes,
            legs_merkle_root,
        ],
    )
}

fn locate_source_balance(balances: &[DomainTokenBalance], leg: &SplitTenderLeg) -> Option<usize> {
    balances.iter().position(|balance| {
        balance.domain_id == leg.source_domain
            && balance.asset_id == leg.source_asset_id
            && balance.symbol == leg.source_symbol
    })
}

fn verify_leg_shape(leg: &SplitTenderLeg) -> Result<(), PaymentError> {
    if leg.source_debited == 0 || leg.target_delivered == 0 {
        return Err(PaymentError::InvalidIntent(String::from(
            "split-tender legs must debit and deliver non-zero amounts",
        )));
    }
    Ok(())
}

impl UniversalPaymentReceipt {
    fn recomputed_legs_merkle_root(&self) -> Hash32 {
        let hashes: Vec<Hash32> = self
            .legs
            .iter()
            .map(SplitTenderLeg::commitment_hash)
            .collect();
        unification_merkle_root(b"BDLM_PAYMENT_LEGS_V1", &hashes)
    }

    fn recomputed_pos_auth_code(&self, rail: &PaymentRail) -> Option<String> {
        derive_pos_auth_code(&self.intent_id, &self.legs_merkle_root, rail)
    }

    fn recomputed_receipt_hash(&self) -> Hash32 {
        derive_payment_receipt_hash(
            &self.intent_id,
            self.target_domain,
            &self.target_asset_id,
            self.target_amount_delivered,
            &self.legs_merkle_root,
        )
    }

    fn verify_self_consistent(&self, rail: Option<&PaymentRail>) -> Result<(), PaymentError> {
        if self.legs.is_empty() || self.legs.len() > MAX_SPLIT_TENDER_LEGS {
            return Err(PaymentError::InvalidIntent(format!(
                "payment receipt must carry 1..={MAX_SPLIT_TENDER_LEGS} legs"
            )));
        }
        let mut delivered = 0u128;
        for leg in &self.legs {
            verify_leg_shape(leg)?;
            delivered = delivered
                .checked_add(leg.target_delivered)
                .ok_or(PaymentError::ArithmeticOverflow)?;
        }
        if delivered != self.target_amount_delivered {
            return Err(PaymentError::InvalidIntent(String::from(
                "payment receipt leg delivery does not equal its target amount",
            )));
        }
        if self.legs_merkle_root != self.recomputed_legs_merkle_root() {
            return Err(PaymentError::InvalidIntent(String::from(
                "payment receipt legs_merkle_root does not match its legs",
            )));
        }
        if rail.is_some_and(|expected_rail| {
            self.pos_auth_code != self.recomputed_pos_auth_code(expected_rail)
        }) {
            return Err(PaymentError::InvalidIntent(String::from(
                "payment receipt POS authorization does not match its rail",
            )));
        }
        if self.receipt_hash != self.recomputed_receipt_hash() {
            return Err(PaymentError::InvalidIntent(String::from(
                "payment receipt hash is not canonical",
            )));
        }
        Ok(())
    }
}

/// Errors returned while planning or settling a universal multi-token payment.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PaymentError {
    #[error("invalid payment intent: {0}")]
    InvalidIntent(String),
    #[error("payment intent expired (now={now}, deadline={deadline})")]
    Expired { now: u64, deadline: u64 },
    #[error("payment intent has already been settled (replay rejected)")]
    ReplayDetected,
    #[error("too many balances or quotes supplied")]
    InputLimitExceeded,
    #[error("insufficient multi-domain liquidity: short by {shortfall} target units")]
    InsufficientMultiDomainLiquidity { shortfall: u128 },
    #[error("arithmetic overflow while computing settlement leg")]
    ArithmeticOverflow,
}

/// Stateful router enforcing atomic split-tender settlement, cross-intent quote
/// liquidity accounting, and anti-replay.
#[derive(Debug, Clone, Default)]
pub struct UniversalPaymentRouter {
    settled_intents: BTreeSet<Hash32>,
    consumed_quote_liquidity: BTreeMap<Hash32, u128>,
}

impl UniversalPaymentRouter {
    /// Creates a fresh router with an empty replay table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes a deterministic dry-run atomic split-tender settlement receipt
    /// without mutating balances or recording replay state.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError`] if the intent is malformed or expired, limits
    /// are exceeded, or combined multi-domain liquidity cannot cover the exact
    /// `target_amount`.
    pub fn quote_payment(
        intent: &UniversalPaymentIntent,
        balances: &[DomainTokenBalance],
        quotes: &[LiquidityQuote],
        now_unix_secs: u64,
    ) -> Result<UniversalPaymentReceipt, PaymentError> {
        let empty = BTreeMap::new();
        Self::quote_payment_with_consumed(intent, balances, quotes, &empty, now_unix_secs)
    }

    fn quote_payment_with_consumed(
        intent: &UniversalPaymentIntent,
        balances: &[DomainTokenBalance],
        quotes: &[LiquidityQuote],
        prior_consumed: &BTreeMap<Hash32, u128>,
        now_unix_secs: u64,
    ) -> Result<UniversalPaymentReceipt, PaymentError> {
        intent.validate(now_unix_secs)?;
        if balances.len() > MAX_SPLIT_TENDER_LEGS || quotes.len() > MAX_PAYMENT_QUOTES {
            return Err(PaymentError::InputLimitExceeded);
        }

        let mut seen_balances: BTreeSet<(DomainId, Hash32)> = BTreeSet::new();
        for bal in balances {
            if !seen_balances.insert((bal.domain_id, bal.asset_id)) {
                return Err(PaymentError::InvalidIntent(String::from(
                    "duplicate balance entry for (domain_id, asset_id)",
                )));
            }
        }
        let mut remaining_quote_liquidity: BTreeMap<Hash32, u128> = BTreeMap::new();
        for quote in quotes {
            let already_used = prior_consumed.get(&quote.quote_id).copied().unwrap_or(0);
            let avail = quote.max_target_liquidity.saturating_sub(already_used);
            if remaining_quote_liquidity
                .insert(quote.quote_id, avail)
                .is_some()
            {
                return Err(PaymentError::InvalidIntent(String::from(
                    "duplicate quote_id",
                )));
            }
        }

        let mut remaining = intent.target_amount;
        let mut legs = Vec::new();
        let mut remaining_balances: Vec<u128> =
            balances.iter().map(|b| b.available_amount).collect();

        // Pass 1: consume direct same-domain, same-asset liquidity first (zero spread).
        for (idx, bal) in balances.iter().enumerate() {
            if remaining == 0 {
                break;
            }
            if bal.available_amount == 0
                || bal.domain_id != intent.target_domain
                || bal.asset_id != intent.target_asset_id
            {
                continue;
            }
            let take = bal.available_amount.min(remaining);
            if let Some(rem_bal) = remaining_balances.get_mut(idx) {
                *rem_bal = rem_bal.saturating_sub(take);
            }
            legs.push(SplitTenderLeg {
                source_domain: bal.domain_id,
                source_asset_id: bal.asset_id,
                source_symbol: bal.symbol.clone(),
                source_debited: take,
                target_delivered: take,
                fee_bps: 0,
                direct_same_domain: true,
                quote_id: None,
            });
            remaining = remaining.saturating_sub(take);
        }

        // Pass 2: canonical, caller-slice-order-independent greedy selection across all
        // remaining balances and valid quotes (lowest `fee_bps` first, deterministic
        // `(domain_id, asset_id, quote_id)` tie-breaker, allowing one balance to span
        // multiple quotes up to `MAX_SPLIT_TENDER_LEGS`).
        while remaining > 0 && legs.len() < MAX_SPLIT_TENDER_LEGS {
            let mut best_step: Option<(usize, &DomainTokenBalance, &LiquidityQuote, u128, u128)> =
                None;
            for (idx, bal) in balances.iter().enumerate() {
                if bal.domain_id == intent.target_domain && bal.asset_id == intent.target_asset_id {
                    continue;
                }
                let rem_bal = remaining_balances.get(idx).copied().unwrap_or(0);
                if rem_bal == 0 {
                    continue;
                }
                let Some(best_quote) = select_best_quote(
                    intent,
                    bal,
                    quotes,
                    &remaining_quote_liquidity,
                    now_unix_secs,
                ) else {
                    continue;
                };
                let quote_cap = remaining_quote_liquidity
                    .get(&best_quote.quote_id)
                    .copied()
                    .unwrap_or(0);
                let max_deliverable =
                    max_target_from_source(rem_bal, best_quote.rate_scaled, best_quote.fee_bps)?
                        .min(quote_cap);
                if max_deliverable == 0 {
                    continue;
                }
                let deliver = max_deliverable.min(remaining);
                // Ceiling math guarantees a non-zero target delivery ALWAYS charges
                // at least 1 base unit of source token (blocks rounding-to-zero drain).
                let required_source = required_source_for_target(
                    deliver,
                    best_quote.rate_scaled,
                    best_quote.fee_bps,
                )?;
                if required_source == 0 || required_source > rem_bal {
                    continue;
                }
                let replace = match best_step {
                    None => true,
                    Some((_, cur_bal, cur_quote, _, _)) => {
                        (
                            best_quote.fee_bps,
                            bal.domain_id,
                            bal.asset_id,
                            best_quote.quote_id,
                        ) < (
                            cur_quote.fee_bps,
                            cur_bal.domain_id,
                            cur_bal.asset_id,
                            cur_quote.quote_id,
                        )
                    }
                };
                if replace {
                    best_step = Some((idx, bal, best_quote, deliver, required_source));
                }
            }

            let Some((win_idx, win_bal, win_quote, deliver, required_source)) = best_step else {
                break;
            };
            if let Some(rem_bal) = remaining_balances.get_mut(win_idx) {
                *rem_bal = rem_bal.saturating_sub(required_source);
            }
            if let Some(rem_cap) = remaining_quote_liquidity.get_mut(&win_quote.quote_id) {
                *rem_cap = rem_cap.saturating_sub(deliver);
            }
            legs.push(SplitTenderLeg {
                source_domain: win_bal.domain_id,
                source_asset_id: win_bal.asset_id,
                source_symbol: win_bal.symbol.clone(),
                source_debited: required_source,
                target_delivered: deliver,
                fee_bps: win_quote.fee_bps,
                direct_same_domain: false,
                quote_id: Some(win_quote.quote_id),
            });
            remaining = remaining.saturating_sub(deliver);
        }

        if remaining > 0 {
            return Err(PaymentError::InsufficientMultiDomainLiquidity {
                shortfall: remaining,
            });
        }

        let intent_id = intent.intent_id();
        let leg_hashes: Vec<Hash32> = legs.iter().map(SplitTenderLeg::commitment_hash).collect();
        let legs_merkle_root = unification_merkle_root(b"BDLM_PAYMENT_LEGS_V1", &leg_hashes);
        let pos_auth_code = derive_pos_auth_code(&intent_id, &legs_merkle_root, &intent.rail);
        let receipt_hash = derive_payment_receipt_hash(
            &intent_id,
            intent.target_domain,
            &intent.target_asset_id,
            intent.target_amount,
            &legs_merkle_root,
        );

        Ok(UniversalPaymentReceipt {
            intent_id,
            target_domain: intent.target_domain,
            target_asset_id: intent.target_asset_id,
            target_amount_delivered: intent.target_amount,
            legs,
            legs_merkle_root,
            pos_auth_code,
            receipt_hash,
        })
    }

    /// Executes an atomic multi-token split-tender settlement, debiting
    /// `balances` in place ONLY after all legs succeed and recording `intent_id`
    /// to prevent replay.
    ///
    /// Convenience: exposed for atomic settlement execution callers alongside
    /// the dry-run `quote_payment` RPC path.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError`] without mutating any balance if the intent is a
    /// replay, expired, malformed, or underfunded.
    pub fn settle_payment(
        &mut self,
        intent: &UniversalPaymentIntent,
        balances: &mut [DomainTokenBalance],
        quotes: &[LiquidityQuote],
        now_unix_secs: u64,
    ) -> Result<UniversalPaymentReceipt, PaymentError> {
        let id = intent.intent_id();
        if self.settled_intents.contains(&id) {
            return Err(PaymentError::ReplayDetected);
        }
        if self.settled_intents.len() >= MAX_SETTLED_INTENTS {
            return Err(PaymentError::InputLimitExceeded);
        }
        let receipt = Self::quote_payment_with_consumed(
            intent,
            balances,
            quotes,
            &self.consumed_quote_liquidity,
            now_unix_secs,
        )?;
        verify_receipt_settles_intent(&receipt, intent)?;
        // Pre-validate cumulative debits per balance index AND cumulative quote
        // liquidity draws before mutating any state (atomic rollback guarantee).
        let mut quotes_by_id: BTreeMap<Hash32, &LiquidityQuote> = BTreeMap::new();
        for q in quotes {
            if quotes_by_id.insert(q.quote_id, q).is_some() {
                return Err(PaymentError::InvalidIntent(String::from(
                    "duplicate quote_id in settlement quote set",
                )));
            }
        }
        let mut provisional_quotes: BTreeMap<Hash32, u128> = BTreeMap::new();
        let mut new_quote_entries = 0usize;
        let mut cumulative_debits: BTreeMap<usize, u128> = BTreeMap::new();
        let mut source_total_value = 0u128;
        let mut total_fees = 0u128;
        for leg in &receipt.legs {
            let idx =
                locate_source_balance(balances, leg).ok_or(PaymentError::ArithmeticOverflow)?;
            let entry = cumulative_debits.entry(idx).or_insert(0);
            *entry = entry
                .checked_add(leg.source_debited)
                .ok_or(PaymentError::ArithmeticOverflow)?;
            let leg_gross_value = if let Some(qid) = leg.quote_id {
                let quote = quotes_by_id
                    .get(&qid)
                    .copied()
                    .ok_or(PaymentError::ArithmeticOverflow)?;
                let cap = quote.max_target_liquidity;
                let base = if let Some(&staged) = provisional_quotes.get(&qid) {
                    staged
                } else if let Some(&existing) = self.consumed_quote_liquidity.get(&qid) {
                    existing
                } else {
                    new_quote_entries = new_quote_entries.saturating_add(1);
                    0
                };
                let updated = base
                    .checked_add(leg.target_delivered)
                    .ok_or(PaymentError::ArithmeticOverflow)?;
                if updated > cap {
                    return Err(PaymentError::InsufficientMultiDomainLiquidity {
                        shortfall: updated - cap,
                    });
                }
                provisional_quotes.insert(qid, updated);
                verify_leg_against_target(
                    leg,
                    Some(quote),
                    receipt.target_domain,
                    receipt.target_asset_id,
                    intent.max_slippage_bps,
                    now_unix_secs,
                )?
            } else {
                verify_leg_against_target(
                    leg,
                    None,
                    receipt.target_domain,
                    receipt.target_asset_id,
                    intent.max_slippage_bps,
                    now_unix_secs,
                )?
            };
            let leg_fee = leg_gross_value
                .checked_sub(leg.target_delivered)
                .ok_or_else(|| {
                    PaymentError::InvalidIntent(String::from(
                        "split-tender leg delivered more target value than debited source value",
                    ))
                })?;
            source_total_value = source_total_value
                .checked_add(leg_gross_value)
                .ok_or(PaymentError::ArithmeticOverflow)?;
            total_fees = total_fees
                .checked_add(leg_fee)
                .ok_or(PaymentError::ArithmeticOverflow)?;
        }
        verify_split_tender_supply_conservation(
            &receipt,
            source_total_value,
            intent.target_amount,
            total_fees,
        )?;
        if self
            .consumed_quote_liquidity
            .len()
            .saturating_add(new_quote_entries)
            > MAX_SETTLED_INTENTS
        {
            return Err(PaymentError::InputLimitExceeded);
        }
        let mut provisional: Vec<(usize, u128)> = Vec::with_capacity(cumulative_debits.len());
        for (idx, total_debited) in cumulative_debits {
            let bal = balances.get(idx).ok_or(PaymentError::ArithmeticOverflow)?;
            let next_amount = bal
                .available_amount
                .checked_sub(total_debited)
                .ok_or(PaymentError::ArithmeticOverflow)?;
            provisional.push((idx, next_amount));
        }
        // Atomic commit: apply validated debits, quote fills, and anti-replay together.
        for (idx, next_amount) in provisional {
            if let Some(bal) = balances.get_mut(idx) {
                bal.available_amount = next_amount;
            }
        }
        for (qid, used) in provisional_quotes {
            self.consumed_quote_liquidity.insert(qid, used);
        }
        self.settled_intents.insert(id);
        Ok(receipt)
    }

    /// Returns cumulative target liquidity already consumed from `quote_id`.
    #[must_use]
    pub fn consumed_quote_liquidity(&self, quote_id: &Hash32) -> u128 {
        self.consumed_quote_liquidity
            .get(quote_id)
            .copied()
            .unwrap_or(0)
    }

    /// Returns whether `intent_id` has already been settled.
    #[must_use]
    pub fn is_settled(&self, intent_id: &Hash32) -> bool {
        self.settled_intents.contains(intent_id)
    }
}

fn select_best_quote<'a>(
    intent: &UniversalPaymentIntent,
    balance: &DomainTokenBalance,
    quotes: &'a [LiquidityQuote],
    remaining_liquidity: &BTreeMap<Hash32, u128>,
    now_unix_secs: u64,
) -> Option<&'a LiquidityQuote> {
    quotes
        .iter()
        .filter(|q| {
            let avail_cap = remaining_liquidity.get(&q.quote_id).copied().unwrap_or(0);
            q.source_domain == balance.domain_id
                && q.source_asset_id == balance.asset_id
                && q.target_domain == intent.target_domain
                && q.target_asset_id == intent.target_asset_id
                && q.rate_scaled > 0
                && avail_cap > 0
                && q.fee_bps <= intent.max_slippage_bps
                && q.valid_until_unix_secs >= now_unix_secs
        })
        .max_by(|a, b| {
            let eff_a = mul_div_floor(a.rate_scaled, BPS_DENOM - u128::from(a.fee_bps), BPS_DENOM)
                .unwrap_or(0);
            let eff_b = mul_div_floor(b.rate_scaled, BPS_DENOM - u128::from(b.fee_bps), BPS_DENOM)
                .unwrap_or(0);
            eff_a.cmp(&eff_b).then_with(|| b.quote_id.cmp(&a.quote_id))
        })
}

fn max_target_from_source(
    source_amount: u128,
    rate_scaled: u128,
    fee_bps: u16,
) -> Result<u128, PaymentError> {
    let gross = mul_div_floor(source_amount, rate_scaled, RATE_SCALE)
        .ok_or(PaymentError::ArithmeticOverflow)?;
    let net_bps = BPS_DENOM
        .checked_sub(u128::from(fee_bps))
        .ok_or(PaymentError::ArithmeticOverflow)?;
    mul_div_floor(gross, net_bps, BPS_DENOM).ok_or(PaymentError::ArithmeticOverflow)
}

fn required_source_for_target(
    target_amount: u128,
    rate_scaled: u128,
    fee_bps: u16,
) -> Result<u128, PaymentError> {
    let net_bps = BPS_DENOM
        .checked_sub(u128::from(fee_bps))
        .ok_or(PaymentError::ArithmeticOverflow)?;
    let gross_target =
        mul_div_ceil(target_amount, BPS_DENOM, net_bps).ok_or(PaymentError::ArithmeticOverflow)?;
    mul_div_ceil(gross_target, RATE_SCALE, rate_scaled).ok_or(PaymentError::ArithmeticOverflow)
}

/// Check that a planned receipt settles the intent it was planned for: the
/// same intent, target domain, target asset and target amount.
///
/// The leg checks take the receipt's target as their reference, and the
/// receipt is the planner's output, so that reference has to be bound to the
/// signed intent before any leg is weighed.
///
/// # Errors
///
/// Returns [`PaymentError::InvalidIntent`] when the receipt names another
/// intent, target or amount.
fn verify_receipt_settles_intent(
    receipt: &UniversalPaymentReceipt,
    intent: &UniversalPaymentIntent,
) -> Result<(), PaymentError> {
    if receipt.intent_id != intent.intent_id()
        || receipt.target_domain != intent.target_domain
        || receipt.target_asset_id != intent.target_asset_id
        || receipt.target_amount_delivered != intent.target_amount
    {
        return Err(PaymentError::InvalidIntent(String::from(
            "the receipt does not settle the intent it was planned for",
        )));
    }
    receipt.verify_self_consistent(Some(&intent.rail))
}

/// Check one split-tender leg against the quote it draws on and return the
/// source value it debits, in target units.
///
/// The debit is re-derived from the quote's own rate and fee instead of being
/// read from the leg, so a leg that charges another fee than its quote, draws
/// on another source asset, targets another receipt asset, or debits any other
/// amount is refused before a balance moves. Conservation over the receipt
/// cannot see this on its own: it takes each leg's fee as debit minus delivery,
/// so a leg planned with no fee balances just as well as one planned with the
/// quoted fee. A direct leg moves the receipt's target asset one to one and
/// charges nothing.
///
/// # Errors
///
/// Returns [`PaymentError::InvalidIntent`] when the leg disagrees with its
/// quote, the quote is expired, or its fee exceeds the intent's slippage
/// ceiling; returns [`PaymentError::ArithmeticOverflow`] when the arithmetic
/// does.
fn verify_leg_against_target(
    leg: &SplitTenderLeg,
    quote: Option<&LiquidityQuote>,
    expected_target_domain: DomainId,
    expected_target_asset_id: Hash32,
    max_fee_bps: u16,
    now_unix_secs: u64,
) -> Result<u128, PaymentError> {
    let Some(quote) = quote else {
        let source_is_target = leg.source_domain == expected_target_domain
            && leg.source_asset_id == expected_target_asset_id;
        if !leg.direct_same_domain
            || !source_is_target
            || leg.fee_bps != 0
            || leg.source_debited != leg.target_delivered
        {
            return Err(PaymentError::InvalidIntent(String::from(
                "a direct split-tender leg must move the target asset one to one with no fee",
            )));
        }
        return Ok(leg.source_debited);
    };
    if quote.fee_bps > max_fee_bps || quote.valid_until_unix_secs < now_unix_secs {
        return Err(PaymentError::InvalidIntent(String::from(
            "the split-tender quote is expired or exceeds the intent's slippage ceiling",
        )));
    }
    let source_matches_quote =
        leg.source_domain == quote.source_domain && leg.source_asset_id == quote.source_asset_id;
    let quote_targets_receipt = quote.target_domain == expected_target_domain
        && quote.target_asset_id == expected_target_asset_id;
    if leg.direct_same_domain
        || leg.fee_bps != quote.fee_bps
        || !source_matches_quote
        || !quote_targets_receipt
    {
        return Err(PaymentError::InvalidIntent(String::from(
            "split-tender leg and quote do not match the source, target, and fee",
        )));
    }
    let charged =
        required_source_for_target(leg.target_delivered, quote.rate_scaled, quote.fee_bps)?;
    if leg.source_debited != charged {
        return Err(PaymentError::InvalidIntent(format!(
            "split-tender leg debits {} where its quote charges {charged} for {}",
            leg.source_debited, leg.target_delivered
        )));
    }
    mul_div_floor(leg.source_debited, quote.rate_scaled, RATE_SCALE)
        .ok_or(PaymentError::ArithmeticOverflow)
}

/// One collateral holding pledged on an external domain inside a cross-domain
/// borrowing position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollateralAsset {
    pub domain_id: DomainId,
    pub asset_id: Hash32,
    pub amount: u128,
    /// USD-equivalent price per `RATE_SCALE` base units (18-decimal fixed point).
    pub price_usd_scaled: u128,
    /// Timestamp when the oracle attested `price_usd_scaled`.
    pub oracle_updated_unix_secs: u64,
    /// Liquidation threshold in basis points (for example `8_000` = 80%).
    pub liquidation_threshold_bps: u16,
}

/// Multi-domain lending position whose debt lives on one chain and collateral
/// basket spans any number of other chains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossDomainPosition {
    pub position_id: Hash32,
    pub debt_domain: DomainId,
    pub debt_asset_id: Hash32,
    pub debt_amount: u128,
    pub debt_price_usd_scaled: u128,
    pub debt_oracle_updated_unix_secs: u64,
    pub collateral: Vec<CollateralAsset>,
}

impl CrossDomainPosition {
    /// Computes deterministic health factor in basis points (`10_000` = 1.00x).
    ///
    /// # Errors
    ///
    /// Returns [`LiquidationError`] if any oracle price is stale, zero, or
    /// overflows 256-bit intermediate math.
    pub fn health_factor_bps(&self, now_unix_secs: u64) -> Result<u128, LiquidationError> {
        if self.debt_domain == 0 || self.collateral.len() > MAX_SPLIT_TENDER_LEGS {
            return Err(LiquidationError::InvalidOraclePrice);
        }
        let mut seen_collateral: BTreeSet<(DomainId, Hash32)> = BTreeSet::new();
        for col in &self.collateral {
            if col.domain_id == 0 || !seen_collateral.insert((col.domain_id, col.asset_id)) {
                return Err(LiquidationError::InvalidOraclePrice);
            }
        }
        if self.debt_amount == 0 {
            return Ok(u128::MAX);
        }
        check_oracle_fresh(self.debt_oracle_updated_unix_secs, now_unix_secs)?;
        if self.debt_price_usd_scaled == 0 {
            return Err(LiquidationError::InvalidOraclePrice);
        }
        let debt_usd = mul_div_ceil(self.debt_amount, self.debt_price_usd_scaled, RATE_SCALE)
            .ok_or(LiquidationError::ArithmeticOverflow)?;
        if debt_usd == 0 {
            return Err(LiquidationError::InvalidOraclePrice);
        }
        let mut weighted_collateral_usd = 0u128;
        for col in &self.collateral {
            check_oracle_fresh(col.oracle_updated_unix_secs, now_unix_secs)?;
            if col.price_usd_scaled == 0 || col.liquidation_threshold_bps > 10_000 {
                return Err(LiquidationError::InvalidOraclePrice);
            }
            let raw_usd = mul_div_floor(col.amount, col.price_usd_scaled, RATE_SCALE)
                .ok_or(LiquidationError::ArithmeticOverflow)?;
            let weighted = mul_div_floor(
                raw_usd,
                u128::from(col.liquidation_threshold_bps),
                BPS_DENOM,
            )
            .ok_or(LiquidationError::ArithmeticOverflow)?;
            weighted_collateral_usd = weighted_collateral_usd
                .checked_add(weighted)
                .ok_or(LiquidationError::ArithmeticOverflow)?;
        }
        mul_div_floor(weighted_collateral_usd, BPS_DENOM, debt_usd)
            .ok_or(LiquidationError::ArithmeticOverflow)
    }
}

const fn check_oracle_fresh(updated: u64, now: u64) -> Result<(), LiquidationError> {
    if updated > now || now.saturating_sub(updated) > MAX_ORACLE_AGE_SECS {
        return Err(LiquidationError::StaleOracle { updated, now });
    }
    Ok(())
}

/// One cross-domain collateral seizure leg executed during liquidation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeizedCollateralLeg {
    pub domain_id: DomainId,
    pub asset_id: Hash32,
    pub amount_seized: u128,
    pub value_usd_scaled: u128,
}

/// Atomic receipt proving cross-domain debt repayment and collateral seizure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidationReceipt {
    pub position_id: Hash32,
    pub health_factor_before_bps: u128,
    pub debt_repaid: u128,
    pub bonus_bps: u16,
    pub seized_legs: Vec<SeizedCollateralLeg>,
    pub receipt_hash: Hash32,
}

/// Errors returned by [`UniversalLiquidationCoordinator`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LiquidationError {
    #[error("position is healthy (health_factor_bps={health_factor_bps} >= 10000)")]
    PositionHealthy { health_factor_bps: u128 },
    #[error("stale or future oracle timestamp (updated={updated}, now={now})")]
    StaleOracle { updated: u64, now: u64 },
    #[error("oracle price or threshold is invalid")]
    InvalidOraclePrice,
    #[error("repay amount is zero or exceeds close-factor cap ({max_repay})")]
    InvalidRepayAmount { max_repay: u128 },
    #[error("liquidation bonus exceeds {MAX_LIQUIDATION_BONUS_BPS} bps ceiling")]
    BonusTooHigh,
    #[error("insufficient collateral across domains to satisfy seizure value")]
    InsufficientCollateral,
    #[error("arithmetic overflow during cross-domain liquidation")]
    ArithmeticOverflow,
}

/// Stateless deterministic coordinator for cross-domain liquidations.
pub struct UniversalLiquidationCoordinator;

impl UniversalLiquidationCoordinator {
    /// Atomically liquidates an unhealthy [`CrossDomainPosition`], reducing
    /// `debt_amount` and seizing collateral across external domains up to the
    /// close-factor and liquidation-bonus caps.
    ///
    /// Convenience: exposed for cross-domain liquidation settlement callers.
    ///
    /// # Errors
    ///
    /// Returns [`LiquidationError`] without mutating `position` if the position
    /// is healthy, any oracle is stale, the bonus or repay amount exceeds caps,
    /// or collateral is insufficient.
    pub fn execute_liquidation(
        position: &mut CrossDomainPosition,
        repay_debt_amount: u128,
        bonus_bps: u16,
        now_unix_secs: u64,
    ) -> Result<LiquidationReceipt, LiquidationError> {
        if bonus_bps > MAX_LIQUIDATION_BONUS_BPS {
            return Err(LiquidationError::BonusTooHigh);
        }
        let hf_before = position.health_factor_bps(now_unix_secs)?;
        if hf_before >= BPS_DENOM {
            return Err(LiquidationError::PositionHealthy {
                health_factor_bps: hf_before,
            });
        }
        let max_repay = mul_div_floor(
            position.debt_amount,
            u128::from(MAX_CLOSE_FACTOR_BPS),
            BPS_DENOM,
        )
        .ok_or(LiquidationError::ArithmeticOverflow)?
        .max(1)
        .min(position.debt_amount);
        if repay_debt_amount == 0 || repay_debt_amount > max_repay {
            return Err(LiquidationError::InvalidRepayAmount { max_repay });
        }

        // Floor rounding ensures dust repayments cannot round up to seize
        // disproportionate collateral.
        let repay_usd = mul_div_floor(
            repay_debt_amount,
            position.debt_price_usd_scaled,
            RATE_SCALE,
        )
        .ok_or(LiquidationError::ArithmeticOverflow)?;
        if repay_usd == 0 {
            return Err(LiquidationError::InvalidRepayAmount { max_repay });
        }
        let bonus_factor = BPS_DENOM
            .checked_add(u128::from(bonus_bps))
            .ok_or(LiquidationError::ArithmeticOverflow)?;
        let mut remaining_seize_usd = mul_div_floor(repay_usd, bonus_factor, BPS_DENOM)
            .ok_or(LiquidationError::ArithmeticOverflow)?;
        if remaining_seize_usd == 0 {
            return Err(LiquidationError::InvalidRepayAmount { max_repay });
        }
        let seize_target_usd = remaining_seize_usd;

        // Compute provisional seizures in canonical `(domain_id, asset_id)` order
        // so seizure legs and receipt hashes are caller-order-invariant, and failure
        // leaves `position` untouched.
        let mut canonical_order: Vec<usize> = (0..position.collateral.len()).collect();
        canonical_order.sort_by(|&i, &j| {
            let key_i = position
                .collateral
                .get(i)
                .map(|c| (c.domain_id, c.asset_id));
            let key_j = position
                .collateral
                .get(j)
                .map(|c| (c.domain_id, c.asset_id));
            key_i.cmp(&key_j)
        });
        let mut plan: Vec<(usize, SeizedCollateralLeg)> = Vec::new();
        for idx in canonical_order {
            if remaining_seize_usd == 0 {
                break;
            }
            let Some(col) = position.collateral.get(idx) else {
                continue;
            };
            if col.amount == 0 {
                continue;
            }
            let max_col_usd = mul_div_floor(col.amount, col.price_usd_scaled, RATE_SCALE)
                .ok_or(LiquidationError::ArithmeticOverflow)?;
            if max_col_usd == 0 {
                continue;
            }
            let take_usd = max_col_usd.min(remaining_seize_usd);
            let take_units = mul_div_floor(take_usd, RATE_SCALE, col.price_usd_scaled)
                .ok_or(LiquidationError::ArithmeticOverflow)?
                .min(col.amount);
            if take_units == 0 {
                continue;
            }
            let actual_seized_usd = mul_div_floor(take_units, col.price_usd_scaled, RATE_SCALE)
                .ok_or(LiquidationError::ArithmeticOverflow)?;
            if actual_seized_usd == 0 {
                continue;
            }
            plan.push((
                idx,
                SeizedCollateralLeg {
                    domain_id: col.domain_id,
                    asset_id: col.asset_id,
                    amount_seized: take_units,
                    value_usd_scaled: actual_seized_usd,
                },
            ));
            remaining_seize_usd = remaining_seize_usd.saturating_sub(actual_seized_usd);
        }

        // A collateral unit is worth many value units, so whole units almost
        // never add up to the exact target. A remainder of at most one basis
        // point is that rounding, and it is the liquidator's: refusing it
        // would leave a well-collateralized position impossible to liquidate.
        // It is only rounding while collateral is left; a basket that ran out
        // is short.
        if remaining_seize_usd > 0 {
            let rounding_limit = seize_target_usd / BPS_DENOM;
            let basket_has_units_left = position.collateral.iter().enumerate().any(|(idx, col)| {
                let taken = plan
                    .iter()
                    .find(|(planned, _)| *planned == idx)
                    .map_or(0, |(_, leg)| leg.amount_seized);
                col.amount > taken
            });
            if plan.is_empty() || remaining_seize_usd > rounding_limit || !basket_has_units_left {
                return Err(LiquidationError::InsufficientCollateral);
            }
        }

        // Atomic commit: apply debt reduction and cross-domain seizures together.
        position.debt_amount = position
            .debt_amount
            .checked_sub(repay_debt_amount)
            .ok_or(LiquidationError::ArithmeticOverflow)?;
        let mut seized_legs = Vec::with_capacity(plan.len());
        for (idx, leg) in plan {
            let col = position
                .collateral
                .get_mut(idx)
                .ok_or(LiquidationError::ArithmeticOverflow)?;
            col.amount = col
                .amount
                .checked_sub(leg.amount_seized)
                .ok_or(LiquidationError::ArithmeticOverflow)?;
            seized_legs.push(leg);
        }

        let leg_hashes: Vec<Hash32> = seized_legs
            .iter()
            .map(|l| {
                hash_domain_fields(
                    b"BDLM_SEIZED_LEG_V1",
                    &[
                        &l.domain_id.to_le_bytes(),
                        &l.asset_id,
                        &l.amount_seized.to_le_bytes(),
                        &l.value_usd_scaled.to_le_bytes(),
                    ],
                )
            })
            .collect();
        let legs_root = unification_merkle_root(b"BDLM_LIQUIDATION_LEGS_V1", &leg_hashes);
        let receipt_hash = hash_domain_fields(
            b"BDLM_LIQUIDATION_RECEIPT_V1",
            &[
                &position.position_id,
                &repay_debt_amount.to_le_bytes(),
                &bonus_bps.to_le_bytes(),
                &legs_root,
            ],
        );

        Ok(LiquidationReceipt {
            position_id: position.position_id,
            health_factor_before_bps: hf_before,
            debt_repaid: repay_debt_amount,
            bonus_bps,
            seized_legs,
            receipt_hash,
        })
    }
}

/// Maximum number of domain asset members grouped inside a single
/// [`AssetEquivalenceClass`].
const MAX_EQUIVALENCE_MEMBERS: usize = 64;

/// One domain-native representation participating in a proof-backed
/// [`AssetEquivalenceClass`] (for example, native USDC on Ethereum, Solana, or
/// Cosmos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEquivalenceMember {
    /// Canonical domain identifier in the settlement registry.
    pub domain_id: DomainId,
    /// Canonical 32-byte domain-namespaced asset identifier (`bridge::AssetId::for_domain`).
    pub asset_id: Hash32,
    /// Human-readable symbol on that domain.
    pub symbol: String,
    /// Effective settlement routing fee in basis points (`<= MAX_SLIPPAGE_BPS`).
    pub fee_bps: u16,
    /// Available liquidity in base units on this domain.
    pub available_liquidity: u128,
    /// Finality or provenance Merkle root attesting that this member is backed
    /// by an admitted external finality proof rather than an unverified claim.
    pub provenance_proof_root: Hash32,
    /// Whether this member's external domain finality proof verified on the
    /// settlement layer.
    pub finality_proven: bool,
}

impl AssetEquivalenceMember {
    #[must_use]
    fn commitment_hash(&self) -> Hash32 {
        hash_domain_fields(
            b"BDLM_ASSET_EQUIV_MEMBER_V1",
            &[
                &self.domain_id.to_le_bytes(),
                &self.asset_id,
                self.symbol.as_bytes(),
                &self.fee_bps.to_le_bytes(),
                &self.available_liquidity.to_le_bytes(),
                &self.provenance_proof_root,
                &[u8::from(self.finality_proven)],
            ],
        )
    }
}

/// Fungible cross-domain equivalence class grouping proof-verified native
/// representations of the same logical asset across multiple chains so the
/// payment router can select the cheapest proven route without minting
/// synthetic wrappers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEquivalenceClass {
    /// Deterministic commitment identifying this equivalence class.
    pub class_id: Hash32,
    /// Logical asset symbol (for example `USDC`).
    pub logical_symbol: String,
    /// Canonical members sorted by `(domain_id, asset_id)`.
    pub members: Vec<AssetEquivalenceMember>,
}

impl AssetEquivalenceClass {
    /// Build a canonical [`AssetEquivalenceClass`] after validating symbol,
    /// capacity bounds, fee caps, and `(domain_id, asset_id)` uniqueness.
    ///
    /// Convenience: constructs verified cross-domain asset equivalence classes
    /// for multi-chain payment routing without synthetic wrappers.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::InvalidIntent`] if `logical_symbol` is invalid,
    /// `members` is empty, a fee exceeds `MAX_SLIPPAGE_BPS`, or duplicate
    /// `(domain_id, asset_id)` members are supplied, or
    /// [`PaymentError::InputLimitExceeded`] if `members.len() > MAX_EQUIVALENCE_MEMBERS`.
    pub fn new(
        logical_symbol: String,
        mut members: Vec<AssetEquivalenceMember>,
    ) -> Result<Self, PaymentError> {
        validate_safe_label("logical_symbol", &logical_symbol, 32)
            .map_err(PaymentError::InvalidIntent)?;
        if members.is_empty() {
            return Err(PaymentError::InvalidIntent(String::from(
                "asset equivalence class must contain at least one member",
            )));
        }
        if members.len() > MAX_EQUIVALENCE_MEMBERS {
            return Err(PaymentError::InputLimitExceeded);
        }

        let mut seen = BTreeSet::new();
        for member in &members {
            if member.domain_id == 0 {
                return Err(PaymentError::InvalidIntent(String::from(
                    "equivalence member domain_id must be non-zero",
                )));
            }
            if member.asset_id == [0u8; 32] {
                return Err(PaymentError::InvalidIntent(String::from(
                    "equivalence member asset_id must be non-zero",
                )));
            }
            validate_safe_label("member.symbol", &member.symbol, 32)
                .map_err(PaymentError::InvalidIntent)?;
            if member.fee_bps > MAX_SLIPPAGE_BPS {
                return Err(PaymentError::InvalidIntent(format!(
                    "member fee {} bps exceeds MAX_SLIPPAGE_BPS ({MAX_SLIPPAGE_BPS})",
                    member.fee_bps
                )));
            }
            if !seen.insert((member.domain_id, member.asset_id)) {
                return Err(PaymentError::InvalidIntent(format!(
                    "duplicate equivalence member for domain {}",
                    member.domain_id
                )));
            }
        }

        members.sort_by_key(|m| (m.domain_id, m.asset_id));
        let member_hashes: Vec<Hash32> = members
            .iter()
            .map(AssetEquivalenceMember::commitment_hash)
            .collect();
        let members_root = unification_merkle_root(b"BDLM_ASSET_EQUIV_CLASS_V1", &member_hashes);
        let class_id = hash_domain_fields(
            b"BDLM_ASSET_EQUIV_CLASS_V1",
            &[logical_symbol.as_bytes(), &members_root],
        );
        Ok(Self {
            class_id,
            logical_symbol,
            members,
        })
    }

    /// Select the cheapest finality-proven member with a non-zero provenance
    /// root and enough liquidity to fill `required_amount`.
    ///
    /// Unproven members (`finality_proven == false`) or members carrying an
    /// all-zero `provenance_proof_root` are ignored fail-closed even if they
    /// advertise a lower fee. Ties break deterministically by `(domain_id, asset_id)`.
    ///
    /// Convenience: routes universal payments to the cheapest cryptographically
    /// proven native asset member in an equivalence class.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::InvalidIntent`] if `required_amount == 0`, or
    /// [`PaymentError::InsufficientMultiDomainLiquidity`] if no proven member
    /// can satisfy `required_amount`.
    pub fn select_cheapest_proven(
        &self,
        required_amount: u128,
    ) -> Result<&AssetEquivalenceMember, PaymentError> {
        if required_amount == 0 {
            return Err(PaymentError::InvalidIntent(String::from(
                "required_amount must be positive",
            )));
        }
        let mut best: Option<&AssetEquivalenceMember> = None;
        let mut max_available = 0u128;

        for member in &self.members {
            if !member.finality_proven || member.provenance_proof_root == [0u8; 32] {
                continue;
            }
            if member.available_liquidity > max_available {
                max_available = member.available_liquidity;
            }
            if member.available_liquidity < required_amount {
                continue;
            }
            let better = match best {
                None => true,
                Some(cur) => {
                    (member.fee_bps, member.domain_id, member.asset_id)
                        < (cur.fee_bps, cur.domain_id, cur.asset_id)
                }
            };
            if better {
                best = Some(member);
            }
        }

        best.ok_or(PaymentError::InsufficientMultiDomainLiquidity {
            shortfall: required_amount.saturating_sub(max_available),
        })
    }
}

/// Derive the unified 32-byte cross-domain asset identifier for `(domain, local_asset)`
/// using the bridge's canonical domain-namespaced rule.
///
/// Convenience: keeps payment router balances and quotes aligned on the exact
/// same 32-byte asset identity used by the bridge, object layer, and UEL.
#[must_use]
pub fn universal_asset_id(domain: DomainId, local_asset: &[u8]) -> Hash32 {
    *crate::cross_domain::bridge::AssetId::for_domain(domain, local_asset).as_bytes()
}

/// Verify supply conservation on a [`UniversalPaymentReceipt`]:
/// 1. The sum of `target_delivered` across all `legs` must equal
///    `receipt.target_amount_delivered` without overflow.
/// 2. `delivered_total_value + total_fees` must equal `source_total_value`
///    without overflow (no unbacked minting or silent value leak).
///
/// Convenience: external and test verifier enforcing strict conservation of
/// value across multi-leg split-tender payment receipts.
///
/// # Errors
///
/// Returns [`PaymentError::ArithmeticOverflow`] on overflow or
/// [`PaymentError::InvalidIntent`] if conservation is violated.
pub fn verify_split_tender_supply_conservation(
    receipt: &UniversalPaymentReceipt,
    source_total_value: u128,
    delivered_total_value: u128,
    total_fees: u128,
) -> Result<(), PaymentError> {
    if receipt.legs.is_empty() || receipt.legs.len() > MAX_SPLIT_TENDER_LEGS {
        return Err(PaymentError::InvalidIntent(format!(
            "split-tender receipt leg count ({}) must be within 1..={MAX_SPLIT_TENDER_LEGS}",
            receipt.legs.len()
        )));
    }
    if receipt.target_amount_delivered == 0 {
        return Err(PaymentError::InvalidIntent(String::from(
            "split-tender receipt target_amount_delivered must be non-zero",
        )));
    }
    let mut legs_delivered = 0u128;
    for leg in &receipt.legs {
        if leg.source_debited == 0 || leg.target_delivered == 0 {
            return Err(PaymentError::InvalidIntent(String::from(
                "split-tender leg source_debited and target_delivered must be non-zero",
            )));
        }
        if leg.fee_bps > MAX_SLIPPAGE_BPS {
            return Err(PaymentError::InvalidIntent(format!(
                "split-tender leg fee_bps ({}) exceeds MAX_SLIPPAGE_BPS ({MAX_SLIPPAGE_BPS})",
                leg.fee_bps
            )));
        }
        let shape_ok = if leg.direct_same_domain {
            leg.quote_id.is_none()
                && leg.fee_bps == 0
                && leg.source_domain == receipt.target_domain
                && leg.source_asset_id == receipt.target_asset_id
                && leg.source_debited == leg.target_delivered
        } else {
            matches!(leg.quote_id, Some(qid) if qid != [0u8; 32])
        };
        if !shape_ok {
            return Err(PaymentError::InvalidIntent(String::from(
                "a direct leg moves the target asset one to one with no quote or fee; a quoted leg names a non-zero quote",
            )));
        }
        legs_delivered = legs_delivered
            .checked_add(leg.target_delivered)
            .ok_or(PaymentError::ArithmeticOverflow)?;
    }
    if legs_delivered != receipt.target_amount_delivered {
        return Err(PaymentError::InvalidIntent(format!(
            "split-tender leg sum ({legs_delivered}) disagrees with receipt target_amount_delivered ({})",
            receipt.target_amount_delivered
        )));
    }
    if delivered_total_value != receipt.target_amount_delivered {
        return Err(PaymentError::InvalidIntent(format!(
            "delivered_total_value ({delivered_total_value}) disagrees with receipt target_amount_delivered ({})",
            receipt.target_amount_delivered
        )));
    }
    let accounted = delivered_total_value
        .checked_add(total_fees)
        .ok_or(PaymentError::ArithmeticOverflow)?;
    if accounted != source_total_value {
        return Err(PaymentError::InvalidIntent(format!(
            "supply conservation violated: delivered ({delivered_total_value}) + fees ({total_fees}) != source ({source_total_value})"
        )));
    }
    Ok(())
}

/// Three distinct completion levels answering when a payment is "done" and what
/// backs it at that instant:
/// 1. [`Self::Guaranteed`]: included in a Budlum block with escrowed payer funds
///    and sufficient solver bond (~3s).
/// 2. [`Self::Finalized`]: sealed inside a Budlum finality checkpoint (~15s).
/// 3. [`Self::Delivered`]: target-domain delivery proof verified on Budlum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentCompletionLevel {
    Guaranteed = 1,
    Finalized = 2,
    Delivered = 3,
}

/// Block-level guarantee evidence attached once a payment intent enters a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuaranteedPaymentProof {
    pub block_height: u64,
    pub escrow_commitment: Hash32,
    pub solver_bond_commitment: Hash32,
}

/// Checkpoint-level finality evidence attached once Budlum finality seals the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedPaymentProof {
    pub checkpoint_height: u64,
    pub finality_certificate_digest: Hash32,
}

/// Target-domain delivery evidence attached once merchant receipt is proven on Budlum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveredPaymentProof {
    pub target_domain: DomainId,
    pub delivery_proof_root: Hash32,
    pub merchant_receipt_hash: Hash32,
}

/// Three-tier payment status report exposing each completion level separately so
/// terminals and wallets never conflate block inclusion, finality, and delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentStatusReport {
    pub intent_id: Hash32,
    pub guaranteed: Option<GuaranteedPaymentProof>,
    pub finalized: Option<FinalizedPaymentProof>,
    pub delivered: Option<DeliveredPaymentProof>,
}

impl PaymentStatusReport {
    /// Validate strict monotonicity and non-zero commitments across the three
    /// completion tiers (`Delivered` requires `Finalized`, which requires
    /// `Guaranteed`).
    ///
    /// Convenience: validates three-tier payment completion status before
    /// exposing it to wallets, POS terminals, or JSON-RPC consumers.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::InvalidIntent`] if any commitment is all-zero or
    /// a higher tier is claimed without its prerequisite lower tier.
    pub fn validate(&self) -> Result<(), PaymentError> {
        if self.intent_id == [0u8; 32] {
            return Err(PaymentError::InvalidIntent(String::from(
                "payment status intent_id must be non-zero",
            )));
        }
        if let Some(g) = &self.guaranteed {
            if g.block_height == 0
                || g.escrow_commitment == [0u8; 32]
                || g.solver_bond_commitment == [0u8; 32]
            {
                return Err(PaymentError::InvalidIntent(String::from(
                    "guaranteed proof requires non-zero height, escrow, and solver bond commitments",
                )));
            }
        }
        if let Some(f) = &self.finalized {
            let Some(g) = &self.guaranteed else {
                return Err(PaymentError::InvalidIntent(String::from(
                    "finalized status requires prior guaranteed block inclusion proof",
                )));
            };
            if f.checkpoint_height < g.block_height || f.finality_certificate_digest == [0u8; 32] {
                return Err(PaymentError::InvalidIntent(String::from(
                    "finalized proof requires checkpoint_height >= block_height and non-zero certificate digest",
                )));
            }
        }
        if let Some(d) = &self.delivered {
            if self.finalized.is_none() {
                return Err(PaymentError::InvalidIntent(String::from(
                    "delivered status requires prior finalized checkpoint proof",
                )));
            }
            if d.target_domain == 0
                || d.delivery_proof_root == [0u8; 32]
                || d.merchant_receipt_hash == [0u8; 32]
            {
                return Err(PaymentError::InvalidIntent(String::from(
                    "delivered proof requires non-zero delivery root and merchant receipt hash",
                )));
            }
        }
        Ok(())
    }

    /// Return the highest verified [`PaymentCompletionLevel`] reached so far.
    ///
    /// Convenience: lets POS terminals and wallets display exact completion tier.
    #[must_use]
    pub fn highest_level(&self) -> Option<PaymentCompletionLevel> {
        if self.delivered.is_some() {
            Some(PaymentCompletionLevel::Delivered)
        } else if self.finalized.is_some() {
            Some(PaymentCompletionLevel::Finalized)
        } else if self.guaranteed.is_some() {
            Some(PaymentCompletionLevel::Guaranteed)
        } else {
            None
        }
    }

    /// Whether this report validates cleanly and satisfies a merchant's required
    /// minimum [`PaymentCompletionLevel`].
    ///
    /// Convenience: enforces merchant risk thresholds per ticket size.
    #[must_use]
    pub fn meets_threshold(&self, required: PaymentCompletionLevel) -> bool {
        if self.validate().is_err() {
            return false;
        }
        self.highest_level().is_some_and(|level| level >= required)
    }
}

/// Registered PQ-hybrid signing context for offline spend vouchers. The
/// signing facade refuses any context outside the registry, so the voucher
/// payload keeps its own domain tag below.
pub const OFFLINE_VOUCHER_CTX: &[u8] = crate::crypto::ctx::OFFLINE_VOUCHER_V1;

/// Domain separation tag of the offline voucher signing payload.
const OFFLINE_VOUCHER_TAG: &[u8] = b"BDLM_OFFLINE_VOUCHER_V1";

/// Maximum offline vouchers settled in a single batch call.
const MAX_OFFLINE_VOUCHERS_PER_BATCH: usize = 256;

/// Hard ceiling on replay-tracking nonces stored per pre-authorized spend account.
const MAX_OFFLINE_USED_NONCES: usize = 65_536;

/// Pre-authorized spend account backed by an on-chain escrow cap so an offline
/// POS terminal can verify policy-signed vouchers in sub-second latency and
/// settle them in batch when connectivity resumes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreauthorizedSpendAccount {
    pub account_id: Hash32,
    /// The chain the escrow lives on; every voucher signature is bound to
    /// it.
    pub chain_id: u64,
    /// The payer's encoded [`crate::crypto::auth_policy::PolicyOpening`]:
    /// the offline terminal checks vouchers against the policy it opens.
    pub payer_policy_keys: Vec<u8>,
    pub asset_id: Hash32,
    /// Hard upper bound on cumulative offline spend backed by escrow.
    pub spend_cap_atoms: u128,
    /// Cumulative atoms already settled from previous batches.
    pub spent_atoms: u128,
    /// Account expiry timestamp (Unix seconds).
    pub valid_until_unix_secs: u64,
    /// Nonces already consumed (strict replay guard).
    pub used_nonces: BTreeSet<u64>,
}

/// Offline-verifiable payment voucher signed under the payer's account policy
/// (Ed25519, ML-DSA-87 and a device leaf) against a
/// [`PreauthorizedSpendAccount`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOfflineVoucher {
    pub account_id: Hash32,
    pub voucher_nonce: u64,
    pub merchant_id: Hash32,
    pub amount_atoms: u128,
    pub valid_until_unix_secs: u64,
    /// The payer's `FULL` policy witness over
    /// [`SignedOfflineVoucher::signing_payload`], bound to the escrow's
    /// chain and to the payer's address.
    pub signature: Vec<u8>,
}

impl SignedOfflineVoucher {
    /// Deterministic signing payload committing every voucher field.
    ///
    /// Convenience: shared by payer wallets signing vouchers and offline POS
    /// terminals verifying them without network access.
    #[must_use]
    pub fn signing_payload(&self) -> Hash32 {
        hash_domain_fields(
            OFFLINE_VOUCHER_TAG,
            &[
                &self.account_id,
                &self.voucher_nonce.to_le_bytes(),
                &self.merchant_id,
                &self.amount_atoms.to_le_bytes(),
                &self.valid_until_unix_secs.to_le_bytes(),
            ],
        )
    }

    /// Verify this voucher completely offline against `account` at `now_unix_secs`
    /// without mutating state, under `registry`: the scheme statuses of the
    /// chain the merchant last synced, so a family the chain disabled stops
    /// authorizing offline spends as well.
    ///
    /// Convenience: enables sub-second offline POS verification using Budlum's
    /// account policy signature verification.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError`] if the account mismatches, the voucher or account
    /// is expired, the amount is zero or exceeds remaining escrow, the nonce was
    /// already spent, or the policy signature fails verification.
    pub fn verify_offline(
        &self,
        account: &PreauthorizedSpendAccount,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        now_unix_secs: u64,
    ) -> Result<(), PaymentError> {
        if account.account_id == [0u8; 32] || account.asset_id == [0u8; 32] {
            return Err(PaymentError::InvalidIntent(String::from(
                "pre-authorized spend account requires non-zero account_id and asset_id",
            )));
        }
        if self.account_id != account.account_id {
            return Err(PaymentError::InvalidIntent(String::from(
                "voucher account_id disagrees with pre-authorized spend account",
            )));
        }
        if self.valid_until_unix_secs > account.valid_until_unix_secs {
            return Err(PaymentError::InvalidIntent(String::from(
                "offline voucher valid_until_unix_secs cannot outlive its parent pre-authorized spend account",
            )));
        }
        if self.merchant_id == [0u8; 32] {
            return Err(PaymentError::InvalidIntent(String::from(
                "voucher merchant_id must be non-zero",
            )));
        }
        if self.amount_atoms == 0 {
            return Err(PaymentError::InvalidIntent(String::from(
                "voucher amount must be positive",
            )));
        }
        if now_unix_secs > account.valid_until_unix_secs {
            return Err(PaymentError::Expired {
                now: now_unix_secs,
                deadline: account.valid_until_unix_secs,
            });
        }
        if now_unix_secs > self.valid_until_unix_secs {
            return Err(PaymentError::Expired {
                now: now_unix_secs,
                deadline: self.valid_until_unix_secs,
            });
        }
        if account.used_nonces.contains(&self.voucher_nonce) {
            return Err(PaymentError::ReplayDetected);
        }
        let remaining = account.spend_cap_atoms.saturating_sub(account.spent_atoms);
        if self.amount_atoms > remaining {
            return Err(PaymentError::InsufficientMultiDomainLiquidity {
                shortfall: self.amount_atoms.saturating_sub(remaining),
            });
        }

        let digest = self.signing_payload();
        crate::crypto::auth_policy::verify_opening_statement(
            registry,
            &account.payer_policy_keys,
            OFFLINE_VOUCHER_CTX,
            account.chain_id,
            &digest,
            &self.signature,
        )
        .map_err(|err| {
            PaymentError::InvalidIntent(format!(
                "offline voucher signature verification failed: {err}"
            ))
        })?;
        Ok(())
    }
}

impl PreauthorizedSpendAccount {
    /// Atomically verify and settle a batch of [`SignedOfflineVoucher`] items.
    ///
    /// Rejects duplicate nonces (within the batch or against previously settled
    /// nonces), expired vouchers, invalid signatures, and cumulative spend
    /// exceeding `spend_cap_atoms` without mutating the account on any failure.
    ///
    /// Convenience: settles batched offline POS vouchers in one atomic step.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError`] without mutating `self` if any voucher fails.
    pub fn settle_voucher_batch(
        &mut self,
        vouchers: &[SignedOfflineVoucher],
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        now_unix_secs: u64,
    ) -> Result<u128, PaymentError> {
        if vouchers.is_empty() {
            return Err(PaymentError::InvalidIntent(String::from(
                "voucher batch must not be empty",
            )));
        }
        if vouchers.len() > MAX_OFFLINE_VOUCHERS_PER_BATCH {
            return Err(PaymentError::InputLimitExceeded);
        }
        // The replay table is bounded: a batch that could take it past the
        // ceiling is refused before any signature is checked.
        if self.used_nonces.len().saturating_add(vouchers.len()) > MAX_OFFLINE_USED_NONCES {
            return Err(PaymentError::InputLimitExceeded);
        }

        let mut batch_nonces = BTreeSet::new();
        let mut batch_total = 0u128;
        for v in vouchers {
            v.verify_offline(self, registry, now_unix_secs)?;
            if !batch_nonces.insert(v.voucher_nonce) {
                return Err(PaymentError::ReplayDetected);
            }
            batch_total = batch_total
                .checked_add(v.amount_atoms)
                .ok_or(PaymentError::ArithmeticOverflow)?;
        }

        let next_spent = self
            .spent_atoms
            .checked_add(batch_total)
            .ok_or(PaymentError::ArithmeticOverflow)?;
        if next_spent > self.spend_cap_atoms {
            return Err(PaymentError::InsufficientMultiDomainLiquidity {
                shortfall: next_spent.saturating_sub(self.spend_cap_atoms),
            });
        }

        // All checks passed: commit atomically.
        self.spent_atoms = next_spent;
        for nonce in batch_nonces {
            self.used_nonces.insert(nonce);
        }
        Ok(batch_total)
    }
}

/// The longest payment request URI a wallet decodes, and the longest one
/// the encoder writes: what one encodes, the other must accept.
const MAX_PAYMENT_REQUEST_URI_BYTES: usize = 512;

/// A callback reference is one query value. Beyond the safe-label rule, the
/// characters the query grammar reserves (`&`, `=`, `?`, `#`), the escape
/// `%`, spaces and every non-ASCII byte are refused: the encoder once wrote
/// `callback=x&recipient=...` for a callback holding `&recipient=...`, a URI
/// that names two recipients and that no decoder accepts.
fn validate_callback_ref(cb: &str) -> Result<(), PaymentError> {
    validate_safe_label("callback_ref", cb, 64).map_err(PaymentError::InvalidIntent)?;
    if cb
        .bytes()
        .any(|b| !b.is_ascii_graphic() || matches!(b, b'&' | b'=' | b'?' | b'#' | b'%'))
    {
        return Err(PaymentError::InvalidIntent(String::from(
            "callback_ref holds a character the URI query grammar reserves",
        )));
    }
    Ok(())
}

/// Versioned, canonically-encoded universal payment request URI/QR standard
/// (`budlum:pay/v1?...`) so POS terminals, websites, and invoices produce
/// byte-for-byte identical encodings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniversalPaymentRequestUri {
    pub version: u8,
    pub recipient: Hash32,
    pub target_domain: DomainId,
    pub target_asset_id: Hash32,
    pub target_amount: u128,
    pub invoice_digest: Hash32,
    pub deadline_unix_secs: u64,
    pub callback_ref: Option<String>,
}

impl UniversalPaymentRequestUri {
    /// Encode into the canonical `budlum:pay/v1?...` URI string with fixed
    /// parameter order and lowercase hex digests.
    ///
    /// Convenience: produces identical URI/QR bytes across terminals, websites,
    /// and merchant invoices.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::InvalidIntent`] if version != 1, recipient or
    /// asset or amount is zero, or `callback_ref` contains unsafe characters.
    pub fn encode_canonical(&self) -> Result<String, PaymentError> {
        if self.version != 1 {
            return Err(PaymentError::InvalidIntent(format!(
                "unsupported payment request URI version {}",
                self.version
            )));
        }
        if self.recipient == [0u8; 32]
            || self.target_domain == 0
            || self.target_asset_id == [0u8; 32]
            || self.target_amount == 0
            || self.deadline_unix_secs == 0
        {
            return Err(PaymentError::InvalidIntent(String::from(
                "payment request requires non-zero recipient, domain, asset, amount, and deadline",
            )));
        }
        let mut out = format!(
            "budlum:pay/v1?amount={}&asset={}&deadline={}&domain={}&invoice={}&recipient={}",
            self.target_amount,
            hex::encode(self.target_asset_id),
            self.deadline_unix_secs,
            self.target_domain,
            hex::encode(self.invoice_digest),
            hex::encode(self.recipient),
        );
        if let Some(cb) = &self.callback_ref {
            validate_callback_ref(cb)?;
            out.push_str("&callback=");
            out.push_str(cb);
        }
        if out.len() > MAX_PAYMENT_REQUEST_URI_BYTES {
            return Err(PaymentError::InvalidIntent(format!(
                "payment request URI exceeds {MAX_PAYMENT_REQUEST_URI_BYTES} ASCII bytes"
            )));
        }
        Ok(out)
    }

    /// Parse a canonical `budlum:pay/v1?...` URI string fail-closed.
    ///
    /// Rejects unknown keys, duplicate keys, malformed hex, or missing fields.
    ///
    /// Convenience: decodes terminal/web/invoice payment URIs in wallets.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::InvalidIntent`] on any syntax or semantic violation.
    pub fn decode_canonical(raw: &str) -> Result<Self, PaymentError> {
        let Some(query) = raw.strip_prefix("budlum:pay/v1?") else {
            return Err(PaymentError::InvalidIntent(String::from(
                "payment request URI must start with `budlum:pay/v1?`",
            )));
        };
        if raw.len() > MAX_PAYMENT_REQUEST_URI_BYTES || !raw.is_ascii() {
            return Err(PaymentError::InvalidIntent(format!(
                "payment request URI exceeds {MAX_PAYMENT_REQUEST_URI_BYTES} ASCII bytes"
            )));
        }
        let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
        for pair in query.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                return Err(PaymentError::InvalidIntent(String::from(
                    "malformed query parameter in payment request URI",
                )));
            };
            if kv.insert(k, v).is_some() {
                return Err(PaymentError::InvalidIntent(format!(
                    "duplicate parameter `{k}` in payment request URI"
                )));
            }
        }

        let parse_h32 = |key: &str| -> Result<Hash32, PaymentError> {
            let val = kv.get(key).ok_or_else(|| {
                PaymentError::InvalidIntent(format!("missing `{key}` in payment request URI"))
            })?;
            let bytes = hex::decode(val).map_err(|_| {
                PaymentError::InvalidIntent(format!(
                    "invalid hex for `{key}` in payment request URI"
                ))
            })?;
            let arr: Hash32 = bytes.try_into().map_err(|_| {
                PaymentError::InvalidIntent(format!(
                    "`{key}` must be 32 bytes in payment request URI"
                ))
            })?;
            Ok(arr)
        };

        for key in kv.keys() {
            if !matches!(
                *key,
                "amount" | "asset" | "callback" | "deadline" | "domain" | "invoice" | "recipient"
            ) {
                return Err(PaymentError::InvalidIntent(format!(
                    "unknown parameter `{key}` in payment request URI"
                )));
            }
        }

        let target_amount = kv
            .get("amount")
            .ok_or_else(|| PaymentError::InvalidIntent(String::from("missing `amount`")))?
            .parse::<u128>()
            .map_err(|_| PaymentError::InvalidIntent(String::from("invalid `amount`")))?;
        let target_domain = kv
            .get("domain")
            .ok_or_else(|| PaymentError::InvalidIntent(String::from("missing `domain`")))?
            .parse::<DomainId>()
            .map_err(|_| PaymentError::InvalidIntent(String::from("invalid `domain`")))?;
        let deadline_unix_secs = kv
            .get("deadline")
            .ok_or_else(|| PaymentError::InvalidIntent(String::from("missing `deadline`")))?
            .parse::<u64>()
            .map_err(|_| PaymentError::InvalidIntent(String::from("invalid `deadline`")))?;
        let recipient = parse_h32("recipient")?;
        let target_asset_id = parse_h32("asset")?;
        let invoice_digest = parse_h32("invoice")?;
        let callback_ref = match kv.get("callback") {
            Some(cb) => {
                validate_callback_ref(cb)?;
                Some(String::from(*cb))
            }
            None => None,
        };

        let parsed = Self {
            version: 1,
            recipient,
            target_domain,
            target_asset_id,
            target_amount,
            invoice_digest,
            deadline_unix_secs,
            callback_ref,
        };
        let canonical = parsed.encode_canonical()?;
        if canonical != raw {
            return Err(PaymentError::InvalidIntent(String::from(
                "payment request URI is not in canonical byte order",
            )));
        }
        Ok(parsed)
    }

    /// Deterministic domain-separated digest committing every field of this request.
    ///
    /// Convenience: binds merchant invoices and QR codes to on-chain payment intents.
    #[must_use]
    pub fn request_digest(&self) -> Hash32 {
        let cb = self.callback_ref.as_deref().unwrap_or("");
        hash_domain_fields(
            b"BDLM_PAY_REQUEST_URI_V1",
            &[
                &[self.version],
                &self.recipient,
                &self.target_domain.to_le_bytes(),
                &self.target_asset_id,
                &self.target_amount.to_le_bytes(),
                &self.invoice_digest,
                &self.deadline_unix_secs.to_le_bytes(),
                cb.as_bytes(),
            ],
        )
    }

    /// Enforce that this payment request carries a non-zero invoice commitment
    /// and a positive deadline not yet elapsed at `now_unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::InvalidIntent`] if `invoice_digest` is zero or
    /// `deadline_unix_secs == 0`, or [`PaymentError::Expired`] when
    /// `now_unix_secs > deadline_unix_secs`.
    pub fn validate_not_expired(&self, now_unix_secs: u64) -> Result<(), PaymentError> {
        if self.invoice_digest == [0u8; 32] {
            return Err(PaymentError::InvalidIntent(String::from(
                "payment request URI requires a non-zero invoice digest",
            )));
        }
        if self.deadline_unix_secs == 0 {
            return Err(PaymentError::InvalidIntent(String::from(
                "payment request URI requires a positive deadline",
            )));
        }
        if now_unix_secs > self.deadline_unix_secs {
            return Err(PaymentError::Expired {
                now: now_unix_secs,
                deadline: self.deadline_unix_secs,
            });
        }
        Ok(())
    }
}

/// Maximum number of single-use refund records a registry tracks, so its
/// state cannot grow without bound.
pub const MAX_REFUND_RECORDS: usize = 65_536;

/// Reverse payment intent bound cryptographically to an original
/// [`UniversalPaymentReceipt`] so a merchant refund can never be forged or
/// issued twice for the same settled payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundIntent {
    pub original_intent_id: Hash32,
    pub original_receipt_hash: Hash32,
    pub merchant_id: Hash32,
    pub refund_recipient: Hash32,
    pub refund_amount: u128,
    pub reason_code: u16,
}

impl RefundIntent {
    /// Deterministic identifier committing every refund field.
    ///
    /// Convenience: identifies merchant refund intents for accounting and replay checks.
    #[must_use]
    pub fn refund_id(&self) -> Hash32 {
        hash_domain_fields(
            b"BDLM_REFUND_INTENT_V1",
            &[
                &self.original_intent_id,
                &self.original_receipt_hash,
                &self.merchant_id,
                &self.refund_recipient,
                &self.refund_amount.to_le_bytes(),
                &self.reason_code.to_le_bytes(),
            ],
        )
    }
}

/// Single-use refund tracker ensuring each settled [`UniversalPaymentReceipt`]
/// can be refunded at most once and never above its delivered amount.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundRegistry {
    #[serde(with = "crate::core::map_keys")]
    refunded_receipts: BTreeMap<Hash32, Hash32>,
}

impl RefundRegistry {
    /// Validate and record `refund` against `original` receipt fail-closed.
    ///
    /// Convenience: prevents duplicate or over-amount refunds against settled receipts.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::ReplayDetected`] if `original.receipt_hash` was
    /// already refunded, or [`PaymentError::InvalidIntent`] if bindings or amount
    /// bounds disagree.
    pub fn record_refund(
        &mut self,
        original: &UniversalPaymentReceipt,
        refund: &RefundIntent,
    ) -> Result<Hash32, PaymentError> {
        original.verify_self_consistent(None)?;
        if refund.original_intent_id != original.intent_id
            || refund.original_receipt_hash != original.receipt_hash
        {
            return Err(PaymentError::InvalidIntent(String::from(
                "refund intent does not match original payment receipt proof",
            )));
        }
        if refund.merchant_id == [0u8; 32] || refund.refund_recipient == [0u8; 32] {
            return Err(PaymentError::InvalidIntent(String::from(
                "refund requires non-zero merchant_id and refund_recipient",
            )));
        }
        if refund.refund_amount == 0 || refund.refund_amount > original.target_amount_delivered {
            return Err(PaymentError::InvalidIntent(format!(
                "refund_amount ({}) must be in 1..={}",
                refund.refund_amount, original.target_amount_delivered
            )));
        }
        if self.refunded_receipts.contains_key(&original.receipt_hash) {
            return Err(PaymentError::ReplayDetected);
        }
        if self.refunded_receipts.len() >= MAX_REFUND_RECORDS {
            return Err(PaymentError::InputLimitExceeded);
        }
        let rid = refund.refund_id();
        self.refunded_receipts.insert(original.receipt_hash, rid);
        Ok(rid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every request the encoder writes decodes back to itself: a callback
    /// that would smuggle a second `recipient` into the query, or a byte the
    /// decoder refuses, is refused when the request is encoded.
    #[test]
    fn a_callback_that_breaks_the_query_grammar_is_refused_at_encode() {
        let request = |callback: &str| UniversalPaymentRequestUri {
            version: 1,
            recipient: [0x12; 32],
            target_domain: 1,
            target_asset_id: [0x01; 32],
            target_amount: 25_000_000,
            invoice_digest: [0x34; 32],
            deadline_unix_secs: 1_800_000_000,
            callback_ref: Some(String::from(callback)),
        };
        let honest = request("pos-terminal-01")
            .encode_canonical()
            .expect("encodes");
        assert!(UniversalPaymentRequestUri::decode_canonical(&honest).is_ok());
        let smuggled = format!("x&recipient={}", "ee".repeat(32));
        for bad in [
            smuggled.as_str(),
            "a=b",
            "a?b",
            "a#b",
            "a%26b",
            "a b",
            "terminal-\u{e9}",
        ] {
            assert!(
                request(bad).encode_canonical().is_err(),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn an_intent_with_a_zero_identity_or_past_its_deadline_is_refused() {
        let honest = UniversalPaymentIntent {
            payer_id: [0xA1; 32],
            merchant_id: [0xB2; 32],
            nonce: 1,
            target_domain: 3,
            target_asset_id: [0x01; 32],
            target_amount: 10,
            max_slippage_bps: 100,
            deadline_unix_secs: 2_000,
            invoice_hash: [0xCC; 32],
            rail: PaymentRail::PosTerminal {
                terminal_id: String::from("POS-TERM-0042"),
                merchant_code: String::from("MCC5411"),
                iso_currency_code: String::from("USD"),
            },
        };
        assert_eq!(honest.validate(1_000), Ok(()));
        assert!(matches!(
            honest.validate(2_001),
            Err(PaymentError::Expired {
                deadline: 2_000,
                ..
            })
        ));
        for zeroed in [
            UniversalPaymentIntent {
                payer_id: [0u8; 32],
                ..honest.clone()
            },
            UniversalPaymentIntent {
                merchant_id: [0u8; 32],
                ..honest.clone()
            },
            UniversalPaymentIntent {
                target_asset_id: [0u8; 32],
                ..honest
            },
        ] {
            assert!(matches!(
                zeroed.validate(1_000),
                Err(PaymentError::InvalidIntent(_))
            ));
        }
    }

    #[test]
    fn pos_dollar_payment_settles_atomically_across_three_chains_and_blocks_replay() {
        let usdc_eth = [0x01; 32];
        let bud_asset = [0x02; 32];
        let sol_asset = [0x03; 32];
        let atom_asset = [0x04; 32];

        // Merchant POS terminal requests $100.00 (100_000_000 micro-USDC on Ethereum).
        let intent = UniversalPaymentIntent {
            payer_id: [0xA1; 32],
            merchant_id: [0xB2; 32],
            nonce: 7,
            target_domain: 3, // Ethereum
            target_asset_id: usdc_eth,
            target_amount: 100_000_000,
            max_slippage_bps: 100, // 1%
            deadline_unix_secs: 2_000,
            invoice_hash: [0xCC; 32],
            rail: PaymentRail::PosTerminal {
                terminal_id: String::from("POS-TERM-0042"),
                merchant_code: String::from("MCC5411"),
                iso_currency_code: String::from("USD"),
            },
        };

        // Payer holds NO Ethereum USDC - only BUD on Budlum, SOL on Solana, and ATOM on Cosmos.
        let mut balances = vec![
            DomainTokenBalance {
                domain_id: 1,
                asset_id: bud_asset,
                symbol: String::from("BUD"),
                available_amount: 40_000_000, // $40 worth at 1:1
            },
            DomainTokenBalance {
                domain_id: 4,
                asset_id: sol_asset,
                symbol: String::from("SOL"),
                available_amount: 35_000_000, // $35 worth at 1:1
            },
            DomainTokenBalance {
                domain_id: 5,
                asset_id: atom_asset,
                symbol: String::from("ATOM"),
                available_amount: 50_000_000, // $50 worth at 1:1
            },
        ];

        let quotes = vec![
            LiquidityQuote {
                quote_id: [0x11; 32],
                source_domain: 1,
                source_asset_id: bud_asset,
                target_domain: 3,
                target_asset_id: usdc_eth,
                rate_scaled: RATE_SCALE,
                max_target_liquidity: 100_000_000,
                fee_bps: 20, // 0.20%
                valid_until_unix_secs: 2_500,
            },
            LiquidityQuote {
                quote_id: [0x22; 32],
                source_domain: 4,
                source_asset_id: sol_asset,
                target_domain: 3,
                target_asset_id: usdc_eth,
                rate_scaled: RATE_SCALE,
                max_target_liquidity: 100_000_000,
                fee_bps: 30, // 0.30%
                valid_until_unix_secs: 2_500,
            },
            LiquidityQuote {
                quote_id: [0x33; 32],
                source_domain: 5,
                source_asset_id: atom_asset,
                target_domain: 3,
                target_asset_id: usdc_eth,
                rate_scaled: RATE_SCALE,
                max_target_liquidity: 100_000_000,
                fee_bps: 50, // 0.50%
                valid_until_unix_secs: 2_500,
            },
        ];

        let mut router = UniversalPaymentRouter::new();
        let receipt = router
            .settle_payment(&intent, &mut balances, &quotes, 1_500)
            .unwrap();
        assert_eq!(receipt.target_amount_delivered, 100_000_000);
        assert_eq!(receipt.legs.len(), 3);
        assert_eq!(receipt.pos_auth_code.as_deref().map(str::len), Some(12));
        // Replay is strictly refused.
        assert_eq!(
            router.settle_payment(&intent, &mut balances, &quotes, 1_500),
            Err(PaymentError::ReplayDetected)
        );
    }

    #[test]
    fn rounding_up_blocks_free_micro_payments_and_shortfall_leaves_balances_untouched() {
        let intent = UniversalPaymentIntent {
            payer_id: [0x10; 32],
            merchant_id: [0x20; 32],
            nonce: 1,
            target_domain: 3,
            target_asset_id: [0x99; 32],
            target_amount: 1,
            max_slippage_bps: 50,
            deadline_unix_secs: 1_000,
            invoice_hash: [0x01; 32],
            rail: PaymentRail::OnChain,
        };
        let mut balances = vec![DomainTokenBalance {
            domain_id: 1,
            asset_id: [0x88; 32],
            symbol: String::from("BUD"),
            available_amount: 5,
        }];
        // High exchange rate: 1 source = 1000 target. Ceiling math must still debit >= 1 source.
        let quotes = vec![LiquidityQuote {
            quote_id: [0x55; 32],
            source_domain: 1,
            source_asset_id: [0x88; 32],
            target_domain: 3,
            target_asset_id: [0x99; 32],
            rate_scaled: RATE_SCALE * 1_000,
            max_target_liquidity: 10_000,
            fee_bps: 10,
            valid_until_unix_secs: 1_000,
        }];
        let mut router = UniversalPaymentRouter::new();
        let receipt = router
            .settle_payment(&intent, &mut balances, &quotes, 500)
            .unwrap();
        assert_eq!(receipt.legs[0].source_debited, 1);
        assert_eq!(balances[0].available_amount, 4);

        // Underfunded intent leaves remaining balance strictly untouched.
        let huge = UniversalPaymentIntent {
            nonce: 2,
            target_amount: 999_999_999,
            ..intent
        };
        assert!(matches!(
            router.settle_payment(&huge, &mut balances, &quotes, 500),
            Err(PaymentError::InsufficientMultiDomainLiquidity { .. })
        ));
        assert_eq!(balances[0].available_amount, 4);
    }

    #[test]
    fn cross_domain_liquidation_seizes_multi_chain_collateral_and_blocks_healthy_or_stale() {
        let mut pos = CrossDomainPosition {
            position_id: [0xD0; 32],
            debt_domain: 3, // Ethereum USDC debt: $1_000
            debt_asset_id: [0x01; 32],
            debt_amount: 1_000,
            debt_price_usd_scaled: RATE_SCALE,
            debt_oracle_updated_unix_secs: 1_000,
            collateral: vec![
                CollateralAsset {
                    domain_id: 4, // Solana collateral: $600 at 80% threshold = $480 weighted
                    asset_id: [0x04; 32],
                    amount: 600,
                    price_usd_scaled: RATE_SCALE,
                    oracle_updated_unix_secs: 1_000,
                    liquidation_threshold_bps: 8_000,
                },
                CollateralAsset {
                    domain_id: 6, // Aptos collateral: $500 at 80% threshold = $400 weighted
                    asset_id: [0x06; 32],
                    amount: 500,
                    price_usd_scaled: RATE_SCALE,
                    oracle_updated_unix_secs: 1_000,
                    liquidation_threshold_bps: 8_000,
                },
            ],
        };

        // Stale oracle is rejected.
        assert!(matches!(
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos, 400, 500, 2_000),
            Err(LiquidationError::StaleOracle { .. })
        ));
        // Close factor cap (> 50% of 1_000 = 500) is rejected.
        assert!(matches!(
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos, 501, 500, 1_050),
            Err(LiquidationError::InvalidRepayAmount { max_repay: 500 })
        ));

        // Health factor = (480 + 400) / 1000 = 0.88 (8800 bps < 10000): liquidatable!
        // Repaying 500 with 5% bonus seizes 525 USD from Solana collateral.
        let receipt =
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos, 500, 500, 1_050)
                .unwrap();
        assert_eq!(receipt.health_factor_before_bps, 8_800);
        assert_eq!(receipt.debt_repaid, 500);
        assert_eq!(pos.debt_amount, 500);
        assert_eq!(pos.collateral[0].amount, 75);
        assert_eq!(pos.collateral[1].amount, 500);

        // Now weighted collateral = (75 + 500) * 0.8 = 460 vs debt 500 -> HF = 9200 -> still < 10000.
        // Raise price so position becomes healthy and verify liquidation refuses.
        pos.collateral[1].price_usd_scaled = RATE_SCALE * 2;
        assert!(matches!(
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos, 100, 500, 1_050),
            Err(LiquidationError::PositionHealthy { .. })
        ));
    }

    /// Whole collateral units rarely add up to the exact seize target. That
    /// remainder is rounding while collateral is left, and a shortage when it
    /// is not.
    #[test]
    fn a_rounding_remainder_does_not_block_a_liquidation() {
        let position = |amount: u128, price: u128| CrossDomainPosition {
            position_id: [0xD1; 32],
            debt_domain: 3,
            debt_asset_id: [0x01; 32],
            debt_amount: 1_000_000,
            debt_price_usd_scaled: RATE_SCALE,
            debt_oracle_updated_unix_secs: 1_000,
            collateral: vec![CollateralAsset {
                domain_id: 4,
                asset_id: [0x04; 32],
                amount,
                price_usd_scaled: price,
                oracle_updated_unix_secs: 1_000,
                liquidation_threshold_bps: 8_000,
            }],
        };
        // One unit is worth 7: 200_000 is not a multiple of it.
        let mut pos = position(150_000, 7 * RATE_SCALE);
        let receipt =
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos, 200_000, 0, 1_010)
                .expect("a remainder of 3 in 200_000 is rounding");
        assert_eq!(receipt.seized_legs[0].amount_seized, 28_571);
        assert_eq!(receipt.seized_legs[0].value_usd_scaled, 199_997);
        assert_eq!(pos.debt_amount, 800_000);

        // The same remainder with nothing left to seize is a shortage.
        let mut pos = position(28_571, 7 * RATE_SCALE);
        let before = pos.clone();
        assert_eq!(
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos, 200_000, 0, 1_010),
            Err(LiquidationError::InsufficientCollateral)
        );
        assert_eq!(pos, before);

        // A coarse unit would cost the liquidator more than a rounding.
        let mut pos = position(10, 90_000 * RATE_SCALE);
        assert_eq!(
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos, 200_000, 0, 1_010),
            Err(LiquidationError::InsufficientCollateral)
        );
    }

    #[test]
    fn rejects_duplicate_balances_and_tracks_quote_liquidity_atomically() {
        let usdc = [0x01; 32];
        let bud = [0x02; 32];
        let intent = UniversalPaymentIntent {
            payer_id: [0xA1; 32],
            merchant_id: [0xB2; 32],
            nonce: 99,
            target_domain: 3,
            target_asset_id: usdc,
            target_amount: 100,
            max_slippage_bps: 100,
            deadline_unix_secs: 2_000,
            invoice_hash: [0xEE; 32],
            rail: PaymentRail::OnChain,
        };
        let mut dup_balances = vec![
            DomainTokenBalance {
                domain_id: 1,
                asset_id: bud,
                symbol: String::from("BUD"),
                available_amount: 60,
            },
            DomainTokenBalance {
                domain_id: 1,
                asset_id: bud,
                symbol: String::from("BUD"),
                available_amount: 60,
            },
        ];
        let quotes = vec![LiquidityQuote {
            quote_id: [0x44; 32],
            source_domain: 1,
            source_asset_id: bud,
            target_domain: 3,
            target_asset_id: usdc,
            rate_scaled: RATE_SCALE,
            max_target_liquidity: 80,
            fee_bps: 0,
            valid_until_unix_secs: 2_500,
        }];
        let mut router = UniversalPaymentRouter::new();
        assert!(matches!(
            router.settle_payment(&intent, &mut dup_balances, &quotes, 1_500),
            Err(PaymentError::InvalidIntent(_))
        ));
        assert_eq!(dup_balances[0].available_amount, 60);
        assert_eq!(dup_balances[1].available_amount, 60);

        // Duplicate quote_id is also rejected cleanly.
        let mut single_bal = vec![DomainTokenBalance {
            domain_id: 1,
            asset_id: bud,
            symbol: String::from("BUD"),
            available_amount: 200,
        }];
        let dup_quotes = vec![quotes[0].clone(), quotes[0].clone()];
        assert!(matches!(
            router.settle_payment(&intent, &mut single_bal, &dup_quotes, 1_500),
            Err(PaymentError::InvalidIntent(_))
        ));
        assert_eq!(single_bal[0].available_amount, 200);
    }

    #[test]
    fn liquidation_refuses_zero_value_dust_repay_without_over_seizing() {
        let mut pos = CrossDomainPosition {
            position_id: [0xD1; 32],
            debt_domain: 3,
            debt_asset_id: [0x01; 32],
            debt_amount: 100_000,
            // Sub-1 USD per base unit so 1 base unit of debt has 0 whole USD value.
            debt_price_usd_scaled: RATE_SCALE / 10,
            debt_oracle_updated_unix_secs: 1_000,
            collateral: vec![CollateralAsset {
                domain_id: 4,
                asset_id: [0x04; 32],
                amount: 10_000,
                price_usd_scaled: RATE_SCALE / 2,
                oracle_updated_unix_secs: 1_000,
                liquidation_threshold_bps: 8_000,
            }],
        };

        // 1 wei of debt floors to 0 USD -> must be rejected rather than rounding up to 1 USD.
        assert!(matches!(
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos, 1, 500, 1_050),
            Err(LiquidationError::InvalidRepayAmount { .. })
        ));
        assert_eq!(pos.debt_amount, 100_000);
        assert_eq!(pos.collateral[0].amount, 10_000);
    }

    #[test]
    fn routing_is_order_independent_and_splits_single_balance_across_quotes() {
        let usdc = [0x01; 32];
        let bud = [0x02; 32];
        let sol = [0x03; 32];
        let intent = UniversalPaymentIntent {
            payer_id: [0xA1; 32],
            merchant_id: [0xB2; 32],
            nonce: 42,
            target_domain: 3,
            target_asset_id: usdc,
            target_amount: 100,
            max_slippage_bps: 100,
            deadline_unix_secs: 2_000,
            invoice_hash: [0x77; 32],
            rail: PaymentRail::OnChain,
        };

        // Reversing balance order must pick the exact same lower-fee route first.
        let bal_ab = vec![
            DomainTokenBalance {
                domain_id: 1,
                asset_id: bud,
                symbol: String::from("BUD"),
                available_amount: 100,
            },
            DomainTokenBalance {
                domain_id: 4,
                asset_id: sol,
                symbol: String::from("SOL"),
                available_amount: 100,
            },
        ];
        let mut bal_ba = bal_ab.clone();
        bal_ba.reverse();
        let quotes = vec![
            LiquidityQuote {
                quote_id: [0x10; 32],
                source_domain: 1,
                source_asset_id: bud,
                target_domain: 3,
                target_asset_id: usdc,
                rate_scaled: RATE_SCALE,
                max_target_liquidity: 60,
                fee_bps: 0,
                valid_until_unix_secs: 2_500,
            },
            LiquidityQuote {
                quote_id: [0x11; 32],
                source_domain: 1,
                source_asset_id: bud,
                target_domain: 3,
                target_asset_id: usdc,
                rate_scaled: RATE_SCALE,
                max_target_liquidity: 50,
                fee_bps: 0,
                valid_until_unix_secs: 2_500,
            },
            LiquidityQuote {
                quote_id: [0x20; 32],
                source_domain: 4,
                source_asset_id: sol,
                target_domain: 3,
                target_asset_id: usdc,
                rate_scaled: RATE_SCALE,
                max_target_liquidity: 100,
                fee_bps: 80,
                valid_until_unix_secs: 2_500,
            },
        ];
        let mut quotes_rev = quotes.clone();
        quotes_rev.reverse();

        let r1 = UniversalPaymentRouter::quote_payment(&intent, &bal_ab, &quotes, 1_500).unwrap();
        let r2 =
            UniversalPaymentRouter::quote_payment(&intent, &bal_ba, &quotes_rev, 1_500).unwrap();
        assert_eq!(r1.receipt_hash, r2.receipt_hash);
        assert_eq!(r1.legs, r2.legs);
        // Both legs draw from the 0-bps BUD balance across Q1 (60) + Q2 (40), avoiding 80-bps SOL.
        assert_eq!(r1.legs.len(), 2);
        assert_eq!(r1.legs[0].target_delivered, 60);
        assert_eq!(r1.legs[1].target_delivered, 40);

        let mut settle_bals = bal_ba;
        let mut router = UniversalPaymentRouter::new();
        router
            .settle_payment(&intent, &mut settle_bals, &quotes_rev, 1_500)
            .unwrap();
        assert_eq!(settle_bals[0].available_amount, 100); // SOL untouched
        assert_eq!(settle_bals[1].available_amount, 0); // BUD cumulatively debited 60 + 40 = 100
    }

    #[test]
    fn liquidation_blocks_duplicate_collateral_and_accounts_actual_truncated_seizure() {
        let wbtc = CollateralAsset {
            domain_id: 2,
            asset_id: [0xB7; 32],
            amount: 2,
            price_usd_scaled: 3_500 * RATE_SCALE,
            oracle_updated_unix_secs: 1_000,
            liquidation_threshold_bps: 7_000,
        };
        let dup_pos = CrossDomainPosition {
            position_id: [0xE1; 32],
            debt_domain: 3,
            debt_asset_id: [0x01; 32],
            debt_amount: 10_000,
            debt_price_usd_scaled: RATE_SCALE,
            debt_oracle_updated_unix_secs: 1_000,
            collateral: vec![wbtc.clone(), wbtc.clone()],
        };
        assert_eq!(
            dup_pos.health_factor_bps(1_010),
            Err(LiquidationError::InvalidOraclePrice)
        );

        // High-unit-price collateral truncates 5_000 USD -> 1 WBTC (3_500 USD); remaining
        // 1_500 USD MUST carry over to USDC collateral rather than vanishing into bad debt.
        let mut pos = CrossDomainPosition {
            position_id: [0xE2; 32],
            debt_domain: 3,
            debt_asset_id: [0x01; 32],
            debt_amount: 10_000,
            debt_price_usd_scaled: RATE_SCALE,
            debt_oracle_updated_unix_secs: 1_000,
            collateral: vec![
                wbtc,
                CollateralAsset {
                    domain_id: 4,
                    asset_id: [0xCC; 32],
                    amount: 2_000,
                    price_usd_scaled: RATE_SCALE,
                    oracle_updated_unix_secs: 1_000,
                    liquidation_threshold_bps: 8_000,
                },
            ],
        };
        let receipt =
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos, 5_000, 0, 1_010)
                .unwrap();
        assert_eq!(receipt.seized_legs.len(), 2);
        assert_eq!(receipt.seized_legs[0].amount_seized, 1);
        assert_eq!(receipt.seized_legs[0].value_usd_scaled, 3_500);
        assert_eq!(receipt.seized_legs[1].amount_seized, 1_500);
        assert_eq!(receipt.seized_legs[1].value_usd_scaled, 1_500);
        assert_eq!(pos.collateral[0].amount, 1);
        assert_eq!(pos.collateral[1].amount, 500);
    }

    #[test]
    fn settle_payment_tracks_quote_liquidity_across_intents_and_liquidation_is_order_invariant() {
        let usdc_eth = [0x01; 32];
        let bud_asset = [0x02; 32];
        let quote = LiquidityQuote {
            quote_id: [0x77; 32],
            source_domain: 1,
            source_asset_id: bud_asset,
            target_domain: 3,
            target_asset_id: usdc_eth,
            rate_scaled: RATE_SCALE,
            fee_bps: 0,
            max_target_liquidity: 100,
            valid_until_unix_secs: 2_000,
        };
        let mut balances = vec![DomainTokenBalance {
            domain_id: 1,
            asset_id: bud_asset,
            symbol: "BUD".into(),
            available_amount: 500,
        }];
        let make_intent = |nonce: u64| UniversalPaymentIntent {
            payer_id: [0xA1; 32],
            merchant_id: [0xB2; 32],
            nonce,
            target_domain: 3,
            target_asset_id: usdc_eth,
            target_amount: 80,
            max_slippage_bps: 50,
            deadline_unix_secs: 2_000,
            invoice_hash: [u8::try_from(nonce).unwrap_or(0); 32],
            rail: PaymentRail::OnChain,
        };
        let mut router = UniversalPaymentRouter::new();
        router
            .settle_payment(
                &make_intent(1),
                &mut balances,
                std::slice::from_ref(&quote),
                1_500,
            )
            .expect("first intent consumes 80/100 quote liquidity");
        let second = router.settle_payment(
            &make_intent(2),
            &mut balances,
            std::slice::from_ref(&quote),
            1_500,
        );
        assert_eq!(
            second,
            Err(PaymentError::InsufficientMultiDomainLiquidity { shortfall: 60 }),
            "quote with 20 remaining liquidity must not settle a second 80-unit intent"
        );
        // Failed second intent must leave balances untouched at 420.
        assert_eq!(balances[0].available_amount, 420);

        // Liquidation seizure order and receipt_hash must be independent of collateral Vec order.
        let c_a = CollateralAsset {
            domain_id: 2,
            asset_id: [0x10; 32],
            amount: 4_000,
            price_usd_scaled: RATE_SCALE,
            oracle_updated_unix_secs: 1_000,
            liquidation_threshold_bps: 8_000,
        };
        let c_b = CollateralAsset {
            domain_id: 5,
            asset_id: [0x20; 32],
            amount: 4_000,
            price_usd_scaled: RATE_SCALE,
            oracle_updated_unix_secs: 1_000,
            liquidation_threshold_bps: 8_000,
        };
        let mut pos_ab = CrossDomainPosition {
            position_id: [0xF1; 32],
            debt_domain: 3,
            debt_asset_id: usdc_eth,
            debt_amount: 10_000,
            debt_price_usd_scaled: RATE_SCALE,
            debt_oracle_updated_unix_secs: 1_000,
            collateral: vec![c_a.clone(), c_b.clone()],
        };
        let mut pos_ba = CrossDomainPosition {
            collateral: vec![c_b, c_a],
            ..pos_ab.clone()
        };
        let r_ab =
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos_ab, 3_000, 0, 1_010)
                .unwrap();
        let r_ba =
            UniversalLiquidationCoordinator::execute_liquidation(&mut pos_ba, 3_000, 0, 1_010)
                .unwrap();
        assert_eq!(r_ab.receipt_hash, r_ba.receipt_hash);
        assert_eq!(r_ab.seized_legs, r_ba.seized_legs);
    }

    #[test]
    fn settle_payment_enforces_non_tautological_split_tender_conservation() {
        let bud_asset = [0x01; 32];
        let usdc_asset = [0x02; 32];
        let mut balances = vec![
            DomainTokenBalance {
                domain_id: 1,
                asset_id: bud_asset,
                symbol: String::from("BUD"),
                available_amount: 600,
            },
            DomainTokenBalance {
                domain_id: 3,
                asset_id: usdc_asset,
                symbol: String::from("USDC"),
                available_amount: 1_000,
            },
        ];
        let quotes = vec![LiquidityQuote {
            quote_id: [0x91; 32],
            source_domain: 3,
            source_asset_id: usdc_asset,
            target_domain: 1,
            target_asset_id: bud_asset,
            rate_scaled: RATE_SCALE,
            fee_bps: 100, // 1%
            max_target_liquidity: 1_000,
            valid_until_unix_secs: 2_000,
        }];
        let intent = UniversalPaymentIntent {
            payer_id: [0xA1; 32],
            merchant_id: [0xB2; 32],
            target_domain: 1,
            target_asset_id: bud_asset,
            target_amount: 1_000,
            max_slippage_bps: 200,
            rail: PaymentRail::OnChain,
            invoice_hash: [0xC3; 32],
            deadline_unix_secs: 2_000,
            nonce: 77,
        };
        let mut router = UniversalPaymentRouter::new();
        let receipt = router
            .settle_payment(&intent, &mut balances, &quotes, 1_500)
            .expect("valid split-tender payment must pass supply conservation");
        assert_eq!(receipt.target_amount_delivered, 1_000);

        // Tampered receipt where leg sum diverges from delivered amount fails closed.
        let mut bad_receipt = receipt.clone();
        bad_receipt.target_amount_delivered = 1_001;
        assert!(verify_split_tender_supply_conservation(&bad_receipt, 1_005, 1_001, 4).is_err());

        // Conservation violation where delivered + fees != source_total_value fails closed.
        assert!(verify_split_tender_supply_conservation(&receipt, 1_005, 1_000, 3).is_err());
    }

    /// The leg checks take the receipt's target as their reference. A receipt
    /// is the planner's output, so it is judged against the signed intent
    /// first: another target domain, asset, amount or intent is refused.
    #[test]
    fn a_receipt_planned_for_another_target_is_refused() {
        let intent = UniversalPaymentIntent {
            payer_id: [0xA1; 32],
            merchant_id: [0xB2; 32],
            target_domain: 1,
            target_asset_id: [0x01; 32],
            target_amount: 400,
            max_slippage_bps: 200,
            rail: PaymentRail::OnChain,
            invoice_hash: [0xC3; 32],
            deadline_unix_secs: 2_000,
            nonce: 78,
        };
        let balances = vec![DomainTokenBalance {
            domain_id: 1,
            asset_id: [0x01; 32],
            symbol: String::from("BUD"),
            available_amount: 400,
        }];
        let honest = UniversalPaymentRouter::quote_payment(&intent, &balances, &[], 1_500)
            .expect("honest receipt");
        assert_eq!(verify_receipt_settles_intent(&honest, &intent), Ok(()));
        let drifted = [
            UniversalPaymentReceipt {
                target_domain: 3,
                ..honest.clone()
            },
            UniversalPaymentReceipt {
                target_asset_id: [0x02; 32],
                ..honest.clone()
            },
            UniversalPaymentReceipt {
                target_amount_delivered: 401,
                ..honest.clone()
            },
            UniversalPaymentReceipt {
                intent_id: [0xEE; 32],
                ..honest.clone()
            },
        ];
        for receipt in &drifted {
            assert!(
                verify_receipt_settles_intent(receipt, &intent).is_err(),
                "a receipt for another target must be refused: {receipt:?}"
            );
        }

        let mut wrong_root = honest.clone();
        wrong_root.legs_merkle_root[0] ^= 0x01;
        wrong_root.receipt_hash = wrong_root.recomputed_receipt_hash();
        assert!(verify_receipt_settles_intent(&wrong_root, &intent).is_err());
        let mut wrong_hash = honest.clone();
        wrong_hash.receipt_hash[0] ^= 0x01;
        assert!(verify_receipt_settles_intent(&wrong_hash, &intent).is_err());

        let pos_intent = UniversalPaymentIntent {
            nonce: 79,
            rail: PaymentRail::PosTerminal {
                terminal_id: String::from("POS-01"),
                merchant_code: String::from("MCC5411"),
                iso_currency_code: String::from("USD"),
            },
            ..intent
        };
        let pos_receipt = UniversalPaymentRouter::quote_payment(&pos_intent, &balances, &[], 1_500)
            .expect("honest POS receipt");
        assert!(pos_receipt.pos_auth_code.is_some());
        let mut missing_auth = pos_receipt;
        missing_auth.pos_auth_code = None;
        assert!(verify_receipt_settles_intent(&missing_auth, &pos_intent).is_err());

        let refund_for = |receipt: &UniversalPaymentReceipt| RefundIntent {
            original_intent_id: receipt.intent_id,
            original_receipt_hash: receipt.receipt_hash,
            merchant_id: [0xB2; 32],
            refund_recipient: [0xA1; 32],
            refund_amount: 400,
            reason_code: 1,
        };
        let mut registry = RefundRegistry::default();
        registry
            .record_refund(&honest, &refund_for(&honest))
            .expect("first refund");
        let mut relabeled = honest.clone();
        relabeled.receipt_hash[0] ^= 0x80;
        assert!(registry
            .record_refund(&relabeled, &refund_for(&relabeled))
            .is_err());
    }

    #[test]
    fn zero_value_and_over_limit_legs_are_refused_even_when_rehashed() {
        let intent = UniversalPaymentIntent {
            payer_id: [0xA1; 32],
            merchant_id: [0xB2; 32],
            target_domain: 1,
            target_asset_id: [0x01; 32],
            target_amount: 400,
            max_slippage_bps: 200,
            rail: PaymentRail::OnChain,
            invoice_hash: [0xC3; 32],
            deadline_unix_secs: 2_000,
            nonce: 80,
        };
        let balances = vec![DomainTokenBalance {
            domain_id: 1,
            asset_id: [0x01; 32],
            symbol: String::from("BUD"),
            available_amount: 400,
        }];
        let honest = UniversalPaymentRouter::quote_payment(&intent, &balances, &[], 1_500)
            .expect("honest receipt");
        let rehash = |receipt: &mut UniversalPaymentReceipt| {
            let hashes: Vec<Hash32> = receipt
                .legs
                .iter()
                .map(SplitTenderLeg::commitment_hash)
                .collect();
            receipt.legs_merkle_root = unification_merkle_root(b"BDLM_PAYMENT_LEGS_V1", &hashes);
            receipt.receipt_hash = derive_payment_receipt_hash(
                &receipt.intent_id,
                receipt.target_domain,
                &receipt.target_asset_id,
                receipt.target_amount_delivered,
                &receipt.legs_merkle_root,
            );
        };

        let mut ghosted = honest.clone();
        ghosted.legs.push(SplitTenderLeg {
            source_domain: 1,
            source_asset_id: [0x01; 32],
            source_symbol: String::from("BUD"),
            source_debited: 0,
            target_delivered: 0,
            fee_bps: 0,
            direct_same_domain: true,
            quote_id: None,
        });
        rehash(&mut ghosted);
        assert!(verify_receipt_settles_intent(&ghosted, &intent).is_err());

        let mut oversized = honest;
        oversized.legs = (0..=MAX_SPLIT_TENDER_LEGS)
            .map(|idx| {
                let amount = if idx == MAX_SPLIT_TENDER_LEGS { 32 } else { 23 };
                SplitTenderLeg {
                    source_domain: 1,
                    source_asset_id: [0x01; 32],
                    source_symbol: String::from("BUD"),
                    source_debited: amount,
                    target_delivered: amount,
                    fee_bps: 0,
                    direct_same_domain: true,
                    quote_id: None,
                }
            })
            .collect();
        rehash(&mut oversized);
        assert!(verify_receipt_settles_intent(&oversized, &intent).is_err());
    }

    #[test]
    fn source_symbol_must_match_the_debited_balance() {
        let balances = vec![DomainTokenBalance {
            domain_id: 1,
            asset_id: [0x01; 32],
            symbol: String::from("BUD"),
            available_amount: 400,
        }];
        let mislabeled = SplitTenderLeg {
            source_domain: 1,
            source_asset_id: [0x01; 32],
            source_symbol: String::from("NOT-BUD"),
            source_debited: 400,
            target_delivered: 400,
            fee_bps: 0,
            direct_same_domain: true,
            quote_id: None,
        };
        assert!(locate_source_balance(&balances, &mislabeled).is_none());
    }

    /// A leg planned without its quote's fee balances under conservation alone,
    /// because conservation reads the fee as debit minus delivery. The per-leg
    /// check re-derives the debit from the quote and refuses it.
    #[test]
    fn a_leg_that_skips_its_quoted_fee_is_refused() {
        let quote = LiquidityQuote {
            quote_id: [0x91; 32],
            source_domain: 3,
            source_asset_id: [0x02; 32],
            target_domain: 1,
            target_asset_id: [0x01; 32],
            rate_scaled: RATE_SCALE,
            fee_bps: 100,
            max_target_liquidity: 1_000,
            valid_until_unix_secs: 2_000,
        };
        let leg = |source_debited: u128| SplitTenderLeg {
            source_domain: 3,
            source_asset_id: [0x02; 32],
            source_symbol: String::from("USDC"),
            source_debited,
            target_delivered: 400,
            fee_bps: 100,
            direct_same_domain: false,
            quote_id: Some(quote.quote_id),
        };

        // 400 delivered at a 1% fee costs 405 of source; the gross value is 405
        // and the fee 5.
        assert_eq!(
            verify_leg_against_target(&leg(405), Some(&quote), 1, [0x01; 32], 100, 1_500),
            Ok(405)
        );

        // The same leg planned with no fee: 400 for 400.
        let feeless = leg(400);
        let receipt = UniversalPaymentReceipt {
            intent_id: [0xA1; 32],
            target_domain: 1,
            target_asset_id: [0x01; 32],
            target_amount_delivered: 400,
            legs: vec![feeless.clone()],
            legs_merkle_root: [0u8; 32],
            pos_auth_code: None,
            receipt_hash: [0u8; 32],
        };
        assert_eq!(
            verify_split_tender_supply_conservation(&receipt, 400, 400, 0),
            Ok(()),
            "conservation alone accepts the feeless leg"
        );
        assert!(
            verify_leg_against_target(&feeless, Some(&quote), 1, [0x01; 32], 100, 1_500).is_err()
        );

        // The predicate also refuses receipts whose shape cannot be a real
        // settlement: no legs, a zero amount, a direct leg that charges a fee,
        // a quoted leg without a quote, or a delivered total that is not the
        // receipt's.
        let mut empty = receipt.clone();
        empty.legs.clear();
        assert!(verify_split_tender_supply_conservation(&empty, 0, 0, 0).is_err());
        let mut zero_leg = receipt.clone();
        zero_leg.legs[0].source_debited = 0;
        assert!(verify_split_tender_supply_conservation(&zero_leg, 400, 400, 0).is_err());
        let mut unquoted = receipt.clone();
        unquoted.legs[0].quote_id = None;
        assert!(verify_split_tender_supply_conservation(&unquoted, 400, 400, 0).is_err());
        let mut zero_quote = receipt.clone();
        zero_quote.legs[0].quote_id = Some([0u8; 32]);
        assert!(verify_split_tender_supply_conservation(&zero_quote, 400, 400, 0).is_err());
        let mut direct_with_fee = receipt.clone();
        direct_with_fee.legs[0].direct_same_domain = true;
        direct_with_fee.legs[0].quote_id = None;
        direct_with_fee.legs[0].fee_bps = 10;
        assert!(verify_split_tender_supply_conservation(&direct_with_fee, 400, 400, 0).is_err());
        assert!(verify_split_tender_supply_conservation(&receipt, 401, 401, 0).is_err());

        // A fee, source identity, or target identity that differs from the
        // quote is refused as well.
        let mut wrong_fee = leg(405);
        wrong_fee.fee_bps = 0;
        assert!(
            verify_leg_against_target(&wrong_fee, Some(&quote), 1, [0x01; 32], 100, 1_500).is_err()
        );
        let mut wrong_asset = leg(405);
        wrong_asset.source_asset_id = [0x03; 32];
        assert!(
            verify_leg_against_target(&wrong_asset, Some(&quote), 1, [0x01; 32], 100, 1_500)
                .is_err()
        );
        let mut wrong_target_quote = quote.clone();
        wrong_target_quote.target_asset_id = [0x09; 32];
        assert!(verify_leg_against_target(
            &leg(405),
            Some(&wrong_target_quote),
            1,
            [0x01; 32],
            100,
            1_500,
        )
        .is_err());

        // Consent belongs to the intent and current block time, not to the
        // planner. A verifier must refuse a quote that was valid while planning
        // but expired before settlement, or whose fee exceeds user slippage.
        let mut expired_quote = quote.clone();
        expired_quote.valid_until_unix_secs = 1_499;
        assert!(verify_leg_against_target(
            &leg(405),
            Some(&expired_quote),
            1,
            [0x01; 32],
            100,
            1_500,
        )
        .is_err());
        let mut boundary_quote = quote.clone();
        boundary_quote.valid_until_unix_secs = 1_500;
        assert_eq!(
            verify_leg_against_target(&leg(405), Some(&boundary_quote), 1, [0x01; 32], 100, 1_500,),
            Ok(405)
        );
        let mut over_slippage_quote = quote.clone();
        over_slippage_quote.fee_bps = 101;
        let mut over_slippage_leg = leg(405);
        over_slippage_leg.fee_bps = 101;
        assert!(verify_leg_against_target(
            &over_slippage_leg,
            Some(&over_slippage_quote),
            1,
            [0x01; 32],
            100,
            1_500,
        )
        .is_err());

        let amount_mismatch = SplitTenderLeg {
            direct_same_domain: true,
            quote_id: None,
            fee_bps: 0,
            ..leg(405)
        };
        assert!(
            verify_leg_against_target(&amount_mismatch, None, 1, [0x01; 32], 100, 1_500).is_err()
        );
        let wrong_target_direct = SplitTenderLeg {
            source_debited: 400,
            ..amount_mismatch
        };
        assert!(
            verify_leg_against_target(&wrong_target_direct, None, 1, [0x01; 32], 100, 1_500)
                .is_err()
        );
        let honest_direct = SplitTenderLeg {
            source_domain: 1,
            source_asset_id: [0x01; 32],
            source_symbol: String::from("BUD"),
            ..wrong_target_direct
        };
        assert_eq!(
            verify_leg_against_target(&honest_direct, None, 1, [0x01; 32], 100, 1_500),
            Ok(400)
        );
    }

    #[test]
    fn split_tender_leg_commitment_distinguishes_none_quote_id_from_all_zero_quote_id() {
        let base = SplitTenderLeg {
            source_domain: 1,
            source_asset_id: [0x01; 32],
            source_symbol: String::from("BUD"),
            source_debited: 500,
            target_delivered: 500,
            fee_bps: 10,
            direct_same_domain: false,
            quote_id: None,
        };
        let zero_some = SplitTenderLeg {
            quote_id: Some([0u8; 32]),
            ..base.clone()
        };
        let nonzero_some = SplitTenderLeg {
            quote_id: Some([0x11; 32]),
            ..base.clone()
        };
        assert_ne!(base.commitment_hash(), zero_some.commitment_hash());
        assert_ne!(zero_some.commitment_hash(), nonzero_some.commitment_hash());
    }
}
