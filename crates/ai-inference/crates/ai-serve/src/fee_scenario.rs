//! The published fee schedule, as arithmetic.
//!
//! Fees are quoted in USD, the unit an operator shows a user. Three axes:
//!
//! * **Chain transactions** - a base plus an ad-valorem cut, by class:
//!   transfer `$0.01 + 0.2%`, swap `$0.01 + 0.4%`, bridge `$0.01 + 0.8%`.
//! * **B.U.D. storage** - the `$0.01` upload base plus the ten-year custody
//!   cost on top of it (user decision 2026-08-31: the base is a transaction
//!   fee, custody is priced separately and added). The uploader chooses the
//!   custody duration: ten years is the floor, a hundred is the ceiling, and
//!   every year above ten adds one tenth of the ten-year cost. Nothing is
//!   billed monthly. Uploaded content stays alive for the chosen duration; on
//!   expiry the owner may delete it, and if they do not, it moves to an open
//!   auction and transfers after one month.
//! * **AI inference layer serving** - token-metered like an API: every prompt debits its
//!   tokens at the serving rate from the wallet as it runs, using the rates
//!   [`crate::cost_forecast`] measures. No terabyte is priced here; serving
//!   costs scale with tokens, not with stored bytes.

/// Basis points: 10_000 bp = 100%.
const BPS: f64 = 10_000.0;

/// The class of a chain transaction, which sets its ad-valorem cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxClass {
    /// Plain value transfer.
    Transfer,
    /// An exchange that routes through liquidity.
    Swap,
    /// A cross-chain move.
    Bridge,
}

impl TxClass {
    /// The flat part of the fee, charged even on a zero amount.
    #[must_use]
    pub const fn base_usd(self) -> f64 {
        0.01
    }

    /// The ad-valorem part, in basis points.
    #[must_use]
    pub const fn rate_bps(self) -> u32 {
        match self {
            TxClass::Transfer => 20,
            TxClass::Swap => 40,
            TxClass::Bridge => 80,
        }
    }
}

/// Fee in dollars for a transaction of `amount_usd`: base plus the cut.
#[must_use]
pub fn transaction_fee_usd(class: TxClass, amount_usd: f64) -> f64 {
    // A negative or NaN amount is priced as zero: it must never lower the fee
    // below the base or turn it into a refund. `f64::max` returns the other
    // operand when one side is NaN.
    let amount_usd = amount_usd.max(0.0);
    class.base_usd() + amount_usd * f64::from(class.rate_bps()) / BPS
}

/// The upload transaction's base fee, paid by the uploader on every upload.
/// It is a transaction fee only: the ten-year custody cost is charged
/// on top of it (see [`bud_upload_extra_fee_usd_per_tb`]), never inside it.
pub const BUD_UPLOAD_BASE_USD: f64 = 0.01;

/// B.U.D. keeps uploaded content alive at least this many years: the floor of
/// the duration the uploader picks.
///
/// User decision 2026-08-31 (updated): ten years is the base promise, and
/// its measured cost is charged on top of the `$0.01` upload base (worst
/// measured case $0.0092 per TB at 512 KiB items). The uploader may choose a
/// longer custody, up to [`BUD_MAX_CUSTODY_YEARS`], priced pro rata.
pub const BUD_CUSTODY_YEARS: u32 = 10;

/// The ceiling of the custody duration an uploader may choose, in years.
///
/// User decision 2026-08-31: nobody can buy more than a hundred years of
/// custody in one upload; a request outside `10..=100` is refused, never
/// silently clamped.
pub const BUD_MAX_CUSTODY_YEARS: u32 = 100;

/// Expired but undeleted content transfers by open auction lasting one month.
pub const BUD_EXPIRY_AUCTION_DAYS: u32 = 30;

/// Extra fee per terabyte on upload: the full ten-year custody cost, added
/// on top of the `$0.01` base (user decision 2026-08-31: the base is a
/// transaction fee and no longer absorbs custody; the old "excess above the
/// cent" rule is gone with the decision it belonged to).
#[must_use]
pub fn bud_upload_extra_fee_usd_per_tb(ten_year_storage_cost_usd: f64) -> f64 {
    ten_year_storage_cost_usd.max(0.0)
}

/// Total upload fee per terabyte: the base plus the ten-year custody cost.
#[must_use]
pub fn bud_upload_fee_usd_per_tb(ten_year_storage_cost_usd: f64) -> f64 {
    BUD_UPLOAD_BASE_USD + bud_upload_extra_fee_usd_per_tb(ten_year_storage_cost_usd)
}

/// Price of extending custody from the ten-year floor to `custody_years`,
/// per terabyte, given the measured ten-year custody cost.
///
/// Pro rata: each year above ten adds one tenth of the ten-year cost, so a
/// hundred years costs nine times the ten-year figure on top of it. A
/// duration outside `10..=100` is a refusal ([`None`]), never a clamp: the
/// schedule does not sell what the user did not ask for.
///
/// # Errors
///
/// `None` when `custody_years` is below [`BUD_CUSTODY_YEARS`] or above
/// [`BUD_MAX_CUSTODY_YEARS`].
#[must_use]
pub fn bud_extension_fee_usd_per_tb(
    ten_year_storage_cost_usd: f64,
    custody_years: u32,
) -> Option<f64> {
    if !(BUD_CUSTODY_YEARS..=BUD_MAX_CUSTODY_YEARS).contains(&custody_years) {
        return None;
    }
    let extra_years = f64::from(custody_years - BUD_CUSTODY_YEARS);
    Some(ten_year_storage_cost_usd.max(0.0) * extra_years / f64::from(BUD_CUSTODY_YEARS))
}

/// Where a piece of uploaded content sits in its custody lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyPhase {
    /// Within its custody period, owner holding.
    Live,
    /// The owner deleted it.
    Deleted,
    /// Expired and undeleted: inside the one-month open auction.
    Auctioning,
    /// The auction closed; custody transferred to the winner.
    Transferred,
}

/// The custody phase from three facts: has the owner deleted it, has the
/// custody period elapsed, and has the one-month auction elapsed.
#[must_use]
pub fn custody_phase(owner_deleted: bool, expired: bool, auction_over: bool) -> CustodyPhase {
    match (owner_deleted, expired, auction_over) {
        (true, _, _) => CustodyPhase::Deleted,
        (false, false, _) => CustodyPhase::Live,
        (false, true, false) => CustodyPhase::Auctioning,
        (false, true, true) => CustodyPhase::Transferred,
    }
}

/// Whether an expired item enters the open auction at all.
///
/// User decision 2026-08-31: the auction is for **non-confidential** content
/// only. Confidential (sealed) content is never offered to bidders: an
/// expired sealed item leaves the auction path entirely, so no sealed object
/// or its bytes can change hands through it.
#[must_use]
pub const fn enters_open_auction(confidential: bool, owner_deleted: bool, expired: bool) -> bool {
    !confidential && !owner_deleted && expired
}

/// Start price of the open auction, per terabyte: the ten-year body custody
/// cost (user decision 2026-08-31: the auction starts at the ten-year cost
/// price and proceeds from there). The buyer takes over the body's real
/// long-horizon cost, not a nominal cent.
#[must_use]
pub fn auction_start_usd_per_tb(p: crate::validator_cost::HardwarePricelist) -> f64 {
    crate::validator_cost::ten_year_storage_cost_usd_per_tb(p)
}

/// An AI inference layer wallet, debited token by token as prompts run.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PromptWallet {
    pub balance_usd: f64,
}

impl PromptWallet {
    #[must_use]
    pub const fn new(balance_usd: f64) -> Self {
        Self { balance_usd }
    }

    /// Charge `tokens` at a measured serving rate, in dollars per million
    /// tokens, and debit the wallet. Returns the charged amount, or the
    /// shortfall when the balance cannot cover the prompt. A negative or
    /// non-finite rate, or a balance that is not a non-negative number, is
    /// refused and debits nothing: a charge can never credit the wallet.
    pub fn charge(
        &mut self,
        tokens: u64,
        dollars_per_million_tokens: f64,
    ) -> Result<f64, InsufficientBalance> {
        let fee = tokens as f64 / 1_000_000.0 * dollars_per_million_tokens;
        // Comparisons with NaN are false, so each check must be a positive one.
        let valid = fee.is_finite() && fee >= 0.0 && self.balance_usd >= 0.0;
        if !valid || fee > self.balance_usd {
            return Err(InsufficientBalance {
                needed_usd: fee,
                balance_usd: self.balance_usd,
            });
        }
        self.balance_usd -= fee;
        Ok(fee)
    }
}

/// A prompt that would cost more than the wallet holds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InsufficientBalance {
    pub needed_usd: f64,
    pub balance_usd: f64,
}

#[cfg(test)]
mod fee_scenario_tests {
    use super::*;

    fn approx(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    #[test]
    fn transfer_swap_bridge_are_base_plus_their_cut() {
        // $100 through each class: 0.21 / 0.41 / 0.81.
        assert!(approx(
            transaction_fee_usd(TxClass::Transfer, 100.0),
            0.01 + 100.0 * 0.002
        ));
        assert!(approx(
            transaction_fee_usd(TxClass::Swap, 100.0),
            0.01 + 100.0 * 0.004
        ));
        assert!(approx(
            transaction_fee_usd(TxClass::Bridge, 100.0),
            0.01 + 100.0 * 0.008
        ));
        // The classes are strictly ordered.
        let t = transaction_fee_usd(TxClass::Transfer, 100.0);
        let s = transaction_fee_usd(TxClass::Swap, 100.0);
        let b = transaction_fee_usd(TxClass::Bridge, 100.0);
        assert!(t < s && s < b);
    }

    #[test]
    fn the_base_is_charged_even_on_a_zero_amount() {
        for class in [TxClass::Transfer, TxClass::Swap, TxClass::Bridge] {
            assert!(
                approx(transaction_fee_usd(class, 0.0), 0.01),
                "a zero-amount {class:?} still pays the base"
            );
        }
    }

    #[test]
    fn the_extra_fee_is_the_full_ten_year_cost_on_top_of_the_base() {
        // 2026-08-31 (updated): custody is added to the base, never absorbed
        // by it. The extra is the whole ten-year cost.
        assert!(approx(bud_upload_extra_fee_usd_per_tb(0.005), 0.005));
        assert!(approx(bud_upload_extra_fee_usd_per_tb(0.01), 0.01));
        assert!(approx(bud_upload_extra_fee_usd_per_tb(112.52), 112.52));
        // The total the uploader pays per terabyte is base plus that cost.
        assert!(approx(bud_upload_fee_usd_per_tb(0.0092), 0.01 + 0.0092));
        assert!(approx(bud_upload_fee_usd_per_tb(0.0), BUD_UPLOAD_BASE_USD));
    }

    #[test]
    fn custody_extension_is_pro_rata_and_capped_at_a_hundred_years() {
        let ten_year = 0.0092f64;
        // The floor itself adds nothing.
        assert!(approx(
            bud_extension_fee_usd_per_tb(ten_year, 10).unwrap(),
            0.0
        ));
        // Each year above ten is one tenth of the ten-year cost.
        assert!(approx(
            bud_extension_fee_usd_per_tb(ten_year, 20).unwrap(),
            ten_year
        ));
        assert!(approx(
            bud_extension_fee_usd_per_tb(ten_year, 55).unwrap(),
            ten_year * 4.5
        ));
        // The ceiling is a hundred years: nine times the ten-year cost extra.
        assert!(approx(
            bud_extension_fee_usd_per_tb(ten_year, 100).unwrap(),
            ten_year * 9.0
        ));
        // Outside the schedule: refused, not clamped.
        assert!(bud_extension_fee_usd_per_tb(ten_year, 9).is_none());
        assert!(bud_extension_fee_usd_per_tb(ten_year, 101).is_none());
        assert!(bud_extension_fee_usd_per_tb(ten_year, 0).is_none());
    }

    #[test]
    fn bud_custody_is_ten_years_and_the_auction_one_month() {
        // User decision 2026-08-31 (updated): the ten-year floor, a hundred
        // year ceiling, and the expiry auction runs one month. Custody cost
        // is charged on top of the base, not covered by it.
        assert_eq!(BUD_CUSTODY_YEARS, 10);
        assert_eq!(BUD_MAX_CUSTODY_YEARS, 100);
        assert_eq!(BUD_EXPIRY_AUCTION_DAYS, 30);
    }

    /// The auction rule, measured (user decision 2026-08-31): it starts at
    /// the ten-year body cost, and confidential content never enters it.
    #[test]
    fn the_auction_starts_at_the_ten_year_cost_and_skips_confidential() {
        use crate::validator_cost::{market_pricelist, ten_year_storage_cost_usd_per_tb};
        let p = market_pricelist();
        let start = auction_start_usd_per_tb(p);
        assert!(
            (start - ten_year_storage_cost_usd_per_tb(p)).abs() < 1e-12,
            "the start price is the ten-year body cost"
        );
        assert!(start > 100.0, "start price: {start}");

        // Non-confidential, expired, undeleted -> auction.
        assert!(enters_open_auction(false, false, true));
        // Confidential never enters, whatever the flags.
        assert!(!enters_open_auction(true, false, true));
        // Owner-deleted or still live -> no auction.
        assert!(!enters_open_auction(false, true, true));
        assert!(!enters_open_auction(false, false, false));
    }

    #[test]
    fn custody_phases_follow_deleted_expired_auction() {
        assert_eq!(custody_phase(false, false, false), CustodyPhase::Live);
        assert_eq!(custody_phase(true, false, false), CustodyPhase::Deleted);
        assert_eq!(custody_phase(true, true, true), CustodyPhase::Deleted);
        assert_eq!(custody_phase(false, true, false), CustodyPhase::Auctioning);
        assert_eq!(custody_phase(false, true, true), CustodyPhase::Transferred);
    }

    #[test]
    fn ai_charge_debits_tokens_times_rate() {
        let mut wallet = PromptWallet::new(1.0);
        let fee = wallet.charge(1_000, 38.2).unwrap();
        assert!(approx(fee, 1_000.0 / 1_000_000.0 * 38.2));
        assert!(approx(wallet.balance_usd, 1.0 - fee));
    }

    #[test]
    fn ai_charge_fails_when_the_balance_is_short() {
        let mut wallet = PromptWallet::new(0.001);
        let err = wallet.charge(1_000, 38.2).unwrap_err();
        assert!(err.needed_usd > err.balance_usd);
        assert!(
            approx(wallet.balance_usd, 0.001),
            "a failed charge debits nothing"
        );
    }

    #[test]
    fn ai_charge_refuses_negative_and_nan_rates() {
        for rate in [-38.2, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut wallet = PromptWallet::new(1.0);
            assert!(wallet.charge(1_000, rate).is_err(), "rate {rate}");
            assert!(
                approx(wallet.balance_usd, 1.0),
                "rate {rate} changed the balance"
            );
        }
        let mut broke = PromptWallet::new(-1.0);
        assert!(broke.charge(0, 38.2).is_err());
        let mut nan = PromptWallet::new(f64::NAN);
        assert!(nan.charge(0, 38.2).is_err());
    }

    #[test]
    fn a_negative_or_nan_amount_never_lowers_the_fee_below_the_base() {
        for amount in [-1_000.0, f64::NAN, f64::NEG_INFINITY] {
            let fee = transaction_fee_usd(TxClass::Bridge, amount);
            assert!(approx(fee, 0.01), "amount {amount} gave {fee}");
        }
    }

    #[test]
    fn a_full_user_story_costs_the_published_numbers() {
        // Transfer $100, swap $100, bridge $100.
        let chain = transaction_fee_usd(TxClass::Transfer, 100.0)
            + transaction_fee_usd(TxClass::Swap, 100.0)
            + transaction_fee_usd(TxClass::Bridge, 100.0);
        assert!(approx(chain, 0.21 + 0.41 + 0.81));

        // Upload 1 TB whose ten-year custody cost is $4.50: $4.49 over the
        // the $0.01 base: custody is added on top, in full.
        assert!(approx(bud_upload_extra_fee_usd_per_tb(4.5), 4.5));
        assert!(approx(bud_upload_fee_usd_per_tb(4.5), 4.51));

        // A 2 000-token prompt at the measured $38.2/M serving rate.
        let mut wallet = PromptWallet::new(10.0);
        let prompt = wallet.charge(2_000, 38.2).unwrap();
        assert!(approx(prompt, 0.0764));
        assert!(approx(wallet.balance_usd, 10.0 - 0.0764));
    }
}
