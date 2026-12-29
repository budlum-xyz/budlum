# Budlum BUDL-2 Security Argument

Status: UPDATED for BUDL-2 (hardened).
Sections 1, 2, 3, 5a, 6a, 7, 8a, 9 and 10 describe the construction the
chain signs with today: the lane row `BUDL2_L5_W8` and the device rows
`BUDL2_L5_DEVICE_W8` (D5) and `BUDL2_L3_DEVICE_W8` (D3, 192-bit). Sections
4 to 6 keep the 2026-09-22 argument of the W=16 research rows; their
lemmas carry over with the bindings of section 2, and section 6 stays as the
record of why the posture is one-time. BUDL-2 is not a standard scheme: the
external audit of `crates/budl` is a mainnet gate, not a testnet one.

Writing rules of this document: every claim is one of PROVEN (follows from
a cited standard reference or a first-principles computation printed in
full), ASSUMED (explicit workload assumption, tagged A1..A4), or OPEN
(deferred, with an owner). Anything else is implementation description,
cross-checked against the code, and every security-relevant behavior has a
pinned test named in section 9.

## 1. Scope

Covers: the BUDL-2 construction exactly as implemented in `crates/budl`:
forward-secure seed chains, one-time Winternitz keys (w = 256 on the
production rows, w = 16 on the reserved research rows) over a Merkle tree,
every hash call bound to the signer parameter and the position, with both
FIPS 202 backends (canonical SHAKE-256 and the SHA3-256 cross-check).

Production rows (`crates/budl/src/params.rs`):

| Row | Use | N | w | LEN1 + LEN2 | Leaves | Signature | Public key |
|---|---|---|---|---|---|---|---|
| `BUDL2_L5_W8` | lane A primary, lane B standby | 32 | 256 | 32 + 2 | 2^20 | 1,748 B | 48 B |
| `BUDL2_L5_DEVICE_W8` (D5) | vault and institutional devices | 32 | 256 | 32 + 2 | 2^10 | 1,428 B | 48 B |
| `BUDL2_L3_DEVICE_W8` (D3) | the default device row | 24 | 256 | 24 + 2 | 2^10 | 884 B | 40 B |

Does not cover: the protocol that consumes the signatures (lanes, account
policy, finality; described in `BUDLUM.md` and bound to tests in
`docs/pq/CLAIMS.md`), and side channels beyond the code-read of section 8.
There is no committee: the earlier cold-committee use (a 3-of-6 anchor
committee) is retired, and nothing in the tree signs as one.

## 2. Construction, as the code does it

Notation: H(dom, parts) = the canonical framing (u16le dom length, dom,
u32le part length, part) digested once per hash call; every construction
step uses one `BudlHash` backend. N is the row's digest width in bytes.
P is the 16-byte public signer parameter, `P = H(SIGNER_PARAM,
root_seed)[0..16]`, or for a work-lane standby a value the chain binds to the
member (`work_key::standby_param`); it is part of the public key
(`P || root`) and the same for every era of one signer. The argument needs P to
differ between signers and needs one P for each root seed, not how P is made. A position `p` is absolute: `era_start + e`.

1. Window, era and leaf: a lane key's leaf at slot s and role r is
   `2 * (s - era_start) + r` (two roles per slot), refused unless it lies in
   the era's `2^T_LOG2` leaves; a device leaf is the policy's next leaf,
   strictly increasing on chain. Neither is read from a counter file on the
   lane side: a lane leaf always comes from the slot.
2. Forward-secure seed chain (`seed_chain.rs`): `link_0 =
   H(SEED_CHAIN_START, root_seed)`, `link_{p+1} = H(SEED_CHAIN_STEP,
   link_p || u64le(p))`, leaf seed `seed_p = H(EPOCH_SEED, link_p ||
   u64le(p))`. A signer captured at p holds no seed below p.
3. Secret chains: `c_i = H(WOTS_CHAIN_SEED, seed_p || u32le(i))[..N]`.
4. Chain step: `step(x, i, j) = H(WOTS_CHAIN_STEP, P, p, x[..N], i, j)[..N]`:
   the signer, the position, the chain and the step all enter.
5. Message binding: `bound = H(MESSAGE_BIND_V2, P, p, r16, msg)`, where r16
   is the 16-byte randomizer carried in the signature, derived by the signer
   as `H(RANDOMIZER, seed_p || u64le(p) || count || msg)[..16]`. Digits: the
   N-byte prefix of `bound` as LEN1 base-w digits, then LEN2 base-w digits
   of the checksum `sum(w - 1 - d_i)`.
6. Verification digest: `vk = H(WOTS_VK_COMPRESS, P, p, chain ends)[..N]`;
   leaf `H(MERKLE_LEAF, P, p, vk)[..N]`; node `H(MERKLE_NODE, P, era_start,
   level, index, left, right)[..N]`.
7. Verify: row equality first, the leaf in the era, the walked chains, then
   the path against the root.

Wire: leaf (4 B) + randomizer (16 B) + LEN x N (chains) + T_LOG2 x N
(path); sizes as in the table of section 1, pinned by
`win256_rows_match_size_table` and `signature_wire_size_matches_the_cost_model`.

## 3. Threat model

- T1: an observer with every signature ever published, across all signers
  and positions, targeting an existential forgery of any signer at any
  position (the multi-target setting of section 5a).
- T2: a signer that wants two messages accepted under one leaf (to sign two
  conflicting lane messages without evidence, or to deny a device
  transaction). Two messages at one leaf are slashable on the lanes
  (`two_messages_one_leaf_is_slashable`); section 5a prices the collision
  route that would avoid the evidence.
- T3: a crash or restore of a signer's state that would make it sign twice
  at one position (section 6a).

Out of scope: theft of a root seed (total loss for any scheme of the
family), and the consensus rules that decide which messages are signed.

## 4. Lemma stack

Each lemma ends with the strongest honest statement it earns.

### Lemma 1 (PRF independence of epoch keys)

Statement: epoch secret material of distinct epochs is independent random
under the assumption H is a PRF when keyed from a uniform 32-byte root
seed (A1: H-dom-deKey behaves as PRF in the random-key-use pattern
H(DOM, key || counter) - a standard hash-function usage at all relevant
digest widths).

Argument: seed_e is H(EPOCH_SEED, link_p || u64le(p)) and the links are
successive applications of H under SEED_CHAIN_STEP with the position as a
counter; under A1 each link is a fresh PRF key and the seeds of distinct
positions are pairwise independent; chain expansion (WOTS_CHAIN_SEED)
inherits it as a further independent application. Forward security adds
one-wayness: a link below p is a preimage of link_p under SEED_CHAIN_STEP.

Test pins: the seed chain domains in the domains table,
`a_step_is_deterministic_and_one_way`, `a_spent_leaf_takes_its_link_with_it`,
KAT row digests are backend-consistent across two independent seeds.

### Lemma 2 (Winternitz core)

Statement: forging a signature segment for a chain position not
"approachable forward" from any revealed position requires a preimage of
H under WOTS_CHAIN_STEP at the row's digest width, i.e. work 2^(8N)
classical / 2^(4N) under a generic quantum model for 1% success via
Grover (A2 baselines in section 5).

Proviso (carried to section 6): the WOTS checksum binds the digit vectors
so that a non-domination forgery path never arises: any forged message
whose digits are all individually approachable is dominated; any message
that is not dominated has at least one chain requiring inversion. The
checksum arithmetic in `digits_of` is the standard Winternitz encoding
(sum of w-1-d_i over message digits, LEN2 base-16 nibbles) and is pinned
by the checksum roundtrip tests; the reduction argument (non-dominating
forgery => inversion) is the Buchmann-line argument, cited: Dods, Smart,
Stam 2005; Huelsing 2013 (W-OTS+).

### Lemma 3 (Merkle binding)

Statement: presenting a path for a vk_e the tree did not commit to
requires a second preimage at MERKLE_LEAF or MERKLE_NODE at the row's
digest width (2^(8N) classical / 2^(4N) Grover), or a collision at
WOTS_VK_COMPRESS/MERKLE_NODE (2^(4N) classical / ~2^(2.67N) quantum via
BHT). The leaf-set size 2^16 does not help the attacker: membership is
proved against the fixed root.

Standard construction; no tailor-made parts. Test pins: auth-path tamper
refusals across both backends and two rows (`tamper_refuses_*`).

### Lemma 4 (epoch binding / replay classes)

Statement: re-placing a signature into a different epoch requires either
(a) changing h so `floor(h/W)` changes - a consensus action, not a
signature-layer one, or (b) forging the mismatch, which is refused
before hash evaluation (`EpochMismatch`: the verifier recomputes the
epoch from h and the member's W; signatures carry the epoch explicitly).

Off-by-one safety is a CODE property here, pinned: window-zero refusal,
flips exactly at multiples of W (`epoch_flips_exactly_at_the_window_boundary`),
moved-to-another-epoch refusal per backend (`epoch_replay_refuses_*`).

## 5. Hash workload budgets (A2, A4)

Classical-quantum summary used below; "work" = calls to the primitive.

- A2 (FIPS-202 rows): SHA3-256 and SHAKE-256(32B read) are taken at their
  standardized budgets: preimage 2^256 classical / 2^128 Grover,
  second-preimage same, collision 2^128 classical / ~2^85 BHT. These are
  the mature end of the tree and not argued in this document.
- A4 (framing injectivity): the packaging (u16/u32 length prefixes) is
  injective on (domain, parts). No algebraic backend exists, so no
  field-element chunking enters the frame.
  Pinned: `frame_matches_the_documented_sketch`, per-backend packaging tests.

L3 truncation: rows with N=24 use the 24-byte prefix of a 32-byte digest
under the same per-step domains. Preimage/second-preimage at the truncated
width: 2^192 classical / 2^96 Grover (Grover over a 192-bit target);
collision degraded to 2^96 classical (~2^64 BHT). The L3 row's security
labels are therefore stated at "classical 192-bit one-way class, 96-bit
collision class" rather than borrowing L5 numbers. The chain-step domain
interaction (truncated prefix of one step feeds the next step) is
collision-irrelevant for the scheme's reduction (which needs
second-preimage, not collision, at CHAIN_STEP); WOTS_VK_COMPRESS and
MERKLE_NODE are where collision enters. This is the deferred-from-M1
truncation argument, now written.

## 5a. Multi-target accounting with the digest binding

The lemmas of section 4 count one target. A chain holds far more: every
signer, every position, every chain and every step of a published
signature is a hash output an attacker may try to invert, and an
unbound hash lets one guess test all of them at once.

Targets on the D3 row, for S signers: `S x 2^10 positions x 26 chains x
255 steps`. With S = 2^32 accounts that is about 2^(32 + 10 + 4.7 + 8.0) =
2^54.7 targets. Without binding, a generic search succeeds after
2^(8N) / 2^54.7 classical calls (2^(192 - 54.7) = 2^137.3 at N = 24) and
2^(4N) / 2^27.4 Grover calls (2^(96 - 27.4) = 2^68.6). That is why the
192-bit row would be indefensible alone.

BUDL-2 binds every hash call to its target (section 2: P, the position,
the chain and the step in every chain step; P and the position in the
compression, the leaf and the message digest; P, the era start, the level
and the index in every node). A query then names exactly one target: the
function an attacker inverts at (P, p, i, j) is a different function from
the one at any other tuple. PROVEN in the random oracle model (the
tweakable-hash argument of SPHINCS+, Bernstein, Huelsing, Koelbl,
Niederhagen, Rijneveld, Schwabe, CCS 2019): with q queries the success
probability over all targets together is at most about q / 2^(8N)
classical and q^2 / 2^(8N) quantum, independent of the number of targets.

The binding fails only where two targets share a tweak: two signers with
the same P. P is 128 bits, so S signers collide with probability about
S^2 / 2^129: 2^-65 at S = 2^32. A collision still needs both signers'
keys at one position and gives no forgery by itself.

Resulting floors (generic attacks, per row, over all targets):

| Row | Inversion, classical | Inversion, quantum | Unbound (S = 2^32), classical / quantum |
|---|---|---|---|
| `BUDL2_L5_W8` (2^20 leaves, 34 chains) | 2^256 | 2^128 | 2^(256 - 57.1) / 2^(128 - 28.6) |
| `BUDL2_L5_DEVICE_W8` | 2^256 | 2^128 | 2^(256 - 55.1) / 2^(128 - 27.6) |
| `BUDL2_L3_DEVICE_W8` | 2^192 | 2^96 | 2^137.3 / 2^68.6 |

The D3 row's 192-bit width is defensible only with the binding, and the
binding is pinned: `chain_step_binds_signer_and_position`,
`message_digest_binds_signer_and_position`,
`leaf_and_node_bind_signer_and_place`.

Signer collisions (T2): a signer that finds two messages with one digest
signs both with one signature and leaves no two-signature evidence. The
digest is keyed by (P, p) and the signer controls r16 and msg, so this is a
collision search at width N: 2^(4N) classical, about 2^(8N/3) quantum
(BHT): 2^128 / 2^85 on the lane row, 2^96 / 2^64 on D3. On D3 it harms
only the signer's own account; the lanes sign at N = 32.

## 6. The few-time relaxation, priced honestly

This is the section the pre-registration did not price, and the reason
this document does not close itself as "complete".

Attack (domination hunt): a T1 observer holds the q <= q_max signatures
of one epoch. For chain i the observer can produce the segment at any
position >= min_j d_i^(j) (walk forward from the least revealed
position); positions below min are inversion-locked. Forgery of a NEW
message succeeds exactly when every one of the LEN digit positions of
H(MESSAGE_BIND_V1, r16 || msg) lies at or above the per-chain minima (the 3
checksum digits included; their dependence on the message digits is a
refinement stated below, not swept).

The candidate message space the observer hunts over is free: he varies
msg bytes (protocol-weight anchor candidates, rejections cost nothing -
a rejected candidate is simply not submitted). First-order arithmetic,
computed exactly, no constants hidden:

- per-digit success: for digits uniform in {0..15}, with m = min of q
  uniform observations, P(d* >= m) averaged over m is 1 - E[m]/16 with
  E[m] = sum_{k>=1} ((16-k)/16)^q. q=1: E[m] = 7.500, per-digit 0.5312;
  q=2: per-digit 0.6973; q=4: E[m] = 2.721, per-digit 0.8299.
- joint over the LEN = 67 dims of the L5 row (51 dims at L3, strictly
  easier for the attacker and stated as such): independence across dims
  of one random message digest, treating checksum dims as uniform
  (stated bound, first-order column; the checksum half of the bound is
  computed EXACTLY in the refinement below):
  q=1: 2^-61.1 per candidate -> hunt ~ 2^61 classical / ~2^31 Grover
  q=2: 2^-34.9
  q=4: 2^-18.0 (approx. one in 2.6 x 10^5 candidates)

### Exact checksum refinement (pinned 2026-09-22)

The checksum digits are not uniform, and the uniform treatment is the
checksum half of the "first-order" label above. The exact checksum side
is computable by full enumeration: T = sum of 64 iid uniform nibbles has
an exact 961-bin distribution (convolution, exact integers), and the
digit ranks are (T mod 16, (T div 16) mod 16, T div 256). The script
`tools/budl_checksum_domination_exact.py` does this with exact rational
arithmetic; the numbers below are its stdout, reproducible with no
randomness and no dependencies.

Exact marginals (one checksum vector from one honest message):

- rank 0 (T mod 16): EXACTLY uniform on {0..15} (sum of iid uniforms
  mod 16 is uniform - the one uniform digit in the row).
- rank 1: strongly right-skewed: P(12..15) = 0.614, P(14,15) = 0.309,
  P(0) = 0.098. Honest rank-1 digits sit HIGH: E = 10.38 vs 7.5 uniform.
- rank 2 (T div 256): mass concentrated on {1, 2}: P(1) = 0.803,
  P(2) = 0.197; P(0) = 2^-32.4, P(3) = 2^-53.3. Honest rank-2 digits
  sit LOW - the one position that is cheaper for the hunter than the
  uniform column said.

E[min over a pool of q honest draws] per rank (uniform column repeated):

    q=1:  rank0 7.500 | rank1 10.38 | rank2 1.197 | uniform 7.500
    q=2:  rank0 4.844 | rank1  7.85 | rank2 1.039 | uniform 4.844
    q=4:  rank0 2.721 | rank1  4.88 | rank2 1.002 | uniform 2.721
    q=8:  rank0 1.319 | rank1  2.12 | rank2 1.000 | uniform 1.319

Exact checksum-side domination term, joint over all three ranks of the
honest digit VECTOR (componentwise min over the q honest draws, then
candidate dominates it); uniform first-order column in parentheses:

    q=1: P = 0.203832  log2 = -2.295   (uniform: 0.1499, -2.737)
    q=2: P = 0.072460  log2 = -3.787   (uniform: 0.3389, -1.560)
    q=4: P = 0.017499  log2 = -5.837   (uniform: 0.5705, -0.808)
    q=8: P = 0.002487  log2 = -8.651   (uniform: -,      -0.491)

Refined per-candidate success (64 message positions kept exact-and-
independent as above; the 3 checksum positions replaced by the exact
joint term):

    q=1: 58.40 + 2.295 = 2^60.7   (first-order said 2^61.1)
    q=2: 33.27 + 3.787 = 2^37.1   (first-order said 2^34.9)
    q=4: 17.23 + 5.837 = 2^23.1   (first-order said 2^18.0;
                                   approx. one in 1.1 x 10^7 candidates)
    q=8: 14.45 + 8.651 = 2^23.1   (pool attack SATURATES: message-digit
                                   minima floor at 0 while rank-1 minima
                                   stay high; more signatures stop
                                   helping the hunter past q ~ 4)

Direction of the correction (read both halves): the refinement moves
q=1 DOWN by 0.44 bit (rank-2 concentration makes chain 67 nearly free
for the hunter) and moves q >= 2 UP by +2.2..+5.1 bits (the rank-1
right-skew dominates the joint once pooling starts: honest checksum
minima stay high across chains 65..66 while message minima collapse).
The remaining un-priced term, exactly one: the checksum digits of the
CANDIDATE are a deterministic function of its 64 message digits, so the
event "candidate tuple inside the hyper-box imposed by the pool minima"
correlates with "its induced checksum dominates the checksum minima"
(and the honest side has the same self-correlation). The enumeration
above prices each side's checksum law exactly but treats the
message-into-checksum coupling first-order; bounding that coupling
tightly is the checksum-correlation refinement the review is still
asked for (question 1 of the review call), now with exact marginals and
the exact self-joint handed over as reference computation instead of an
open question.

Read: the few-time relaxation to q_max = 4 lowers the existential-forgery
resistance of one epoch key from the hash budgets of section 5 to about
2^23 classical for an offline hunter (checksum-exact; first-order had
2^18). The q=1 one-time floor of the same raw dimensions is ~2^61
classical / ~2^31 quantum (~2^60.7 checksum-exact - unchanged to within
half a bit) - above the L3
collision class but far below the NIST level-5 target line this research
line is named after. No choice of w, N, or backend repairs this term:
it is a property of "sign verifier-walkable chain digests
deterministically", visible the moment it is priced, and is precisely
the line item the decision record must now face.

Design responses the literature and this codebase can actually support:

- R-1 (protocol-context pinning): the hunt produces existential forgeries
  of arbitrary byte strings. An anchor that does damage must also pass
  the chain's own structural rules at height h (the attacker must
  influence real protocol content toward a dominated digest; the
  structurally meaningful anchor space per (h, window) is tiny).
  Honest reading: this constraint is real but quantitatively not yet
  priced; leaning on it alone recasts BUDL' security as a property of
  the anchor flow rather than the primitive - inside this document the
  flow is out of scope, so R-1 is recorded as context, not as a fix.
- R-2 (signer-side message randomization) - IMPLEMENTED 2026-09-22, one
  deliberate variant within the response's documented scope: r16 is
  PRF-DERIVED (deterministic per (seed, position, count, msg)) rather
  than entropy-fresh. The anti-adaptive property is identical (the
  attacker cannot evaluate the PRF off-line, so feeding crafted payloads
  cannot steer future digests), the offline hunt on already-revealed
  minima remains open (documented residual), and determinism preserves
  replay/KAT stability with zero new entropy plumbing on the cold
  device. Carried as `sig.randomizer` (wire +16 bytes) and bound under
  MESSAGE_BIND_V1 (the v0 unbound tag is retired; nothing accepts v0
  digests).
- R-3 (one-time posture) - IMPLEMENTED 2026-09-22: Q_MAX = 1. Combined
  with R-2 this is the strongest in-family posture: every epoch key is
  one-time, digest-randomized per mint, existential-hunt floor ~2^61
  classical (~2^60.7 by the exact checksum refinement).
- R-4 (family change toward FORS/hyperstructure): the textbook answer
  to "WOTS under few-time/many-hunt pressure" is the SPHINCS class
  answer (sign verifiably-uncontrolled short strings with WOTS, put the
  hash-few-time core into FORS). This is a design family revision, i.e.
  a research decision, not a patch.

Decision item 7 - DECIDED 2026-09-22 (R-2 + R-3, the interim posture
this document recommended, landed the same day): PRF-derived per-call
randomizer with Q_MAX = 1. What REMAINS deliberately open: the family
question (R-4), handed to bar 3 (the independent review) as named
question 2 - the review's answer supersedes this interim posture. Bar
item 1 is closed at the in-family level pending that review; the
production slot stays fail-closed through every bar, and the few-time
term of section 6 stays quoted whenever this document is quoted.

## 6a. The one-time floor, with the checksum, and state management

The posture is one-time (Q_MAX = 1). With one signature per key the
checksum closes the domination hunt of section 6 exactly, not to a bound:

PROVEN. Let an honest signature reveal digits (d_1..d_LEN1, c_1..c_LEN2),
and let a candidate digest give (d*, c*). Walking forward yields the
candidate only if d*_i >= d_i for every message digit and c*_k >= c_k for
every checksum digit. The checksum is `T = sum(w - 1 - d_i)` written in
LEN2 base-w digits, most significant first; componentwise c* >= c implies
T* >= T. But d* >= d componentwise implies T* <= T. So T* = T, which with
d* >= d forces d* = d: the candidate has the honest digest. Hence an
existential forgery after one signature needs, at some chain, a step
below a revealed position (an inversion at a bound target), a second
preimage of the message digest at width N, or a Merkle second preimage:
every route is priced by section 5a. The first-order "q = 1: 2^61" of
section 6 treated the checksum as independent of the message digits;
with the coupling counted the domination term is zero.

The one-time floor per row is therefore the inversion floor of section 5a:
2^256 / 2^128 on the level-5 rows and 2^192 / 2^96 on D3, over all
targets, at w = 256 exactly as at w = 16 (the checksum argument does not
depend on w; LEN2 = 2 at w = 256 is pinned by the parameter check).

That floor holds only while no position signs twice. State management
follows RFC 10033, the rules this scheme is tied to:

- a lane leaf is a function of the slot and the role, never of a counter
  file (`leaf_is_twice_slot_offset_plus_role`), so a restarted lane signer
  cannot rewind; it waits for the next slot (`restart_waits_for_next_slot`);
- a device signer persists its counter before it releases a signature
  (`counter_persisted_before_signature_release`); a crash between the two
  burns the leaf (`crash_between_persist_and_sign_burns_leaf`); a corrupt
  counter refuses to sign (`corrupt_counter_refuses_to_sign`); at start it
  takes the larger of the local and the on-chain counter
  (`startup_takes_max_of_local_and_chain`);
- a restore never recreates a device key (`restore_cannot_recreate_device_key`):
  the device seed is not derivable from the mnemonic, and a restored wallet
  registers a new device through the root key;
- the chain refuses a device leaf that does not increase
  (`device_leaf_must_increase`) and slashes two lane messages at one leaf
  (`two_messages_one_leaf_is_slashable`).

## 7. Quantum accounting summary

Per mechanism, classical / generic-quantum work, over all targets (5a):

| Mechanism | Level-5 rows | D3 |
|---|---|---|
| Chain-step inversion (bound) | 2^256 / 2^128 | 2^192 / 2^96 |
| Message digest second preimage | 2^256 / 2^128 | 2^192 / 2^96 |
| Merkle leaf or node second preimage | 2^256 / 2^128 | 2^192 / 2^96 |
| Domination after one signature (6a) | none: impossible | none: impossible |
| Signer collision (T2, no forgery) | 2^128 / 2^85 | 2^96 / 2^64 |
| Few-time hunt, q = 4 (retired, section 6) | 2^23 / 2^12 | not applicable |

The level-5 rows meet the NIST category 5 line for forgery; D3 meets the
category 3 line, which is why it is the device row and never a lane row.

## 8. Remaining work owned by other bar items

- bar 3 (independent review): check section 6's arithmetic; the
  checksum side now arrives PARTIALLY pre-answered (exact marginals,
  exact joint domination over the three checksum ranks, pool saturation
  at q ~ 4-8; script-pinned). What is still open is the
  message-into-checksum cross-correlation stated at the end of the
  refinement, plus the family question: settle whether the LANDED
  in-family posture (R-2 + R-3 with the PRF-derived randomizer, decision
  item 7 of 2026-09-22) suffices, now for lanes and devices (there is no
  committee any more), or whether R-4 becomes the recommendation.
- constant-time audit: named in section 1 as out of scope; a sideways
  open item listed here so it is owned by exactly one list. The signing
  path stays as section 1 scopes it.

### Constant-time posture, confined pre-answer (code-read, not measured)

SIGNED-PATH secret flow inventory (each item points at code):

1. Secrets touched at sign time: the seed chain link (PRF input), epoch
   chains (derived), per-call randomizer (PRF-derived, public in the sig).
   Signing branches ONLY on: per_epoch_count vs Q_MAX (public signer
   state; `sign_at_height`), epoch bounds (public height;
   `epoch_of` = one u64 divide on public values), quota refusals.
2. `epoch_secret_chains` (wots.rs): fixed-count loop of LEN fixed-shape
   digests; no secret-dependent control flow, no secret-indexed memory.
3. `sign_chains`/`chain_walk` (wots.rs): walk length per chain = digit
   of H(MESSAGE_BIND_V1, r16 || msg), so the digest is PUBLICLY
   recomputable (msg + public sig.randomizer), so the digit-dependent
   timing profile carries no key signal. The per-chain index `i` is the
   public loop counter.
4. shake256.rs (class keccak): fixed 24-round permutation,
   table-free by construction; absorb boundaries depend on input LENGTH
   (public), never on input bytes.
5. Absent from the whole signing path: secret-indexed table access,
   secret-dependent early exits, secret-dependent allocation sizes.

Claim, confined: the signing path's algorithmic schedule is
data-independent, and its timing variables all derive from publicly
recomputable values (height, count, msg, the carried randomizer). Both
backends are Keccak sponges with a fixed round schedule and no
field arithmetic; this is a code-read, not a formal target-independent
constant-time proof.

## 9. Test map (claim -> pin)

- BUDL-2 bindings (5a): `chain_step_binds_signer_and_position`,
  `message_digest_binds_signer_and_position`,
  `leaf_and_node_bind_signer_and_place`.
- W = 256 rows: `win256_rows_match_size_table`, `win16_rows_still_verify`,
  `kat_vectors_regenerated_for_v1_domains`.
- One-time state (6a): `leaf_is_twice_slot_offset_plus_role`,
  `restart_waits_for_next_slot`, `counter_persisted_before_signature_release`,
  `crash_between_persist_and_sign_burns_leaf`, `corrupt_counter_refuses_to_sign`,
  `startup_takes_max_of_local_and_chain`, `restore_cannot_recreate_device_key`,
  `device_leaf_must_increase`, `two_messages_one_leaf_is_slashable`.

- PRF/chain independence and domains: `domains` table in lib.rs, KAT
  per-backend rows in `kat/budl-kat-v1.txt` verified by
  `kat_file_matches_computation` and frozen by `kat_freeze_digest_is_stable`.
- Framing injectivity (A4): `frame_matches_the_documented_sketch`,
  `packaging_is_length_honest` (both backends via hash-face tests).
- WOTS checksum behavior: `digits_of` unit tests + per-backend tamper
  matrices (`tamper_refuses_*`, 6 cases) + mutated-walk panic safety
  (`budl_wots_reject` fuzz harness, wired into quick and nightly fuzz).
- Epoch semantics: `epoch_flips_exactly_at_the_window_boundary`,
  window-zero refusal, `signature_moved_to_another_epoch_refuses`,
  per-backend `epoch_replay_refuses_*`.
- Quota machinery: `quota_violation_is_epoch_scoped_not_window_scoped`,
  per-backend `quota_refuses_*` (the q_max = [4] constant is the single
  knob the R-3 posture tightens).
- Merkle: path tamper + L3-row path checks in the backend battery;
  node/leaf domains as section 2.
- Backend equivalence: `backends_are_two_distinct_functions`; the
  cross-backend battery runs the same ten cases under each of the two
  backends (`backend_battery!` in `tests_backends.rs`, twenty in all);
  SHAKE-256 FIPS-202 vectors (`nist_empty_message_vector`, `abc_vector`,
  `rate_boundary_vectors`); `shake_is_not_sha3_over_the_same_frame`.

## 10. Appendix: domain tags and parameters

Domain tags (exact bytes, from `lib.rs` `domains`): BUDL2-SEED-CHAIN-START-v1,
BUDL2-SEED-CHAIN-STEP-v1, BUDL2-EPOCH-SEED-v1, BUDL-WOTS-CHAIN-SEED-v0,
BUDL2-SIGNER-PARAM-v1, BUDL-WOTS-CHAIN-STEP-v1, BUDL-WOTS-VK-COMPRESS-v1,
BUDL-MERKLE-LEAF-v1, BUDL-MERKLE-NODE-v1, BUDL-MESSAGE-BIND-v2,
BUDL2-RANDOMIZER-v1. The unbound v0 step, compression, leaf and node tags
and the v1 message binding are retired; nothing accepts their digests.

Production rows: the table of section 1, Q_MAX = 1 on every row. Reserved
W = 16 rows: L5 (N = 32, LEN = 67, 2^16 leaves, 2,676 B) and L3 (N = 24,
LEN = 51, 2,164 B); they still verify (`win16_rows_still_verify`) and a
`ProtocolDecision` may reopen them. Test rows (16 leaves) are refused by
every network genesis.
