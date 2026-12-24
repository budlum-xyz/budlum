# Validator roles: what a node signs up for

A Budlum validator has one duty, a storage duty that comes with the Full
class, and one optional role. The registry (`src/registry/permissionless.rs`)
models each bonded role as a separate `RoleId` with its own stake, so a node
opts in per role and is slashed per role.

## 1. Consensus: the duty

`roles::VALIDATOR` (RoleId 1). Producing and voting on blocks. This is what
"being a validator" means; the other two do not substitute for it.

## 2. B.U.D. storage: part of the Full class

There is no separate storage role. B.U.D. places each object's segments on
the Full validators of the custody directory; a holder acknowledges its share,
and a holder that stays silent past the acknowledgement deadline is marked
lost and its share is renewed on another Full custodian. RoleId 5, the
storage role this replaced, is retired (`roles::RETIRED`): it is refused for
new bonds and never reissued, and a bond recorded under it before the
removal stays withdrawable.

## 3. AI inference layer compute: optional

`roles::AI_OPERATOR` (RoleId 8). Supplying CPU/GPU capacity for AI inference
and submitting results. Same freedom: any account may register, and a validator
is under no obligation to.

## Why they are separate stakes

Failing at inference should not cost a node its consensus stake, and vice
versa. The registry keeps `(account, role)` pairs independent, so:

- equivocating on an inference result touches the AI inference layer bond only;
- consensus faults (double-signing) remain governed by the consensus slashing
  path.

## Choosing freely

Nothing in the protocol ties consensus and compute together. A node can run:

| Configuration | Registered roles |
|---|---|
| consensus only | VALIDATOR |
| consensus + compute | VALIDATOR, AI_OPERATOR |
| compute only | AI_OPERATOR |

Storage follows the validator class, not a role: a Full validator is a B.U.D.
custodian.

The registry never checks role membership against a fixed list, `RoleId` is an
open `u32` newtype precisely so this stays extensible.

## Where the money goes

AI inference layer's costs are settled the same way consensus rewards are: they accrue to
validators. The split between the three duties is **not fixed in this
document**: the ratios currently in the repository stand until governance
revisits them.

## Hardware honesty

AI inference layer compute is not uniform: an operator answers with the machine it owns.
`src/ai_inference/effort.rs` makes that explicit through effort tiers (`0.5x` … `10x`),
and an operator advertises the deepest tier its hardware can serve. If no
registered operator advertises a given tier, requests at that tier are
unservable and fail closed rather than being answered with cheaper work. In
particular, **without hardware capable of `10.0x`, no verifier can run AI inference layer at
that depth**: the request is refused, not downgraded.
