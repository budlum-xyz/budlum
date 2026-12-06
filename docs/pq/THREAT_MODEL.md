# Post-quantum threat model

This is the attacker model of the post-quantum program. It restates sections 1.2 to 1.4 of the
 and ties each assumption to the decision and the claim
(`CLAIMS.md`) that answers it. Nothing here is a claim by itself.

## 1. The attacker

The attacker has eleven capabilities. The design is judged against all of them at once. The
first five are the original model; the locked dual finality design (`LDF_DESIGN.md`) adds six.

| # | Capability | What it sees | Answer |
|---|---|---|---|
| A1 | Runs Shor's algorithm: breaks every discrete-logarithm scheme, BLS12-381 and Ed25519 included. | Every public key and classical signature in the ledger. | No finality or history decision stands on a classical signature: both LDF lanes sign with hash-based signatures. BLS stays as extra assurance and leaves finality at `Isolate`. |
| A2 | Runs Grover's algorithm: square-root speed-up of hash preimage search. | All public data. | Every hash output that binds security is at least 256 bits. Grover readings of the proof system are written next to its parameters. |
| A3 | Records today's ledger, gossip and witness channel, and forges later. | Every byte it can capture. | Signatures are one-time per leaf and their seeds are erased by the ratchet; the deep-lock chain is verified with the keys each deep lock recorded. |
| A4 | Holds A1 without the public knowing. | As A1. | Defence does not wait for an announcement: the canary turns a proven break into a state change in the same block, and no lane depends on a classical curve. |
| A5 | Breaks the lattice family (classically or with a quantum computer). | Public keys and signatures. | Finality carries no lattice signature. ML-DSA-87 is one component of an account policy; the minimum stays met through the hash family. |
| A6 | Uses AI-assisted cryptanalysis: unexpected progress in any family (curves, lattices, less likely hashes). | Public data. | The two lanes rest on two different hash families (SHAKE-256 and SHA-256); a single family's break lowers one lane, it does not open finality. |
| A7 | Attacks the proof system: a soundness gap in the circuit, the verifier or a parameter yields an accepted proof of a false statement. | Proofs, the verifier key, the source. | Proofs never decide at genesis (`Open` mode). `Proven` needs eight conditions and falls back on a proof alarm. Work-lane signatures never enter a proof. |
| A8 | Takes keys or colludes: controls a share of weight in one lane or both, steals hot keys, buys old keys. | Everything its nodes see, the witness channel included. | Conflicting finality needs at least one third slashable double signatures in each lane. Old keys are erased by the ratchet; deep locks bridge on the keys they recorded. |
| A9 | Attacks the network: delays, partitions, targets the known leader. | Traffic timing. | Backup lock ranks, provisional blocks and a catch-up lock keep the chain moving; the absent weight leaks after a bounded number of checkpoints. |
| A10 | Attacks operations and state: a restored backup, a doubled process or fault injection makes one leaf sign twice. | Two signatures under one leaf. | The sign-once store records before release and refuses a store behind the chain; the LMS counter rule and double-use evidence slash the operator. |
| A11 | Attacks governance: captures voting weight. | The proposal and vote stream. | A decision needs two thirds of both lanes; nine hard guardrails cannot be passed by any decision. |

**Visibility rule (prudent assumption).** For the security analysis the openings on the witness
channel are taken as visible to the attacker for the whole retention window. No claim of the form
"secure because the signature stays hidden" is made. Hiding is extra friction only.

## 1a. The goals

| # | Goal |
|---|---|
| G1 | Two conflicting checkpoints are never both final. |
| G2 | An invalid state is never final. |
| G3 | Account authority cannot be forged. |
| G4 | A node that joins later verifies history without trusting any single key or small committee. |
| G5 | Liveness holds while less than one third of the weight is faulty in each lane. |
| G6 | When a cryptographic family falls the system drops to a defined lower mode, it does not collapse. |
| G7 | No security decision depends on one proof system. |

## 2. What "complete" means

Every cryptographic object Budlum produces or verifies meets five conditions.

1. Its security rests on a NIST post-quantum standard (FIPS 203, 204, 205) or on a hash assumption only.
2. A classical component is never accepted alone. It is always required together with a post-quantum component.
3. The security level of every layer is measured and written down (`MEASUREMENTS.md`).
4. The classical cryptography of external networks is marked in the profile, and those networks are isolated
   automatically when a break is proven on chain.
5. Every claim is bound to a test and to a CI run (`CLAIMS.md`, the `pq_claims_are_backed` gate).

## 3. The claim ladder

Only the sentence of the rung that has been reached is used. The sentences are in `CLAIMS.md`.

| Rung | Condition |
|---|---|
| I-0 | is in force. |
| I-1 | Phases 1, 2, 3 and 5 are DONE: every signature rests on NIST post-quantum standards. |
| I-2 | I-1 and phase 6: transport and data sharing use hybrid ML-KEM key exchange. |
| I-3 | I-2 and phases 4, 7, 8, 10 and 11: the signature, key exchange, randomness and proof layers rest on NIST post-quantum standards or on hashes only. |
| I-4 | I-3 and the phase 12 audits are closed. |

Words that are never used: "unbreakable", "quantum-proof", "100% quantum safe", and "quantum-resistant" without a named layer.

## 4. Layers, assumptions and security floors

| Layer | Primitive | Assumption family | Floor |
|---|---|---|---|
| Account authorisation | `AuthPolicy`: a classical key, a live hash key (BPQS-2 or SLH-DSA), ML-DSA-87 and an SLH-DSA-SHAKE-256s root key, combined by an AND rule | hash family required; lattice and classical as extra components | Category 5 |
| Finality, signing lane | BLS12-381 aggregate and BPQS-2 vote openings (SHAKE-256) | hash assumption; the pairing is extra assurance only | Category 5 |
| Finality, work lane | LMS attestations and block locks (SHA-256), delay ladder | hash assumption | Category 5 |
| Deep lock | the LDF certificate kept with its native signatures, bridge rule | hash assumption, two families | Category 5 |
| Transport | TLS 1.3 with X25519MLKEM768 | module lattices and a classical group | Category 3 hybrid |
| Data sharing | HPKE, KEM 0x647a, HKDF-SHA256, ChaCha20-Poly1305 | module lattices and a classical group; symmetric 256 bit | Category 3 hybrid |
| Hashes | SHA-256, SHA3-256, SHAKE-256, Keccak-256 outside the VM | hash assumption | 256 bit output |
| In-VM hash | Poseidon over Goldilocks, width 12, 8 full and 22 partial rounds, capacity 4, output 4 elements | algebraic hash assumption, short lived only | 256 bit output |
| Proofs | BudZero STARK, Keccak-256 Merkle commitments, FRI | hash assumption, no pairing | at least 128 bit provable |

The validator composite block signature (ML-DSA-65 with Ed25519) and the ML-DSA-65 quorum
certificate blob are still on the live path until the LDF lanes replace them (`LDF_DESIGN.md`,
section 18); ML-DSA-65 is listed as retiring in the scheme registry.

An algebraic hash such as Poseidon is never the hash of a long-lived signature or commitment (section 11 of the
). It lives inside the VM, where the proof system needs a hash that is cheap to arithmetise, and its output
binds only within one proof.

## 5. Out of scope and where it stands

- $LUM, DeEd, DeArt, SocialFi, Budlum Go, and the bridge and swap modules are not developed here. They inherit the
  account layer's cryptography.
- Budlum Network (mesh), Budweb and Lubot follow one rule from the first line: to apply.
- TEE attestation is not on the security path. It carries the label "classical vendor signature" in the profile,
  and TEE shortcuts close on a Kiragi (Watch) alarm.
- FN-DSA, ML-DSA-44, SLH-DSA-SHAKE-128s, the first BPQS slot and the sr25519 VRF field are burned scheme ids:
  never registered again, so an old object can never be read under a new scheme.
- No pairing-based SNARK (Groth16, KZG-based PLONK, anything over BN254) is on a verification path. Those names stay
  only as labels for external networks.

## 6. What this model does not claim

- It does not claim a lattice scheme is unbreakable. It says value-bearing keys do not depend on lattices alone.
- It does not claim the proof system's quantum reading equals its classical one. `MEASUREMENTS.md` prints both and the
  quantum value is lower; the Fiat-Shamir loss in the quantum random oracle model is quadratic in the number of oracle
  queries (Chiesa, Manohar, Spooner, eprint 2019/834).
- It does not claim an independent audit before rung I-4.
- The BudZero proof system does not support recursion today. The size gains that depend on it are tracked in the
  recursion plan and no claim depends on them.
- It does not claim the LDF composition is proven. The proof obligations (one-time unforgeability of BPQS-2 under
  the leaf map, binding vote commitments, LMS with the chain counter, conflicting finality needing a third of each
  lane, bounded-time recovery under the leak rule, bounded selection bias, forward security under the ratchet) are
  unwritten and listed as debt in `LDF_DESIGN.md`.
