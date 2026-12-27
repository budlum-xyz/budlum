# B.U.D. (Broad Universal Database)

B.U.D. is Budlum's single content storage system. It carries no number: there
is one model, one module (`src/bud/`), one transaction door (`BudTx`) and one
RPC service (`BudRpcService`). This page states the model and the part of it
that is in the tree with a test. It claims nothing that a test does not show.

## Broad Universal Database in ten minutes

```bash
bud wallet create --key-file ./secrets/wallet.json
bud faucet request --url https://faucet.<TESTNET_DOMAIN> --address <address>
K="--key-file ./secrets/wallet.json"

# 1. Store a file. It is sealed on this machine before anything leaves it.
bud storage put $K ./notes.pdf --days 365
#    -> commitment 0x...  (this is the object's name)

# 2. Look at it.
bud storage status $K 0x<commitment>       # who holds it, is it healthy
bud storage text   $K 0x<commitment> --bof --out notes.bud.txt # the object as plain text
bud storage text   $K --import notes.bud.txt --out notes.pdf   # and back

# 3. Share it once with a friend (their key from `bud storage receive-key`).
bud storage grant $K 0x<commitment> --to <receive key> --once

# 4. Publish a post as an NFT. Anyone can read the text under it.
bud storage put $K ./post.txt --public --mint

# 5. Turn the content into the QR video and the video back into the content.
bud storage qr $K 0x<commitment> --out-dir ./qr
bud storage qr $K 0x<commitment> --play ./qr --out ./post.txt

# 6. Delete it. The shares are removed once the deletion is final.
bud storage delete $K 0x<commitment>
```

What the chain knows about a sealed object: its commitment, its padded size,
its owner and its expiry. Its real length, its type and its content stay
sealed: the commitment and the content id are salted per object, so sealing
the same file twice shares no value.

## 1. Model, segmentation and status

### The one model

B.U.D. is the only content storage system. Content becomes an *object*, an
object becomes *segments*, a segment becomes *symbols*, and the symbols are the
custody shares a validator holds and the payloads of the QR frames an optical
transfer carries. A validator never holds a whole object. There is no second
storage system beside this one: the content pipeline in `src/bud/` is the
whole of it.

| Stage | Where | What it produces |
|---|---|---|
| BOF-1 object | `crates/bud-core/src/bof1.rs` | The canonical binary object: header and payload |
| Text form | `crates/bud-core/src/text.rs` | The canonical text of an object, for showing and copying |
| Segmentation | `crates/bud-core/src/segment.rs` | Segment layout, segment digest, object commitment |
| Fountain code | `crates/bud-core/src/fountain.rs` | RFC 6330 source and repair symbols per segment |
| Upload and view | `crates/bud-core/src/pipeline.rs` | `ObjectRecord`, symbols, checked content |
| Chain state | `src/bud/registry.rs` | Objects, references, shares, audits, repairs |
| Transaction door | `src/bud/tx.rs` | `BudTx` |

### Segmentation and the fountain code

- The object bytes are cut into segments of `K_MAX x symbol_size` bytes; the last
 segment is shorter. With the canonical profile P0 (`K_MAX` 4096, symbol 2911
 bytes) one segment is 11 923 456 bytes.
- Every segment is one RFC 6330 source block, coded on its own, so there is no
 per-object source-block ceiling.
- All lengths and offsets are `u64`. Nothing in the layout or the streamer
 truncates at 4 GiB.
- The object ceiling is the genesis parameter `BudLimits::max_object_bytes`
 (16 GiB in the testnet genesis set). `fountain::check_object_ceiling` applies it, and
 `fountain::encode_stream` calls it before the first byte is read.
- The code is systematic: source symbols 0 to `k - 1` are the segment bytes, and
 repair symbols have an ESI at or above `k` and are derived, never stored.
 Symbol identity is the 24-bit ESI; there is no degree counter to saturate.

- A decoder takes only a `VerifiedSymbol` (`crates/bud-core/src/fountain/verify.rs`). The
 type has no constructor outside that module; its functions build one only
 after a check against a commitment the chain holds: a symbol's Merkle path to
 a proven symbol root, or a segment recovered from candidates whose committed
 symbol space codes again to a segment root under the record's segments root.
 A viewer calls `pipeline::verify_object_symbols` on what it collected, and
 `view_public` and `view_sealed` decode only what passed. A volume member is
 checked against its volume's member root (see "Shared volumes").
 The optical path recovers candidate segments and keeps them only when the
 joined object is the record's commitment. Encoding refuses an object whose
 flags and optional fields disagree.

### Text, Single Frame and Embedded Link

An object's text form is a view, never stored, and it carries the object
through any text channel. It is canonical: an object has exactly one text,
and `Object::decode_text` refuses any other, so a single changed character
never parses. The text is `BUD-OBJECT 1`, the header lines (`profile`,
`codec`, `dictionary`, `flags` when set, `base <digest>` for a derivative,
`content`, `payload`), then for each segment one line `segment <i> k=<k>
root=<hex>` followed by its source symbols in order, one URL-safe unpadded
base64 line per symbol, every line the length of a full symbol but the
segment's last, and `end commitment=<hex>`. Nothing a reader can derive is
written: no repair symbols (they are coded from the source), no per-line
indices, no timing. A mebibyte's text is 4/3 of the object plus under a
tenth of a percent (`the_text_of_a_mebibyte_is_a_third_larger_and_no_more`),
and the gateway codes a whole answer with gzip for a client that takes it,
which wins back most of the alphabet's cost in transit.

The text is written and read as a stream, one segment in memory whatever
the object's length. `write_text_stream` reads the object's bytes and
writes exactly the bytes `Object::encode_text` writes, each segment's root
computed as its bytes pass and the commitment last. `read_text_stream`
reads line by line, checks the canonical form without encoding again (the
header lines are the header the first bytes carry, every symbol line is
full but a segment's last, unused base64 bits are zero), holds each segment
to its root and writes its bytes on; it accepts exactly the texts
`Object::decode_text` accepts (a differential test and the fuzz target
`bud_text_stream_decode`). `bud storage text --bof` writes the canonical
text byte for byte, with no line end added, to `--out` or standard output;
`text --import <file|->` rebuilds the object, holds it to the record (or
with `--offline --expect <commitment>` to the commitment given) and opens
the content the way `get` does: sealed under the catalog key, a derivative
against its base, a map against its bases. A text named
`<commitment hex>.bud.txt` beside a played or imported one serves as a base
like a container does. `qr --from-text <file> --out <path>` turns a text
into frames and `qr --play <path> --text-out <file>` frames into the text,
both with no node. `text <map> --explain` prints a map's entries (base,
range, literal bytes); that output is a presentation, not the text.

**Armors.** The canonical text is the one a reader follows by hand. Where
only the length counts, `text --armor` writes the bytes in one of three
alphabets, one line a scene of 2 911 bytes, behind a line that names the
armor and before a last line `end commitment=<hex>`:

| Armor | Characters | A full scene | Where |
|-------|------------|--------------|-------|
| `b94` | 11 for 9 bytes, printable ASCII | 3 558 | bytes are counted |
| `z85` | 5 for 4 bytes, quotes well in source text | 3 639 | code, configuration |
| `b32768` | 1 for 15 bits, one UTF-16 unit each | 1 553 | characters are counted |

A public QR video is written without the object's header, and one that fits a
scene is a single `b94` line: `BQV3:` and the rest of it. It carries no
digest line; the video holds the check of its own content, so a changed
character is found when it plays. `text --import` knows an armor by its first
characters. What a video leans on comes from B.U.D. One spelling is accepted
for each object (`crates/bud-core/src/armor.rs`; `crates/bud-qrv/src/text.rs`
writes the same `b94`).

`bud storage scenes <file>` writes the QR video without storing it and prints
what `bud_storagePlan` answers for it under `scenes`: bytes and scenes of the
content, bytes and QR codes stored, characters of text, bytes that stand in
B.U.D. already, and the fee.

A map's text is the text of its `BUD-OBJECT 1` object: no second format.
A content standing whole in one public base has a text under one kibibyte
(`the_text_of_a_fully_referenced_content_fits_in_one_kibibyte`), and a map
over 1 024 parts of 16 GiB each has one under 64 KiB
(`a_thousand_part_map_text_fits_in_sixty_four_kibibytes`).

**Single Frame** (`crates/bud-core/src/single_frame.rs`). An object of at most 2 861
bytes after its codec is written whole into one version-40 level-L symbol:
`BUD:` and the object in Base45 (RFC 9285), the alphabet of the QR
alphanumeric mode, so the payload grows by about 3 % in the symbol instead
of 33 %. The picture is the symbol and the symbol is the object: an NFT's
image may be the symbol itself or carry it visibly, and reading it back
checks the object against its record.

**Embedded Link** (`crates/bud-core/src/embed.rs`). A picture cannot carry an object's
whole text (a robust mark holds a few hundred bits, and a marked picture is
a new picture), so it carries the location: 128 bits, the first 96 of the
commitment, a 4-bit version and a 28-bit check. Objects are kept in
commitment order, so the prefix is a range of that index:
`BudRegistry::resolve_link` and `bud_storageResolveLink` answer the live
public object a link names, and never a sealed one, which has no preview.
The link travels visibly as the 24-character Base45 text of a corner
symbol. The mark itself is an open, deterministic transform-domain spread
spectrum in fixed-point integers: luminance resampled by area onto a 256
square, the 128 bits spread by their own chip sequences over twelve
low-middle DCT coefficients of each 8 by 8 block, read back by correlation
and refused by the link's check when absent. The marker is informed: it
measures how the picture itself pulls on each bit, gives each bit the
amplitude that brings it to one margin, reads its mark back from the
rounded pixels and strengthens any bit still short. The reader reads the
picture as its own frame first and, failing that, looks for the frame a
little inside or outside the edges (a screenshot cut by hand), about two
hundred and twenty frames at most. The mark goes only into a preview, when
it is shown, and never into stored bytes: `bud storage link <object>
--mark <preview.pgm> --out <marked.pgm>` marks a live public object's
preview, `bud storage link <picture.pgm> --scan` reads a link back and
resolves it. It is open (`MARK_OPEN`): its read rate under re-encoding,
half-size downscaling and screenshots was measured at 100 % on 273
photographs (section 4), above the 99 % it had to reach.

### Tests that state the above

| Test | What it shows |
|---|---|
| `a_forged_symbol_first_in_line_never_becomes_verified` | A forged symbol decoded before the true one is never confirmed, whatever the trial decode gives |
| `view_refuses_tampered_and_missing_symbols` | A flipped symbol makes the object fail verification before any decoder; the true symbols still verify and the forged one is not among them |
| `bud_old_ceilings_are_gone` | 4096 source symbols and 2048 distinct repair ESIs; a repair symbol from ESI 20 000 is not a repeat and still builds the segment |
| `bud_sixteen_gib_object` | A 16 GiB object is admitted by the genesis ceiling, refused one byte above it, and the layout has no `u32` truncation point |
| `bud_fountain_acceptance` | `k + 2` distinct symbols recover the segment under independent and burst loss for `k` in `{100, 1000, 4096}`, at 99.99 % or better |
| `an_over_ceiling_object_is_refused_before_it_is_read` | The ceiling is applied before the reader is touched |
| `fountain_golden_vectors_lock_crate_version` | The pinned `raptorq` version produces the recorded symbols |

`bud_fountain_acceptance` repeats each loss case `BUDLUM_BUD_ACCEPTANCE_TRIALS`
times. The default keeps an ordinary test run short; the nightly figure of
10 000 trials is reached by setting that variable. `BUDLUM_BUD_ACCEPTANCE_TRIALS=10000`.

The night-only cases, listed separately, T3 (64 MiB + 1 byte and
4 GiB + 1 byte under a memory ceiling) and T4 (16 GiB), need a 16 GiB corpus and
a measured peak, so they run against a generated corpus rather than in this
repository's default test run. What a test can state without that corpus is
stated above: the ceiling, the layout and the absence of a `u32` truncation
point are checked, and the peak memory is not claimed.

### Custody: placement, audits, loss and repair

Every number below is a field of `BudParams` (`crates/bud-core/src/params.rs`), read from
the genesis file's `bud` set and changed only by governance. Durations are
written in seconds and turned into epochs by `BudParams::epochs_for` at the
chain's epoch length (150 seconds on the testnet), so the same set means the
same wall-clock time on any epoch length. The `bud-params-from-genesis` gate
refuses a built-in parameter set or a fixed epochs-per-day number on the
consensus paths. Every shipped genesis file (`config/*-genesis.json`) carries the
whole set; a testnet or mainnet genesis without it is refused by
`GenesisConfig::validate_consensus_ceremony`, and the `genesis-schema` gate
types every field of it. Clients read the same limits from
`bud_storagePlan` (`limits`, `min_lifetime_epochs`, `epoch_secs`) and the
upload manager from the registry's parameters, so no client codes within a
set the chain does not run.
A decision on the most holders of a segment reaches the objects registered
after it: shares are drawn again on every read, so each object keeps the
bounds it was registered under
(`a_decision_on_the_holder_bounds_leaves_the_placed_objects_where_they_are`).

- **Placement by rule.** A `RegisterObject` transaction names no holder. The
 placement of a record registered in epoch `e` is drawn at epoch
 `e + seed_lag_epochs` (3) from that epoch's HCLE seed and the custody
 directory snapshot of that epoch, kept by digest. The HCLE seed of an epoch
 hashes the HCLE reveals of two epochs back in block order; no block hash,
 transaction order or echo digest enters it, so a proposer cannot move a
 placement by what its block holds, and the uploader cannot know it when it
 registers. Renewal holders, retirement successors and board members come
 from the same seed. A segment has at least 4 and at most `max_full_holders`
 Full holders (128 on the testnet, at most 1 024). The uploader picks a
 class, which says how many of `n` holders may vanish (`f`), and pays for it;
 it never changes after registration. The segment's `k + 2` symbols go out
 in consecutive ranges: with `a = floor((k + 2) / (n - f))` and `r` the
 remainder, the first `f + r` holders take `a + 1` symbols and the rest `a`,
 so any `n - f` of them still hold `k + 2` symbols and the segment decodes.
 Up to 128 holders `f` is a fraction of them: a third (Kale), a fifth
 (Denge), an eighth (Yalin). Past that `f` is the least number that keeps
 the class's aim: a group that offers a tenth (Kale), a twentieth (Denge) or
 a fortieth (Yalin) of all quota holds more than `f` of a segment's holders
 with probability at most 2^-41, 2^-29 or 2^-25. So redundancy falls as
 holders join. A vote takes `max_full_holders` to 256, 512 or 1 024 only while
 the directory has more than 300, 600 or 1 200 Full validators. The numbers are the constant `CLASS_F`
 (`crates/bud-core/src/class_table.rs`), which `budlum-tools class-table` writes and
 checks in whole-number arithmetic. For `k` = 4096:

 | Full holders `n` | Kale `f`, times | Denge `f`, times | Yalin `f`, times |
 |---:|---:|---:|---:|
 | 4 | 1, 1.334 | 1, 1.334 | 1, 1.334 |
 | 16 | 5, 1.456 | 3, 1.232 | 2, 1.144 |
 | 128 | 42, 1.493 | 25, 1.245 | 16, 1.145 |
 | 256 | 66, 1.355 | 38, 1.177 | 24, 1.106 |
 | 512 | 106, 1.285 | 59, 1.145 | 36, 1.080 |
 | 1 024 | 177, 1.217 | 97, 1.119 | 57, 1.070 |

 Mobile holders (at most 1024) take further shares of a Kale object, up to
 `mobile_extra_ppm` of `k`. One consensus domain holds at most `f` holders of
 a segment. An object registered before `activation.custody_rule_2` keeps
 rule 1: `f = floor((n - 1) / 3)` and every holder takes
 `s = ceil((k + 2) / (n - f))`. The `placement-table` tool
 (`xtask/tools/src/placement_table.rs`) prints both rules' rows and checks
 that `crates/bud-core/src/placement.rs` computes the same. Rule 1's:

 | Full holders `n` | Tolerated `f` | Symbols each `s` (`k` = 4096) | Redundancy |
 |---:|---:|---:|---:|
 | 4 | 1 | 1366 | 1.334 |
 | 7 | 2 | 820 | 1.401 |
 | 10 | 3 | 586 | 1.431 |
 | 16 | 5 | 373 | 1.457 |
 | 128 | 42 | 48 | 1.500 |

- **Acknowledgment.** Each holder confirms its shares with `CustodyAck`,
 or many objects at once with `CustodyAckBatch` (keys strictly ascending, at
 most 1,024; one entry that confirms nothing refuses the whole batch),
 within `ack_deadline_secs` (30 minutes). A first holder that does not is
 lost and renewed; a renewal that is not acknowledged moves to the next
 holder.
- **Audits and loss.** An acknowledged holder is audited with probability
 `full_ppm` or `mobile_ppm` per epoch and answers within its window (Full 2
 hours, Mobile 24 hours) with a `CustodyProofBatch`. A missed window makes
 the holder *suspect*; its shares still count and one valid proof clears it.
 A holder unseen for the loss time (Full 24 hours, Mobile 7 days), counted
 from the audit it did not answer, is *lost*. Audits and reclaim challenges
 come from the challenge seed, which binds the boundary block's entropy, so
 no holder knows its challenge before the epoch opens.
- **Repair.** At the loss each share of the lost holder is renewed at once on a
 new holder with fresh symbols: the uploader committed
 `space_multiplier x k` symbols per segment (`symbols_per_segment`), the first
 placement takes the start of that space and every renewal moves the
 segment's cursor past the symbols it took, so no symbol is handed out twice.
 A repairer among the healthy Full holders rebuilds the share and sends it
 off chain; the chain records only the holder, the range and the epoch. When
 a segment's space runs out it is marked at risk and waits for
 `recommit_segment`, a governance decision that opens a new space after the
 last one.
- **Reclaim.** A lost holder that still keeps its shares answers the reclaim
 challenges of the current challenge seed with `ReclaimShare` before its
 replacement acknowledges. It becomes healthy again and the unacknowledged
 renewals are dropped, their symbols free for the next one. A share has one
 renewal waiting at most, however often its holder releases it.
- **Compact record.** The record is fixed-size: content id, length,
 commitment, profile, codec, `symbols_per_segment` and the root over every
 segment root. Holders receive their segment root with their share and
 prove it against that root. A healthy object keeps a few fixed fields and one
 acknowledgment bit per snapshot holder; only exceptions (suspect or lost
 holders, renewals, cursors, opened spaces) add to it.

- **The duty worker.** A Full node with a duty key does all of the above by
 itself. Once per block it reads its duties from the chain (open audits it
 must answer, reclaim challenges, unacknowledged shares it holds whole in its
 store) and sends at most one duty transaction, signed with the validator's
 account key, free on the duty lane and cut to the lane's share of a block.
 It waits for that transaction to be included, or 20 blocks, before it sends
 the next one. A validator started with `--validator-key-file` signs with
 that key; a wallet key set in the node's configuration is used instead:

 ```toml
 [custody]
 duty_key_file = "./secrets/duty-wallet.json"
 duty_password_file = "./secrets/duty-wallet.password"  # or BUD_WALLET_PASSWORD
 enabled = true
 ```

 A renewal the node is the repairer of at this height (the one the chain
 named, then the next healthy Full holder every 20 blocks) is rebuilt: the
 worker reads `k + 2` live symbols, its own first and then from the other
 holders over `/budlum/bud/symbols/2`, checks each against the object's
 roots, decodes the segment, which must code back to its committed root,
 and pushes the fresh range with its proofs to the new holder over
 `/budlum/bud/custody/2`. A repairer that cannot decode sends nothing and
 counts it in `budlum_bud_repair_undecodable_total`; the duty then moves on.
 Without either key the node logs that it does no custody duty and runs on; its
 shares are then lost and renewed elsewhere. Mainnet refuses a signing key on
 disk, so there the worker does not start and says so. The worker writes
 `budlum_bud_duty_acks_total`, `budlum_bud_duty_proofs_total`,
 `budlum_bud_duty_pending`, `budlum_bud_duty_last_error` and
 `budlum_bud_repair_symbols_pushed_total` to the metrics endpoint.

| Test | What it shows |
|---|---|
| `half_an_hour_offline_loses_nothing` | A Full holder away for 30 minutes answers when it is back; nothing is renewed |
| `a_day_unseen_is_a_loss_and_the_repair_starts` | A missed window only makes the holder suspect; after 25 hours it is lost and every share has a renewal on fresh symbols |
| `a_holder_back_before_its_replacement_acknowledges_reclaims` | Correct reclaim answers restore the holder and drop the renewals; a wrong answer changes nothing |
| `any_f_holders_can_disappear_and_the_object_still_decodes` | With seven Full holders, every pair removed still leaves a decodable object |
| `repairs_take_fresh_symbols_and_a_new_space_once_the_committed_one_runs_out` | Renewals take symbols past the first placement, the exhausted space marks the segment, and the space governance opens serves the next renewal |
| `the_registration_is_small_and_a_healthy_object_costs_the_same_at_any_size` | A 16 GiB registration is under 1 KiB; two healthy objects of different sizes keep the same state |
| `a_lost_share_is_rebuilt_by_the_named_repairer_and_acknowledged` | The named repairer rebuilds each renewal from checked live symbols, the new holder checks them against the chain and its acknowledgement batch is taken |
| `a_repairer_that_cannot_decode_sends_nothing` | Too few or altered symbols rebuild nothing; the renewal stays open |
| `the_repair_duty_moves_to_the_next_holder_after_twenty_blocks` | Twenty blocks without the repair move the duty to the next healthy Full holder, whose plan then holds it |

### The outer code: when a whole segment is lost

A segment lives as long as enough of its own holders stand. `bud storage put
--outer P` adds a second line behind it (`crates/bud-core/src/outer.rs`). The object's
segments go in groups of 64, and every group gets `P` parity segments (1, 2 or
3): any `P` segments of a group come back from the rest. Byte `j` of a parity
segment is a Reed-Solomon parity over GF(2⁸), with Cauchy coefficients, of the
group's bytes `j`; a short last segment counts as padded with zeros there and
nowhere else.

The parity segments are the segments of one more object, registered with
`RegisterOuter`. That object has the class, the owner and the end of the data
object, pays its own placed bytes, and has no life of its own: it is renewed in
the data object's renewal and fee, expires and is deleted with it, and takes no
reference, dependent, replacement or renewal by itself. The data object's
record and key do not change, and no reader looks at the parity.

The parity is read when the healthy holders of a segment can no longer decode
it. The repairer first asks the segment's own holders, lost ones included.
Failing that, it reads the other segments of the group one at a time, holds
each to its commitment, keeps only the running sums (one segment a parity row
in memory), codes what comes out and checks its root against the chain. No
holder is left to show the path to that root, so it is put together from the
paths of the segment's neighbours. When nobody healthy holds the segment, the
holders of the group's first parity segment take turns as its repairer. One
parity segment for 64 adds about 1.6 % to the bytes stored; reading a group of
64 costs the repairer about 763 MB.

The outer code does not stand in for the class: it adds nothing against a
group of holders larger than the class was drawn for, because the parity is
held by the same network.

### Removal and execution status

The legacy storage JSON-RPC methods are removed from the API declaration,
method-class table and server. The `no_legacy_storage` and `no_numbered_bud`
gates lock the removal with empty baselines: the storage system carries no
number and no second implementation. The explorer's retired manifest route answers
HTTP 410 rather than calling a deleted method.

The `BudTx` door reaches `src/bud/` through block execution; the permanent `ContentRef` binds a content id, object commitment and
optional NFT reference. These are static wiring statements, not a claim that
the Rust suite, nightly corpus, proof network or availability targets have run.

## 2. Sealed objects: encryption, unlinkable grants and cryptographic shredding

This document specifies the B.U.D. sealed-object encryption pipeline
(`src/bud/seal.rs`), post-quantum hybrid key packages (`crates/bud-core/src/keys.rs`), <!-- claim:S-I0 -->
unlinkable view grants (`crates/bud-core/src/grants.rs`), and cryptographic erasure
(`src/bud/delete.rs`).

### Order of Operations and Padme Length Bucketing

1. Plaintext is compressed with the A0 lossless pipeline **before** encryption so
   compression ratios do not leak after sealing and remain effective.
2. The inner frame is `varint(len) || varint(codec) || varint(compressed_len) ||
   compressed`, zero-padded to the deterministic Padme bucket length
   (`padme_padded_len`), capping length side-channel leakage to `O(log log L)` bits.
   `bud storage put --no-pad` leaves the frame as long as it is: the header
   carries `Flags::UNPADDED` (`bit4`, only beside `bit0`), the reader takes the
   frame only without a tail, and the network then sees the real length. The
   command says so before it uploads.
3. The BOF-1 header sets `flags |= FLAG_SEALED` (`bit0`) and writes `content_len = 0`
   on chain and on wire so the true plaintext size never appears in public metadata.

### Salt, keys and chunked AEAD

- Every sealed object draws a 32-byte random salt, stored at the head of its
  payload. From `(content_key, salt)` the object derives its AEAD key
  (`BDLM_BUD_SEAL_KEY_V1`), a 19-byte nonce prefix (`BDLM_BUD_SEAL_NONCE_V1`)
  and the key of its sealed content id (`BDLM_BUD_SEAL_ID_V1`). Uniqueness
  comes from the 256 random bits; no process keeps a ledger of past salts or
  keys, and an all-zero salt is refused.
- The padded inner frame is sealed in 64 KiB chunks with `XChaCha20-Poly1305`.
  Chunk `i` uses the nonce `prefix || u32_be(i) || last` and the associated
  data `BDLM_BUD_SEAL_AAD_V1 || content_digest`. A chunk authenticates and
  decrypts without the others (`open_sealed_chunk`), a stream opens chunk by
  chunk, and a dropped or reordered chunk fails its nonce.
- Sealed content id: the keyed digest of the plaintext under the salted id key,
  so the same file sealed twice gets two unrelated ids, two object commitments
  and two segment roots.
- The manifest (`SealedObjectManifest`, version 2) carries the salt and salted
  commitments only: `plaintext_root` is keyed by the content key and salted,
  `key_commitment` and `owner_commitment` are salted. Each field has a
  verifier; `chunk_size` is checked against the 64 KiB chunk length.
- Owner consent (`ConsentProof`) is a full 256-bit binding over the grant,
  the manifest's commitments, its salt, the grantee, the scope, the chain and
  the deadline. Owner-consent signing is currently disabled: sealed-manifest
  creation and consent issuance fail closed until a separately approved profile
  exists; no other signature scheme is substituted.
- `CipherProfile::FieldNative` is a profile restriction: user content and
  archives are always sealed AEAD (`seal_object_with_profile` refuses the
  field-native profile); only a witness that stays inside a proof is sealed
  field-native (`seal_proof_witness`).
- Known-answer vectors for the key schedule and the chunked body are pinned in
  `src/bud/seal.rs` against an independent implementation.

### One grant system: a 112-byte row and its capsule

There is one grant type, `GrantRow` (`crates/bud-core/src/grants.rs`). The chain keeps
exactly 112 bytes per grant and nothing that names the content, the issuer or <!-- claim:S-I0 -->
the grantee:

| Field | Bytes | Meaning |
|---|---:|---|
| `grant_tag` | 32 | `SHA-256("BDLM_BUD_GRANT_V1" ‖ nft_id ‖ grant_nonce)` |
| `revoke_lock` | 32 | `SHA-256("BDLM_BUD_GRANT_REVOKE_V2" ‖ grant_tag ‖ revoke_secret)` |
| `capsule` | 32 | the capsule's B.U.D. object commitment (P0) |
| `expires_at_epoch` | 8 | the epoch the grant stops at |
| `policy` | 4 | `ONCE`, `BOARD`, `SALE`, `TIMELOCK` bits |
| `opens_at_epoch` | 4 | with `TIMELOCK` the epoch the board opens it at; zero for every other |

- The **capsule** is a small B.U.D. object (`Capsule`, magic `BGC1`). In the
  direct modes it is the `(object commitment, content key)` package sealed to
  one X-Wing (`ML-KEM-768 + X25519`, KEM `0x647a`) key, bound to `grant_tag`
  through the HPKE associated data: the grantee's receive key, the key a link
  secret opens (`link_receive_key`; the secret travels after the link's `#`),
  or a group epoch key. In the board modes it carries the mask shares sealed
  to key release board members and the package wrapped under the mask.
- `IssueViewGrant { nft, grant_nonce, row, capsule }` carries the capsule
  bytes. The registry checks that the signer holds the NFT, that the tag binds
  `(nft, grant_nonce)`, that the capsule hashes to `row.capsule` and parses,
  and that it is board escrow exactly when the policy says `BOARD`
  (`check_capsule`). The state keeps the row only; the capsule stays in the
  block and with whoever serves it, so a grant costs 112 bytes of state where
  the earlier design carried a large one-time authorization key and a 1,206-byte
  key package, costing about 3.2 KB.
- `ONCE` and `TIMELOCK` need `BOARD`: only the board can release a capsule
  while its owner is away. Unknown policy bits, an opening epoch without
  `TIMELOCK`, and a time lock that is over at issue or outlives its grant are
  refused; `ConsumeGrant` before the opening epoch is refused too.
- `bud_storageGetGrant` returns a row's status (`active`, `expired`,
  `revoked`), its capsule commitment, policy and expiry. A grantee checks the
  capsule it was handed against the commitment before opening it. Grants are
  issued and revoked only by signed transactions.

### Revocation and Cryptographic Erasure (`SocialDelete`)

- Revoking a grant (`RevokeViewGrant { grant_tag, revoke_secret }`) reveals the
  preimage of the row's lock: hash based and single use. The owner's wallet
  derives the secret from its seed (`derive_grant_revoke_secret`), and the lock
  binds the row's own tag, so one secret never opens another row. The row is
  removed from state at once and holders stop serving its capsule (level R1:
  a grantee who already opened the capsule keeps the key; resealing to a new
  object, R3, is what stops that).
- Burning or socially deleting a sealed NFT (`SocialDelete`) atomically checks
  and shreds every listed live `GrantRow` with its revocation secret,
  decrements the object reference count, and records a tombstone once zero
  references remain.

### Visibility and the Key Release Board

`src/bud/visibility.rs` is the state machine an object and its NFT card move
through: `Sealed` (the owner opens it), `Granted` (grant holders too), `Once`
(one claimant, through the board), `Listed` (a buyer), `Public` (anyone).
Grants, revocations, a one-time claim, a listing and a purchase move a state in
place; `publish` and `reseal` always make a new object, so public content is
never made secret again, only no longer served. Every state but `Public` shows
the neutral sealed card and keeps zero plaintext on chain: only the sealed
capsule and its commitments are stored (`src/bud/seal.rs`).

`src/bud/key_release/` is the board that releases a capsule while its owner is
away (a one-time view, an offline sale, a time lock); direct sharing never
reaches it.

| step | rule |
|---|---|
| membership | `RegisterBoardKey` seats a validator's X-Wing receive key; the executor reads the lane from the validator sets (an eligible staked validator is lane A, a bonded work-lane member lane B) and reads it again at every epoch boundary: a member that left both lanes, or is jailed, loses its seat and registers again when it is back |
| selection | per capsule, 7 members ranked by `H(tag, HCLE epoch seed, grant tag, member)`; each lane holds 3 or 4 seats, so with threshold 5 neither lane alone rebuilds the mask |
| capsule | a fresh 32-byte mask is split with Shamir over GF(2^8) (`key_release/shamir.rs`), each share sealed to its member, and the key package wrapped under `KDF(mask, grant tag)`, for a one-time view under `KDF(mask, grant tag, link secret)`; `IssueViewGrant` refuses a capsule that names other members or another threshold, or lives longer than 90 days |
| claim | `ConsumeGrant` carries an ephemeral receive key and the release fee; a board grant is consumed once, so a `ONCE` row's second claim is refused. The executor stamps the including block's height |
| release | a member answers `bud_boardRelease` through a relay: given the capsule, it opens its share and seals it again to the key in the final claim, then reports with `ReportRelease`; the chain has the row, the member never sees the content |
| time lock | from `opens_at_epoch` on, members release a `TIMELOCK` capsule to whoever asks, with no claim and no fee: the key it holds opens a will that only the heirs' circle has, so nobody can take it before them |
| release | a member opens its share and seals it again to the ephemeral key only once a final checkpoint covers that height (`release_share`); five shares rebuild the mask and the key (`open_released`) |
| fee | escrowed in an account of its own per grant (`escrow_account`), paid in equal parts to the first five members that send `ReportRelease`; after the grant ends the payer takes back the rest. There is no pool |

The board never sees the content or who asked. Its open risk is stated: five
members drawn from both lanes acting together can rebuild a mask before the
condition holds; two lanes, stake, the 90-day bound and the owner's choice are
the mitigations. A second one: the tag and the capsule of a one-time view stand
in the chain, so an account that is neither the owner nor the reader may claim
it first, for the fee. It then holds shares that open nothing, because the
link's secret never reaches the chain, and the owner issues the view again. `bud_storageGetBoard` answers the selection a wallet seals to
and the consumption members release to.

### Polen sales

`src/data_market/sale.rs` holds the two sale flows; `BudRegistry` keeps the
sale book, checks the object, its NFT and any board grant before each step,
and folds the book into its root. Prices and bonds in flight sit in one sale
escrow account (`escrow_account`); the book tracks whose each atom is, and the
executor moves only what a step returns.

| step | online seller (no board) | offline seller (board) |
|---|---|---|
| `ListForSale` | a sealed object whose NFT the seller holds; price, `sale_key_digest(object, key)`, an X-Wing receive key and a bond of at least the price | the same, naming a live `BOARD \| SALE \| ONCE` grant of that NFT with its nonce |
| `BuySale` | the price goes to escrow; the buyer encapsulates a shared secret to the receive key from a seed (`encapsulate_seeded`), and the sale reserves its price from the bond | the price goes to escrow and the buyer alone may `ConsumeGrant` the sold capsule |
| `AnswerSale` | the seller posts `key XOR sale_mask(sale, secret)` within 96 epochs | no answer: the board releases after LDF finality |
| `DisputeSale` | within 576 epochs the buyer reveals the seed: the chain encapsulates again, checks the stored encapsulated key, unmasks the key and checks the digest; a wrong key pays the buyer the price and the reserved bond | none |
| `CloseSale` | after the window the seller is paid; a key never posted refunds the buyer with no slash | five release reports pay the seller; a grant that ends without them refunds the buyer |
| `Delist` | with no sale in flight, the bond returns | the same |

A listing's id covers the seller, the object, the price, the key digest, how
the key is released and the preview; only the bond stays outside. `BuySale`
names the id and nothing else, so a purchase signed for one set of terms is
refused if the seller closes the listing and opens it again on others. The
digest says which key is sold, not what the object holds: a seller can seal
worthless content under a right key, and no dispute covers that. The open
preview is what a buyer judges by.

A listed object cannot be deleted, burned or replaced by its seller, and a
sale locks it until `sale_lock_until` (the answer and dispute windows plus
17,280 epochs, thirty days). The buyer may reseal the content under their own
key and register it as their own object. `bud_storageGetSale` answers a
listing, a sale in flight or an object's listing and lock.

The epoch step closes what nobody signed for: a sale whose window passed
settles as `CloseSale` would, and a listing whose object or board grant ended
is removed with its bond returned. A book more than half full takes only bonds
and prices above a least amount, which grows with every further sixteenth.

## 3. Domain transforms, shared compression context and private deduplication

### Pure-Rust Decodable Domain Transforms (`crates/bud-codec/src/shared_context.rs`)

All decoders run through pure-Rust `ruzstd` (`bud_codec::decode(ZSTD,...)`) with
strict `content_len` bounds and zero `unsafe`.

- **Codec 3 (`encode_small_with_context` / `decode_small_with_context`)**:
 `< 16 KiB` small objects compressed against an immutable `CompressionContext`
 dictionary window. Open on testnet.

The register reserves 15 (time series), 18 (page XOR delta) and 19 (float
exponent split): an id in the `Reserved` state is refused by every decoder
and never selected. The file carries transforms written for them
(`encode_timeseries_delta_xor`, `encode_page_xor_delta`,
`encode_fp32_exponent_split` and their decoders), but no object may name
those ids until the register opens them under the gates the "Codec register"
section below lists.

### Shared `CompressionContext` Lifecycle

- Contexts transition monotonically `Active -> Deprecated -> Retired`.
- `Deprecated` blocks new writes while historical objects continue to decode.
- `Retired` is refused while `ref_count > 0`.


### Shared dictionaries (`crates/bud-core/src/compression_context.rs`)

A shared dictionary is a public object whose content is a trained zstd
dictionary. A small public object of its kind (a post, a JSON record) codes
against it with codec 12 and names it as its base, so the dictionary is a
base like any other: the registry writes the dependency edge, the dictionary
lives at least as long as the objects coded against it, takes at most 65 536
of them and retires through a successor. It is the uploader's object, paid
like any other; there is no pool and no separate fee. Sealed content never
codes against a dictionary: BOF-1 and the registry refuse codec 12 on a
sealed object, and a corpus refuses sealed content.

A class's corpus is the set of public objects its dictionary is trained
from. `ContextManifest` commits to the generation, the class, the sorted
corpus and the trained bytes (tag `BDLM_BUD_CONTEXT_MANIFEST_V2`); the same
corpus trains the same dictionary. When corpus objects burn or join, the
next generation is trained and published as a new object; an object coded
against an older generation keeps that dictionary as its base. A dictionary
is at most 1 MiB. `bud storage dictionary` trains one from files, and
`bud storage put --public --dictionary <object>` codes an upload against a
published one; the derived upload keeps the shorter of the version delta and
the dictionary coding, and stores the file alone when neither is under half
of the standalone object.

BOF-1 flag bit 3 (`HAS_CONTEXT`) stays refused: a dictionary travels as a
base, so there is one dependency path, not two.

### Cross-Owner Convergent Private Deduplication (`ConvergentDedupStore`)

- `convergent_mode = false`: bypasses deduplication completely to prevent
 confirmation attacks on low-entropy secrets.
- `convergent_mode = true`: stores a single convergent ciphertext across owners
 with independent `OwnerKeyWrap` entries; releasing Owner A (`ref_count: 2 -> 1`)
 leaves Owner B's decryption intact until `ref_count == 0`.

### Reference Fabric: bases, retirement and succession

Public content is stored once at three levels (`crates/bud-core/src/reference/`). An
exact copy is found through the public index and deduplicated. A near copy is
stored as a derivative of a base: codec 11 (`VERSION_DELTA`, copy and insert
operations against the base, zstd) or codec 10 (`DERIVATION`, one byte range
of the base), and the record names the base in `reference.base`. A small
object coded against a shared dictionary (codec 12) is a derivative of the
dictionary object in the same way. Everything
else is stored standalone. Every record pays at least the minimum fee.

**Sketch.** A public upload carries a 24-byte sketch of its content (domain
`bud/sketch/v1`): Gear content-defined chunks (average 16 KiB, at least
4 KiB, at most 64 KiB), SHA-256 per chunk, twelve feature maxima under frozen
keys, grouped by four into three 8-byte super-features. Two contents sharing
a super-feature are likely near copies. The sketch is computed while the
content streams, never from a sealed object, and the chain refuses a sealed
record that carries one. The node keeps a local `SketchIndex`, rebuilt from
the records on load, and `bud_storageFindBase` answers the candidates sharing
a super-feature: public, standalone, confirmed, not retiring, not opted out
(`reference.no_base`) and under 65 536 dependents, at most 16. The client takes
a candidate only when the delta is less than half the standalone object
(`delta_pays`); `bud storage put --public` does this on its own.

**Rules.** One level only: a base stands alone, and a derivative carries no
sketch and never opts out. A public derivative may stand on anyone's public
base; a sealed one only on its own owner's sealed base. A base outlives its
derivatives: one paid past its base extends the base, paid with the
derivative's registration.

**Where the storage fee goes.** 95% of it is the object's endowment and 5% the
share of the gateway its registration names; without a gateway the endowment
takes it all. Every epoch unlocks what is left over the epochs left, and the
epoch boundary pays it out of the custody endowment account: each confirmed
holder that kept its audits by the bytes it holds and its presence, the rest to
the Network Security Pool, as is what a deleted object leaves. An amount the
boundary cannot book stays owed (`unpaid_custody_rewards` of
`bud_storageGetCustody`) and is tried again at the next one. Tests:
`endowment_settles_custody_rewards_and_renewal_across_epochs`,
`a_storage_fee_is_all_paid_out_by_the_end_of_the_objects_life`.

**Who stands on an object.** An address stands on a public object when it
holds an NFT bound to it, or owns an object derived from it, and is not the
object's owner. A sealed object and one marked `reference.no_base` have no
one standing on them: an NFT bound by someone else does not stop their
deletion. Binding an NFT to another owner's public object pays a share of the
object's storage, `shared_public_reference_fee_epochs` over its bytes, the
references after the bind and the epochs left, into the object's endowment.

**Handover (`bud.reference.retire_mode = Handover`, the testnet rule).** An
owner who deletes an object others stand on, or burns the last NFT of its own
bound to it, hands the object over instead of deleting it, and pays the
minimum fee into its endowment. The object turns `retiring`: it takes no new
dependent and no new NFT. At `began_at + seed_lag_epochs` the chain draws
the new owner among those standing, `select_successor` over that epoch's
seed, each weighted by the longest remaining lifetime of its dependents (an
NFT holder alone weighs nothing; the draw adds one to every weight). The
former owner's NFTs on the object are unbound, and the one it burned leaves
the NFT registry at that epoch step. If everyone standing left before the
draw, the object is deleted, or stays its owner's while the owner's own
dependents stand on it. Until the draw the owner's NFTs on it do not change
hands. An owner whose object carries only its own
dependents is refused (`HasDependents`); one with nobody on it is deleted at
once. A holder that is not the owner always leaves freely: burning its last
reference unbinds it and never deletes the object. The commitment, the shares
and the holders do not change through a handover; `bud storage delete` and
`bud storage status` say "waiting for the successor draw at epoch N" or
"handed over at epoch E to <owner>". `bud storage put --public` says when the
content deduplicated onto an object someone else owns, and suggests `--mint`:
the uploader stands on it only through an NFT. `bud storage publish` stops
there: it deletes the sealed object only after the holders confirmed a public
copy this wallet owns. An account that registers a record first holds the
commitment; the uploader's own registration then stands under a key scoped to
its account, and the wallet and the gateway's delivery queue send the shares
there. A taken-down object with
dependents is not handed over: it stays `retiring`, is not served by its
content id, resolves only its dependents and is deleted when the last leaves.

**Retirement through rebasing (`Rebase`).** Under `Rebase`, a base whose
dependents are all its owner's classic derivatives and on which no foreign NFT
stands retires as follows; any other base is handed over whatever the mode.
`ReplaceObject`, which the moves use, is closed on testnet.
Burning the last NFT of a base others stand on, or deleting
it, deletes nothing. The base turns `Retiring` (refused as a base, served
only to resolve its dependents) and the NFT `Burning` (it neither moves nor
shows). At the seed epoch the chain draws a successor among the dependents,
`H("bud/successor/v1", seed, base)`, weighted by remaining lifetime plus one,
and draws again if it leaves before its move. The worker for each dependent
is the repair ranking over its Full holders, handed over every 20 blocks.
The successor is replaced by a standalone copy and every other dependent by
a delta on the successor, through `ReplaceObject`, paid from the retiring
base's unspent endowment. The moves carry no deadline: until they finish
the base stays, because data others stand on is never deleted.

**Completion.** `CompleteRetire` deletes the base and only then burns its
NFT, once no dependent stands on it, every move is final behind a later
checkpoint (with both lanes running, the hub checkpoint of the epoch the
last move settled in must be LDF-final), and every NFT the moves carried proves its lineage: the chain
checks against the head the executor computes for the NFT record (never one
the sender writes), its last link is exactly the move (a succession for the
successor's NFTs, a rebind for the rest), the old and new records are proven
against the registry roots kept at each epoch start while retirements are
open, and the zkVM lineage proof is recorded as a public object. A takedown
needs none of this: it completes when its last dependent is gone.
`bud_storageGetRetirement` answers a retirement's state, its successor, its
moves and the worker for a dependent.

The tests that state this: `a_near_copy_is_stored_as_a_delta_under_one_percent_and_views_back`
(a 256 KiB near copy is a delta under 1 % and views back only on its base),
`a_burned_base_retires_through_a_successor_and_completes_on_its_lineage` and
`a_tampered_lineage_does_not_complete_a_retirement` (under `Rebase`),
`an_owner_delete_hands_the_object_to_a_standing_nft_holder`,
`a_base_with_a_foreign_dependent_is_handed_over_not_deleted`,
`the_successor_is_drawn_from_the_seed_and_weighted_by_lifetime`,
`a_handover_burns_the_deleters_nft_at_the_draw`,
`binding_to_another_owners_public_object_pays_its_share`,
`an_object_with_only_own_dependents_refuses_deletion`,
`a_non_owner_unbinds_its_last_reference_without_deleting_the_object`,
`a_no_base_object_is_deleted_at_once_whatever_is_bound_to_it`,
`a_taken_down_base_serves_only_its_dependents_until_they_leave`,
`object_replacement_is_closed_on_testnet`,
`deleted_content_uploads_again_and_is_offered_as_a_base_again`,
`sealed_content_is_never_offered_as_a_base`,
`a_base_that_refuses_dependents_or_is_full_is_not_offered` and
`a_retirement_past_its_deadline_stays_and_its_worker_hands_over`.

### Reference maps

A reference map is an object whose payload copies byte ranges of other
objects, its bases, and codes what none of them holds as literals (codec 28
in the public class; a sealed map is codec 0 and its plaintext is the same
map). Its record carries the map field: the root of its bases
(`BDLM_BUD_MAP_BASES_V1` over their count and keys) and their count. It is
registered with `RegisterMap { record, bases, parts, lifetime_epochs,
gateway }`, where `bases` are 1 to 1 024 keys, strictly ascending and bound by
the record's root, and `parts` names, as places in `bases`, the signer's own
bases that belong to this map alone.

Every rule is checked before anything changes, so a refused map changes no
base: each base exists, is not retiring and has no pending replacement; it
shares the map's visibility (a sealed map stands only on its owner's own
sealed bases); it is never a derivative; a foreign base is live (custody
confirmed), accepts dependents, has room under the dependents limit and is
never itself a map; a map base already outlives the new map; maps stand at
most three deep. A map pays its own storage, the extension of every base
that is not a map to its end and, when public, the reference share: the bytes
it borrows from others (its content less its object and its own bases) priced
as storage at one and a half times their size for its lifetime, at
`fees.reference_share_ppm`, split evenly over the foreign bases' endowments.
`bud_storageGetObject` answers a map's `bases`, `parts` and `depth` and a
part's `part_of`.

A base under a map is never deleted: a foreign one is handed over to the map's
owner whatever the retirement mode (no rebase re-encodes the byte ranges a map
copies), an own one refuses deletion while the map stands. Neither a map nor
what it stands on is replaced by `ReplaceObject`. Deleting a map
deletes its parts in the epoch steps that follow, at most 4 096 an epoch, each
only while nothing else stands on it; a part that is itself a map takes its
own parts with it. The tests that state this:
`a_map_registers_its_edges_and_bonds_its_leaf_bases`,
`a_map_over_an_unknown_retiring_or_private_base_is_refused`,
`a_fourth_level_of_maps_is_refused`, `a_foreign_map_cannot_be_a_base`,
`the_reference_share_reaches_the_foreign_bases_endowments`,
`deleting_a_map_drops_its_parts_and_nothing_else`,
`a_part_cannot_be_deleted_under_its_map`,
`a_base_never_expires_before_a_map_that_stands_on_it`,
`a_refused_map_changes_no_base`,
`the_edge_tables_agree_after_every_operation` and
`reference_map_is_open_on_testnet`.

### Content longer than one object

The chain bounds an object (`max_object_bytes`), never its content: a content
id's length uses the whole `u64`. `bud storage put` cuts content longer than
`max_object_bytes - 1 MiB` into parts of that size, in order (smaller when
sealed, so the worst-case sealed object of an incompressible part still fits
under the bound with its padding and chunk tags). Each part is raw content,
coded and registered as an ordinary object through the streaming path; a
sealed part opens under `part_key(map_key, i) = H("BDLM_BUD_PART_KEY_V1",
map_key, i as u64 LE)`, so one grant of the map opens every part. More than
1 024 parts go under intermediate maps of 1 024 each, at most three levels
(`crates/bud-core/src/composite.rs`). The top map is registered last and the catalog lists
it alone. A journal beside the file, readable by its owner alone, names each
registered part and map (and a sealed one's salt): `bud storage deliver`
continues an interrupted upload and registers nothing twice. A part that
deduplicates onto another owner's public object enters the map as a foreign
base, or the upload stops naming it while that object cannot stand as a base.
`renew` renews the maps from the inside out; `delete` deletes the map and the
chain drops its parts. A view reads part after part with one segment in
memory: each base is viewed, checked against the digest the map names and
spooled to one file at a time; a raw public base (codec 0) is read by range
straight from its source symbols and a block-framed one (codec 27) through its
hint. A derivative's base is held in memory up to 16 MiB; a longer one is
viewed into a private spool file and only the ranges its delta copies are
read (`bud_codec::decode_with_base_at`). The tests that state this:
`content_longer_than_one_object_registers_as_parts_and_a_map`,
`a_composite_round_trips_byte_for_byte_with_one_segment_in_memory`,
`a_composite_reads_part_after_part_with_one_segment_in_memory`,
`one_grant_opens_every_part_of_a_sealed_composite`,
`an_interrupted_composite_upload_resumes_without_registering_twice`,
`more_than_1024_parts_go_under_intermediate_maps`,
`a_range_of_a_raw_base_is_read_from_its_source_symbols`,
`a_range_of_a_framed_base_is_read_through_its_hint` and
`a_base_larger_than_memory_no_longer_exhausts_the_viewer`.

### Repeats and references

`put --dedup` stores what a file repeats of itself once, and `put --public
--ref <object>` (repeatable) or `--ref-file <file>:<object>` copies what it
repeats of named public objects (`crates/bud-core/src/composite/refs.rs`). The content and
the named objects are cut by the content-defined chunker (16 KiB average,
4 KiB least, 64 KiB most); one chunk in 16, chosen by its digest, is an anchor
in a table of at most 4 Mi entries. A chunk that meets an anchor is compared
byte for byte at both places and the match grows both ways; only a verified
run of at least 64 KiB becomes a copy. A local copy is checked against the
object's content id and the network is not asked; a named object is otherwise
viewed into a spool file that is removed at the end. What is left is stored:
as parts the map copies when the content copies itself or the rest exceeds
one object, else as the map's literals. The client uses the map only when it
pays: its parts, its own storage, its bases' extension and its reference share
must cost less than storing the content alone (or the content does not fit
one object); it prints both fees and its choice. With no repeat the upload is
the ordinary one. A public upload longer than one codec block (8 MiB) also
asks the similarity index (`bud_storageFindBase`, by a sketch of the whole
file) for bases: its live, custody-confirmed candidates are read, most
shared features first, while their content adds up to at most `--ref-budget`
bytes (256 MiB by default, 0 for none), and go through the same matching.
Content up to one block keeps the single-base derivative path. The tests:
`a_repeat_inside_one_content_is_stored_once`,
`an_explicit_reference_copies_only_verified_runs`,
`a_map_that_does_not_pay_is_not_used` and
`the_index_candidates_read_stay_within_the_reference_budget`.

No node can say which public objects hold a given run: nodes hold shares, not
contents, so such an index would rest on anchor tables uploaders publish.
That lookup is not served (`reference_discovery_is_closed_on_testnet`).

### Fees of long content

The fee is `max(min_fee, ceil(physical_bytes * lifetime_epochs * P_s / (2^30 *
365 * epochs_per_day)))` for each object; a composite pays for every part and
every map. `bud_storagePlan` takes `content_len` (and `sealed`) and answers
`composite: { parts, levels, fee_atoms }` for content that does not fit one
object; with `map_bases`, `owner` and `map_content_len` it answers a map's
`map_fees: { storage, extensions, reference_share }`. `bud storage price <file>`
(or `--bytes N`) prints the fee, the physical bytes, the parts and the
capacity left, how full the network is and the epoch's price, and sends
nothing. `put` compares the whole fee with the wallet's spendable balance
before it sends anything.

The price follows fullness (`effective_price`, `src/bud/fees.rs`). Fullness `u`
is the physical bytes live objects are billed for over what Full holders offer
(the smallest Full quota times their number). Up to 60 percent
(`bud.fees.surge_start_ppm`) the listed price holds. From there it climbs with
the square of the way to 95 percent (`bud.placement.capacity_fill_ppm`), where
it is four times the listed one (`bud.fees.surge_max_x100`) and new
registrations stop. A renewal is never refused for fullness. The epoch step
fixes `u` in the state, so every quote and every fee of an epoch agree; a
transaction whose fee is above its `max_fee` moves nothing. No account is
refused for how much it uploaded.

With the testnet price (1 BUD a GiB-year, 10^6 atoms a BUD, 576 epochs a day),
128 Full holders and a network less than 60 percent full, the fees
`the_documented_fee_examples_hold` checks:

| Content | Lifetime | Kale | Denge | Yalin |
| --- | --- | --- | --- | --- |
| 1 MiB | 30 days | 0.001 BUD (the least fee) | the same | the same |
| 1 GiB | 40 minutes | 0.001 BUD (the least fee) | the same | the same |
| 1 GiB | 1 year | 1.492735 BUD | 1.244695 BUD | 1.145028 BUD |
| 16 GiB (one object) | 1 year | 23.882859 BUD | 19.914076 BUD | 18.320303 BUD |
| 100 GiB | 10 years | 1 492.675897 BUD | 1 244.629209 BUD | 1 145.019683 BUD |
| 1 TiB (64 parts; the map's least fee is extra) | 1 year | 1 528.502976 BUD | 1 274.500864 BUD | 1 172.499392 BUD |

The test computes the fee from the physical bytes of the coded layout
(`FeeRecord::from_layout`); `the_plan_prices_a_composite_as_the_sum_of_its_parts`
checks the plan's total.

### QR videos

A content is stored as a video of QR codes, each scene written as its
difference from the scene nearest to it: in the content itself, or in a
public content that stands already (codec 29, `BQV3`, `crates/bud-qrv`). The
reader has the machine and the sources; the object holds what differs.

**No node opens one.** The node, the gateway and the wallet's binary link
neither the machine nor what it stands on
(`a_node_never_opens_an_object` reads that from the lock file). `bud storage`
runs `bud-qrv` as a process of its own (`crates/bud-core/src/film_process.rs`): 2 GiB of
memory, 60 seconds and one more for every 100 000 bytes of content. A helper
that falls or runs out of time costs a download and nothing else. It is looked for in `BUD_QRV` and beside the
program; without it contents are stored under the other codecs.

**Writing.** The writer makes the video, lets go of the file, plays the video
from its bytes alone and compares SHA-256. A video that does not give the
content back is written again with every opened place checked, then with
packages left closed; after that the content is stored without a video. A
content the machine would shorten by less than three percent is written
straight: its scenes are its bytes, and the machine never runs for them.

**The cover.** A video starts with a cover: the content's length, the first
bytes of its video root, and the names of its sources. A content's name is
the first eight bytes of its video root, and from `qrv_rule_1` on every
public record carries it (`reference.name`). `BudTx::RegisterFilm` carries
the object's first symbol with its paths to the record, and the chain refuses
a record whose sources are not exactly those the cover names. Nothing past
the cover is read.

**Sources.** A public video leans on at most 16 live public contents
(`bud.refs.max_refs`). It never leans on a sealed object, a volume, a map, a
parity object or a derivative. It may lean on another video, in a row of at most 63
(`bud.refs.chain_max_differences`): the sixty-fourth version of a file stands
alone. What a reader with nothing fetches besides the video, near and far,
stays within four times the content or 64 MiB, whichever is more
(`bud.refs.read_budget_x`, `bud.refs.read_budget_min`). The registry counts
that from the records' lengths and opens nothing.

**What a source gets.** A video pays a tenth of its storage fee for its
sources (`bud.fees.reference_share_ppm`), split evenly, the remainder to the
first. A part first extends its source to the video's end; what the part does
not cover is paid on top, and what is left of it goes to the source's
endowment. A source whose owner deletes it is handed over as a map's base is.

**Collections.** `bud storage put-collection <folder> --name <name>` writes the
files of a folder by name, each beside the nearest sixteen of those before it,
as members of this wallet's volumes. The manifest of a volume names what each
member leans on by the SHA-256 of the stored bytes, so a compaction breaks
nothing. Every sixty-fourth member stands alone, and a member leans only on
one that is paid for at least as long. Run again, the command writes the new
files of the folder beside what stands. `renew` renews the volumes of a
collection together.

**Finding one.** A content leaves four traces a scene, the smallest hashes of
its 16-byte windows, and each photograph in it a look of 264 bytes.
`bud_storageOfferTraces` gives them to a node after an upload and
`bud_storageFindBase` asks for the nearest. The index is a hint that a node
keeps in memory: a wrong answer costs the writer a download, and the chain
checks nothing by it. Two contents may share a name; the reader tries both,
and the one that plays the content the record names is the source.

**Sealed content.** The video lies inside the seal, so the record says
nothing of it: codec 0, no sources, no name. Asking a node for its nearest
would tell the node about it, so a sealed content leans only on what the
wallet holds: the device keeps the traces of its own contents, and the catalog
says which objects a video is played with. Its salt binds the video's bytes as
well as the content, so two videos of one content never share a key stream.

`bud storage rewrite` writes a sealed object again under the same key, so
grants go on (`ReencodeSealed`, signed by the owner of both objects). No
committee looks: nobody else could tell. The old object is kept for the 28
days of the probation and `bud storage rollback` brings it back
(`RollbackReencode`). An NFT on it is moved first.

**How long a source lives.** What a video leans on must not go before it. For
public objects the chain knows the edges, hands a source over instead of
deleting it, extends it with what leans on it, and repairs it before an object
with the same fault margin that nothing leans on. For sealed ones and for
collections the wallet keeps the order: `delete` first writes what leans on
the content again without it and prints the new sizes; `grant`, `sell` and a
mint first write the content alone, so whoever receives it opens it with
nothing else; `renew` renews the sources too. `bud storage keep` renews the
sources that would end first, copies into the wallet a public source that ends
within thirty days, and once a month asks each holder of a source for one
random symbol of its share and hands the share out again where it is missing.

**The network makes itself smaller.** A content that came later may make an
older one shorter. Anyone may register a public object again as a shorter
video of the same content id and propose it (`ReencodeObject`), locking twice
its storage fee. The next epoch's seed draws eight Full holders in at least
three domains. Each opens the video with the machine beside its node and
votes; six votes for it and none against accept it. For 28 days both objects
stand and the old one answers under its key. `ChallengeReencode` draws a
second committee; six votes against, or the loss of the new object, burn the
bond, and the old object was never touched. Then the new object takes the old
one's owner, NFTs, dependents and lifetime, and the old key leads to it. What
the old one had not spent, less what the new one needs to live as long, is
split: half extends the object's lifetime, four tenths go to the proposer and
a tenth to the Network Security Pool (`bud.reencode.*`). The chain counts
votes and opens nothing; a node without the machine does not vote, and one
that could not fetch the object says nothing rather than no.

An object keeps its encoding when its owner refuses dependents
(`no_base`), when a delta or a map copies its bytes, when it is a volume, a
part or a parity object, and when a domain publishes its data in it. The new
video never leans on what leans on the old object, and no reader of a video
above it fetches more than before.

`[gateway] deepen = true` makes a gateway look for such videos while it is
idle: it opens one public object after another, asks its trace index what is
near, writes the difference and proposes it when its part of the gain covers
the registration.

**On screen.** A picture holds 1, 3, 6, 9 or 24 symbols (`bud storage qr
--ust-uste`), each owning one bit of every cell's colour. These pictures
depend on each other. `--broadcast` draws the object's fountain symbols
instead, of which any `k + 2` are enough.

**A family of symbols.** Every symbol of a B.U.D. film has one version, one
level and one mask, so a symbol is a linear picture of its payload. The sum
of two symbols and the symbol of zeros is itself a symbol, of the sum of
the payloads. A reader uses that three ways: it checks a frame's blocks
without decoding them, it takes a clean frame without the decoder, and it
brings one lost frame of a group back from the frame that holds their sum
(`crates/bud-core/src/qr/family.rs`). A code of any other version, level
or mask is not written into the family: it is kept as it was seen.

A content above 1 GiB is a composite of videos of 1 GiB, and each public part
may lean on the one before.

## 4. Measurements

### Measurement status

The values below were measured on this tree with `benches/bud_measure.rs`:

```
CARGO_PROFILE_BENCH_LTO=false CARGO_PROFILE_BENCH_CODEGEN_UNITS=16 \
  cargo bench --bench bud_measure -- <corpus folder>...
```

`BUD_MEASURE_MARK_DIR` names a folder of `cover-*.pgm` pictures for the
Embedded Link rows (the bench writes `marked-<n>.pgm` there and reads any
`reencoded-q<Q>-<n>.pgm` an external encoder made from them);
`BUD_MEASURE_MARK_SLICE=start,count` splits a long run. The bench reports
only what it measured and stops if a file does not round-trip.

Host: four cores of an Intel Xeon at 2.1 GHz, 15 GB of memory, Linux. Times
are this host's; a phone is another host and is not measured here.

#### Corpus

968 files in seven classes:

| Class | Files | What |
|---|---:|---|
| photo | 216 | the 24 Kodak PhotoCD pictures as PNG and as quality-85 4:2:0 JPEG, and the PNG and JPEG pictures shipped in installed crate sources and documentation |
| document | 63 | the repository's `docs` |
| audio | 4 | one generated tone sequence as WAV, MP3, FLAC and Opus (ffmpeg) |
| video | 2 | one generated clip as H.264 MP4 and VP9 WebM (ffmpeg) |
| code | 680 | the repository's `src` |
| model | 2 | generated weight tables as f32 and f16 `.npy` |
| other | 1 | a file of no listed class |

#### Codec ratios by class

`bud_codec::select` on every file, each decoded back and compared:

| Class | Files | Raw bytes | Coded bytes | Coded / raw | Round trip |
|---|---:|---:|---:|---:|---|
| photo | 216 | 23593034 | 22957628 | 0.973 | every file |
| document | 63 | 767586 | 225621 | 0.293 | every file |
| audio | 4 | 7679488 | 4749081 | 0.618 | every file |
| video | 2 | 1596059 | 1596059 | 1.000 | every file |
| code | 680 | 23353279 | 4956617 | 0.212 | every file |
| model | 2 | 24000256 | 22157380 | 0.923 | every file |
| other | 1 | 4049 | 1472 | 0.363 | every file |

Already compressed media (photographs, video, compressed audio) barely
move; text and code shrink to a fifth to a third.

#### QR videos

`benches/qrv_corpus.toml` lists the corpus: 112 files with their source,
license and SHA-256, 12 of them part of this repository. Two commands measure
it, and both stop at a file that does not come back bit for bit from its
symbols alone:

```
cargo run --release --manifest-path xtask/tools/Cargo.toml -- qrv-corpus measure <folder>
cargo run --release --manifest-path xtask/tools/Cargo.toml -- qrv-corpus history 1000
```

Two drops stand side by side in every row and never for each other: the
symbols stored against the symbols of the file's own QR video, and the bytes
stored against the file's bytes. A file of one symbol cannot drop in symbols
however small it becomes.

<!-- qrv-corpus:begin -->
34 of the 112 files, on one core of a build machine (2026-12-27): the 12 that
are in this repository, two of its earlier files out of its history, and 20
out of published packages whose bytes have the SHA-256 the list gives
(`vega-datasets` 2.8.0 on npm; the source packages of `scikit-image` 0.17.2
and `opencv-python` 5.1.0.95 on PyPI). No number is given of the other 78.

| Content | Files | File, bytes | Stored, bytes | Symbols of the file | Symbols stored | Drop against its QR video, % | Drop against the file, % | Write, s | Read, s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| package | 3 | 9385 | 4817 | 5 | 3 | 40.00 | 48.67 | 0.43 | 0.17 |
| document | 1 | 2647 | 1229 | 1 | 1 | 0.00 | 53.57 | 0.06 | 0.04 |
| picture-png | 9 | 2898671 | 1512950 | 1000 | 654 | 34.60 | 47.81 | 5.20 | 5.22 |
| photo-web | 13 | 1577060 | 1186172 | 549 | 413 | 24.77 | 24.79 | 2.80 | 2.12 |
| film-h264 | 2 | 5703 | 3557 | 3 | 2 | 33.33 | 37.63 | 0.11 | 0.06 |
| film-hevc | 2 | 12660 | 10672 | 5 | 5 | 0.00 | 15.70 | 0.10 | 0.05 |
| text | 1 | 97079 | 23997 | 34 | 9 | 73.53 | 75.28 | 0.25 | 0.25 |
| table-csv | 1 | 1223329 | 37557 | 421 | 13 | 96.91 | 96.93 | 2.72 | 2.65 |
| json | 1 | 1399981 | 71877 | 481 | 25 | 94.80 | 94.87 | 2.80 | 2.83 |
| code | 1 | 427837 | 45670 | 147 | 17 | 88.44 | 89.33 | 0.91 | 0.93 |

The largest of them, the film table of `vega-datasets`, as it turns up later:

| Content | Files | File, bytes | Stored, bytes | Symbols of the file | Symbols stored | Drop against its QR video, % | Drop against the file, % | Write, s | Read, s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| an encrypted file | 1 | 1048576 | 1048592 | 361 | 361 | 0.00 | -0.00 | 0.04 | 0.02 |
| a broken file | 1 | 1399981 | 71886 | 481 | 25 | 94.80 | 94.87 | 2.77 | 2.83 |
| a file cut short | 1 | 699990 | 36582 | 241 | 13 | 94.61 | 94.77 | 1.43 | 1.44 |
| the same file again | 1 | 1399981 | 31 | 481 | 1 | 99.79 | 100.00 | 0.01 | 0.02 |
| its second half | 1 | 699991 | 34 | 241 | 1 | 99.59 | 100.00 | 0.00 | 0.02 |
| its next version | 1 | 1400017 | 49 | 481 | 1 | 99.79 | 100.00 | 0.03 | 0.04 |
| it in a package of a package | 1 | 1400205 | 127 | 482 | 1 | 99.79 | 99.99 | 0.03 | 0.04 |

The last 1,000 changes of a file in this repository's history, each new
version beside the one before it: 62,976,477 bytes became 219,327 (99.65%
less), the middle change 83 bytes, written in 44.0 s and read in 41.6 s.
<!-- qrv-corpus:end -->

The targets the design set, and what stands behind each. "Not measured" is
no claim either way.

| What | Target | Measured or held by | Met |
|---|---:|---|---|
| A file that comes back | 0 bits off | every file above | yes |
| `docs/BUD.md` and `src/bud/registry.rs` of the list | 24 100 and 45 900 bytes | 23 997 and 45 670 | yes |
| The bird strike and film tables of `vega-datasets` | 37 700 and 72 100 bytes | 37 557 and 71 877 | yes |
| PNG pictures, stored to file | 0.54 | 0.52, 9 files; Kodak's picture 3 is not here | yes, on these |
| JPEG from the web, stored to file | 0.76 | 0.755, the 10 files of the list's web folder | yes |
| A second copy of a file | 40 bytes | 31 | yes |
| 1,000 changes of a file | 300 000 bytes | 219 327 | yes |
| Deep eye, one core | 0.3 MB/s | 0.38 (`registry.rs`) and 0.49 (the film table) written | yes |
| Flowing eye, one core | 1 MB/s | 2.4 written and 2.2 read: 20 MB of this repository's text and code | yes |
| Coded to content, Kale, Denge, Yalin at 128 Full holders | 1.493, 1.245, 1.145 | the same (`CLASS_F`) | yes |
| Upload | 52 MiB/s | 72, 80 and 79 ("Speed targets") | yes |
| Renewals one segment takes | no limit | 1,000 in `a_segment_survives_a_thousand_renewals_without_a_new_space` | yes |
| Audits opened in an epoch | 600 | 4 segments of at most 128 Full holders each, 512; `the_audits_of_an_epoch_do_not_grow_with_the_object_count` | yes |
| The hourly words of a million lanes | 0.5 s | 141 ns a word, 0.14 s, in an unoptimised build (`benches/lane.rs`) | yes |
| 100 bytes of text in a full volume, all holders | 185 bytes | 140 bytes of the volume times the class: 161 Yalin, 175 Denge, 210 Kale at 128 holders | Kale not |
| What the chain keeps of a private file | 337 bytes | no test adds the two messages up | not measured |
| An epoch step at ten times the objects | 20 % longer | no time measured; `the_epoch_step_does_not_iterate_the_object_table` | not measured |
| The logs, the PDF, ZIP and GIF sets, JPEG from cameras, the H.264, HEVC and HEIC sets, the 1 681-byte token, 114 photograph copies | per set | the files are not here | not measured |
| A 28 MB film on a phone; a call of 640 by 360 in 150 kb/s | 5 s; 150 kb/s | needs phones and cameras; `Camera::shot` holds a call to the rate | not measured |

Not measured: a phone's time and memory, films and photographs taken with an
iPhone or a Samsung of the project, a tiled HEVC film, and the 21 files whose
`license` is "unverified", which no public copy was found of.

#### Codec 5 on JPEG

| Set | Files | Smaller by | Taken by codec 5 | Rebuilt bit for bit |
|---|---:|---:|---:|---|
| JPEG files of the corpus | 50 | 15.7 % | 40 (the other 10 are progressive, which codec 5 refuses; they count at the size zstd or raw keeps) | every one taken |
| Kodak, quality 85, 4:2:0 | 24 | 16.4 % | 24 | every one |
| Kodak, quality 92, 4:2:2 | 24 | 16.4 % | 24 | every one |
| Lorem Picsum photographs re-encoded as baseline, quality 90, 4:2:0 (ImageMagick) | 249 | 19.8 % | 249 | every one |

The target is at least 15 % with every file rebuilt bit for bit, and
codec 5 meets it on every set. Its first model (the blocks above and to
the left as contexts, the DC term from their mean) measured 11.5 %,
12.0 % and 12.1 % on the first three sets, below the target, and was
replaced by the one `crates/bud-codec/src/jpeg.rs` describes: the
interior first, then the first column and row predicted by continuity
with the neighbouring blocks, then the DC term predicted from both edges,
under adaptive 16-bit models (payload version 2).

#### Upload: digest and symbols

100 MiB of incompressible content under profile P0: 9 segments, 147 456
symbols over the committed space (16 384 per segment), the repair space
included.

| Step | Milliseconds on this host |
|---|---:|
| Content digest | 97 |
| Codec selection, symbols of the whole space, roots | 3 851 |

#### Speed targets

The rows of `cargo bench --bench bud_measure -- --speed`, the best of three
runs each, on four cores, built with `CARGO_PROFILE_BENCH_LTO=off`,
`CARGO_PROFILE_BENCH_CODEGEN_UNITS=16` and
`--config 'profile.bench.package.bud-core.codegen-units=1'`. An upload codes
the space of its class and a view is given the source symbols with their
proofs.

| Row | Measured | Target | Met |
|---|---:|---:|---|
| View of 100 bytes | 21 us | 1 000 us | yes |
| Codec step of a file up to 16 KiB | 3.98 ms | 10 ms, a third of the 30 ms before | yes |
| Dense QR pictures, 3 planes of 4 by 4 at one pixel a module | 74.2 a second | 10 a second | yes |
| Upload of 64 MiB, Kale | 72 MiB/s | 52 MiB/s | yes |
| Upload of 64 MiB, Denge | 80 MiB/s | 65 MiB/s | yes |
| Upload of 64 MiB, Yalin | 79 MiB/s | 65 MiB/s | yes |
| View of 64 MiB from its source symbols | 207 MiB/s | 78 MiB/s, three times the 26 before | yes |
| Object to text, 64 MiB | 1.5 digests of the content | 2 | yes |
| Text to object, 64 MiB | 1.9 digests | 2 | yes |
| Object to frame stream, 64 MiB | 1.7 digests | 2 | yes |
| Frame stream to object, 64 MiB | 1.6 digests | 2 | yes |

The first run of these rows met six of the eleven: a dense picture took
the detector's word for the mask of each of its 48 symbols (1.1 pictures a
second), a view checked every symbol's path twice on one core (56 MiB/s), and
text went through one character at a time (4.5 and 15.4 digests), and frames
were cut by the coder (3.5 digests). At two or
four pixels a module a picture may be photographed, so each symbol keeps the
first mask the detector reads and a picture takes longer.

#### Screen to camera under P1

Not measured: it needs real phones. P1 keeps its parameters until it is.

#### Embedded Link

273 photographs, turned grey: the 24 Kodak PhotoCD pictures (768 by 512,
a few upright) and 249 photographs from Lorem Picsum (`picsum.photos`, the ids from 0 to
260 that answered, at sides from 480 to 1 200 pixels). Each is marked with
its own link. JPEG re-encodes were made by ImageMagick
(`convert marked.pgm -quality Q`), the other transforms by the bench.

Marked against cover: peak signal to noise 33.4 dB on average, 32.1 dB at
the lowest.

| Transform | Read back |
|---|---:|
| as marked | 100 % (273 of 273) |
| half size | 100 % |
| grain of 7 levels | 100 % |
| screenshot (contrast 0.9, +16 levels) | 100 % |
| 8-level quantisation | 100 % |
| screenshot at 80 % size (bilinear, contrast 0.9, +16 levels) | 100 % |
| shown at 150 % size (bilinear) | 100 % |
| edges cut by 0.5 % of the short side | 100 % |
| edges cut by 1 % of the short side | 100 % |
| edges cut by 2 % of the short side | 100 % |
| cut unevenly (left 1 %, top 0.5 %, right 1.5 %), then 80 % size | 100 % |
| inside a grey border of 1 % (a screenshot cut wide) | 100 % |
| JPEG re-encode at quality 95, 90, 85, 75, 60 and 50 | 100 % each |

Unmarked covers read as carrying a link: 0 of 273.

The first algorithm, a fixed-amplitude mark, read 79.1 % of the 24 Kodak
pictures as marked and 75.0 % after a quality-50 re-encode, so it stayed
closed and changed. The informed marker read every row above but the cuts:
read only in the picture's own frame, it read 90.1 % of the pictures cut by
0.5 % and 1.8 % of those cut by 1 %, so the reader learned to look for the
frame. The
measurement above is of that algorithm, and the mark opened on it.

#### Chain state per object

A directory of 128 Full and 1 024 Mobile custodians in 8 domains, the
placement drawn and every first holder acknowledged:

| Object | Segments | First holders | Fixed bytes | Bitmap bytes | Exceptions | Whole entry bytes |
|---|---:|---:|---:|---:|---:|---:|
| 64 KiB | 1 | 1152 | 224 | 144 | 0 | 538 |
| 24 MiB | 3 | 1152 | 224 | 144 | 0 | 538 |

The whole entry stays inside its bound: 512 bytes, plus the bitmap, plus
the exceptions.

### Codec register

`crates/bud-codec/src/registry.rs` is the source of the registered identifiers
and their current states; the table under "Codec Openness and Gate Status"
below lists them. Open on testnet: raw (0), zstd (1), dictionary zstd (3),
line columnar (4), JPEG (5), the two derivations (10, 11), the shared
dictionary (12), the block frame (27) and the reference map (28). PCM sample
delta (7) and the order-1 range coder (8) are open in the register and kept
off the testnet chain (`bud_codec::is_open_on_testnet`). Closed: preflate (6)
and the context machine (13). Every other id is reserved. The register describes speed classes, not measured performance.
Opening another codec requires its actual decoder, bounded decoding,
reproducible round-trip tests, and the applicable measurement and review
gates.

`bud_codec::select` verifies candidate decoding before choosing a smaller
representation; it is the only selection policy in the tree.

### Physical-byte pricing

`src/bud/fees.rs` contains the proposed storage fee and custody
settlement calculations. Their relationship to actual placement, physical-byte
accounting, and chain settlement still requires end-to-end verification. A
formula or unit test does not establish measured operational cost.

### Expansion features

Shared context and private cross-owner deduplication are closed at testnet
launch. The experimental private-dedup transcript helpers are neither a
threshold OPRF nor a BudZero ownership proof. The submission path refuses
requests even when its enable flag is set; no privacy or ownership guarantee is
claimed until real cryptographic verification and independent review are in
place. Context codec admission and rotation also require end-to-end tests.

### Evidence to collect

A measurement records its corpus and provenance, data sizes, codec and
compiler versions, commands, hardware, encoded sizes, throughput, memory use
and round-trip outcomes, and publishes failures and limits as well as
successes. A codec opens, or a testnet default changes, only on measured
figures.

### Measurement and expansion ledger

This ledger records codec registry status, deterministic payload geometry, and
prototype baseline references for `crates/bud-codec` and
`src/bud/{compression_context,private_dedup}.rs`.

Every table below explicitly labels whether its values are **Deterministic
Frame Geometry** (exact byte formulas), **Prototype Reference** (non-binding
research prototype figures recorded for comparison), or **Pending Hardware
Measurement** (requires single-core reference benchmark before opening a closed
codec on chain `45261`).

#### Codec Openness and Gate Status on Testnet (`45261`)

A codec id's name describes its bit stream. An id whose algorithm was not
implemented is reserved rather than approximated, and opens later only with the
algorithm its name says and vectors from an independent implementation.

| Codec ID | Name | Testnet `45261` Launch State | Gate / Prerequisite |
| --- | --- | --- | --- |
| `0` | `raw` | Open | Frozen identity decoder, no size limit (`crates/bud-codec/src/lib.rs`) |
| `1` | `zstd` (level 19, LDM, 8 MiB window) | Open | Frozen pure-Rust `ruzstd` decoder (`crates/bud-codec/src/lib.rs`) |
| `2` | LZMA2 (xz) | Reserved | A real xz stream and vectors from an independent implementation |
| `3` | dictionary zstd, frozen small-text class dictionary v1 | Open | The dictionary is pinned by its SHA-256 (`crates/bud-codec/dict/`); fuzz target `bud_codec_decode` |
| `4` | line columnar transpose and zstd | Open | Fuzz target `bud_codec_decode` |
| `5` | lossless JPEG recompression (coefficients, context-modelled range coding) | Open | Bit-exact rebuild proved at encode time; refused files fall back to zstd or raw |
| `6` | `preflate and LZMA2` | Closed | A real implementation; never selected until then |
| `7` | PCM sample delta and zstd | Open, closed on testnet | Activation gate |
| `8` | order-1 adaptive binary range coder | Open, closed on testnet | Reference single-core floor (`>= 0.5 MB/s`) |
| `10` | derivation: a byte range of the base | Open | Decoded with a base (`decode_with_base`) |
| `11` | version delta against the base | Open | Decoded with a base (`decode_with_base`) |
| `12` | LZ and context: zstd against a shared dictionary | Open | Decoded with a base (`decode_with_base`): the base is a zstd dictionary published as a public object; never sealed content; pinned vector `a_shared_dictionary_payload_decodes_to_its_pinned_vector` |
| `13` | `context machine` | Closed | Cold-tier slow floor (`>= 0.5 MB/s`) |
| `14..26` | Format-specific codecs | Reserved | A specification, vectors from an independent implementation and a round-trip fuzz target each |
| `27` | block frame | Open | Independent blocks of at most 8 MiB, each with its own codec |
| `28` | reference map | Open | Copies of byte ranges of up to 1 024 named bases and coded literals; decoded as a stream against a base reader (`decode_map`), never selected, never inside a frame; pinned vector `the_golden_map_decodes_to_its_digest`, fuzz target `bud_codec_map_decode` |

| `29` | QR video (`BQV3`) | Open from `bud.activation.qrv_rule_1`, 0 on testnet | Played by the reader alone (`crates/bud-qrv`), never by a node; `RegisterFilm` holds its cover to its record; fuzz targets `bud_qrv_*` and `bud_mix_*` |

Size: one codec stream decodes at most 8 MiB (one block); raw content has no
limit, and larger content travels in the block frame, decoded block by block by
the same decoder on the sealed and the public path. Selection routes by magic
bytes (JPEG to `5`, small text to `3`, JSON lines to `4`, everything to `1`)
and keeps content raw when three 64 KiB samples (start, middle, end) compress
above a 0.97 ratio under fast zstd.

#### Deterministic Frame Geometry (`compression_context` & `private_dedup`)

*Table type: Deterministic Frame Geometry (exact byte counts from implementation, not throughput claims).*

| Structure | Exact Byte Formula | Notes |
| --- | --- | --- |
| `ContextManifest` digest | `32` bytes (`SHA-256`) | Tagged with `BDLM_BUD_CONTEXT_MANIFEST_V2` |
| Codec 12 payload | `1` tag byte + one zstd frame naming the dictionary id | The base is the dictionary object |
| Largest shared dictionary | `1_048_576` bytes (`1 MiB`) | `MAX_CONTEXT_DICTIONARY_BYTES` = `SHARED_DICTIONARY_MAX_BYTES` |
| Minimum private-dedup Padme bucket | `256` bytes | `MIN_DEDUP_BUCKET_BYTES` (`src/bud/private_dedup/committee.rs`); hides exact short plaintext lengths |
| Minimum sealed object bucket | `64` bytes | `MIN_SEALED_BUCKET_BYTES` (`src/bud/seal.rs`); the floor every sealed upload pads to |
| `PublicSealedNftView` | `48` bytes (`32` blinded commitment + `8` Padme bucket + `8` uniform fee) | Identical layout on cross-owner hit and miss |
| `OwnershipProof` | `104` bytes (`32` SHA-256 + `8` len + `32` challenge nonce + `32` sampled window MAC) | Tagged with `BDLM_BUD_PRIVATE_DEDUP_OWNERSHIP_V1` |

#### Prototype Reference Baselines (AR-03 Comparison Target)

*Table type: Prototype Reference (from historical single-core prototype corpus runs; Rust hardware benchmark run is scheduled prior to governance activation on chain `45261`).*

| Metric | Prototype Reference Value | Verification Lock in Rust Tree |
| --- | --- | --- |
| QR framing overhead at `1 MiB` | `11` bytes | `crates/bud-core/src/bof1.rs` & `segment.rs` |
| A 146-byte JSON post against a 4 KiB dictionary trained on 400 posts of its kind (measured, host of section 4) | `35` bytes against `112` stored alone (`0.31x`); the version delta against the same base takes `48` | `a_trained_dictionary_shrinks_small_objects_of_its_kind` |
| `ContentId` invariance across dictionary generations | `100%` invariant (`SHA-256(plaintext)`) | `bud_context_rotation_keeps_content_id` |
| Burned corpus object on the next generation | Left out of the corpus and the manifest | `bud_context_burned_corpus_leaves` |
| Cross-owner sealed deduplication | Closed on testnet `45261`. No leakage figure is claimed: the transcript shares are not a threshold OPRF | `private_dedup_is_closed_on_testnet` |

#### Verification Locks

- `cargo test --lib bud::compression_context::tests`
 - `compression_context_is_open_on_testnet`
 - `bud_context_codec_vectors`
 - `bud_context_rotation_keeps_content_id`
 - `bud_context_burned_corpus_leaves`
- `cargo test --manifest-path crates/bud-codec/Cargo.toml`
 - `a_shared_dictionary_payload_decodes_to_its_pinned_vector`
 - `a_trained_dictionary_shrinks_small_objects_of_its_kind`
- `cargo test --lib bud::private_dedup`
 - `private_dedup_is_closed_on_testnet`
 - `private_dedup_request_and_upload_stay_closed_without_balance_or_index_changes`
 - `private_dedup_refuses_unverified_ownership_even_if_enabled`

## 5. Reduction claims state both units

This is a measurement record of a published corpus, not a benchmark of this
tree.

### Measured corpus and the two-unit rule

Every saving claimed for a storage layout has to be weighted by the unit the
layout is billed in. Early totals here were wrong for exactly that reason: the
measurements were right; the weights were guesses.

A published crawl of a comparable content-addressed network (Shi et al.,
*A Closer Look into IPFS*, ACM POMACS 2024) measured the same corpus two ways:

| class | share of files | share of bytes |
|---|---|---|
| JSON (NFT metadata) | 40.2% | 0.09% |
| image | 34.8% | 58.4% |
| video / stream | 13.8% | 33.6% |
| unknown (binary) | 5.7% | 7.1% |
| HTML / text | 0.2% | 0.07% |

JSON is two fifths of the objects and under a thousandth of the volume, a
factor of 447. Storage is billed in bytes, so a lever weighted by object count
is weighted by the wrong unit, and the shared-dictionary result (a measured
49% to 92% on small structured objects) applies to 0.16% of the bytes.

Reweighted by volume, the whole-corpus multiplier is 0.82x against today's 3x
replication, a **72.6% reduction**, which is below the pessimistic end of the
74.8%-93.3% range previously quoted here. The range was wide only because the
weights were estimates, and the pessimistic end was still optimistic.

Zeroing each class in turn says where the remaining volume is:

| class zeroed | resulting multiplier | gained |
|---|---|---|
| image | 0.364x | 0.458 |
| video | 0.482x | 0.339 |
| unknown binary | 0.797x | 0.024 |
| JSON | 0.821x | 0.0003 |

So the rule this project holds itself to: **a reduction claim states both
units or neither.** "40% of your objects are free" and "0.1% of your bytes are
free" are the same measurement, and each on its own misleads a reader in the
opposite direction. A ratio that collapses the pair into one number is
refused for this reason.

### Measurement reference

Shi et al., *A Closer Look into IPFS: Accessibility, Content, and
Performance*, ACM POMACS 2024 (DOI 10.1145/3656015): measured corpus
composition, by file count and by volume.

## 6. User doors

### RPC

The chain actor owns one `BudRpcService` (`src/bud/rpc.rs`), and the server
answers every `bud_storage*` method through it: the server only forwards, so
there is no second copy of a storage read. Each method takes one JSON object
as its single positional parameter, for example
`{"method":"bud_storageGetObject","params":[{"object":"0x…"}]}`. A malformed
or refused request answers `-32602`; any other refusal `-32000`.

| method | answers |
|---|---|
| `bud_storageGetObject` | the record (and `meta_commitment`, what a volume's births are proved against): status, content digest and length, sealed flag, codec, segments and their root, placement, and a shorter encoding proposed for it (`reencoding`: its object, stage, end, committee and votes) |
| `bud_storageGetPlacement` | the rule-drawn holders of each segment, their health and renewals in flight; with `segment`, each holder's first ESI and count in that segment |
| `bud_storageGetCustody` | what one validator holds, a page at a time: a page bounds its work as well as its size, so follow `next_cursor` until it is null, past pages with no object too |
| `bud_storageGetGrant` | a 112-byte grant row and its status at the live epoch |
| `bud_storageGetLineage` | an NFT's lineage links, checked against the head its record carries |
| `bud_storageGetNftObject` | the record an NFT names |
| `bud_storageGetPartyRecords` | a party record (`record`) or every record an address is a party to (`address`): its session, parties, heads, confirmations, registration, confirmation window and end epochs, and the NFTs bound to it |
| `bud_storageGetCatalog` | where a wallet catalog stands: the owner and the latest catalog object of a catalog tag |
| `bud_storageGetPointer` | where the pointer `tag` of the account `owner` stands: its latest object, how many values came before it, the epoch it moved |
| `bud_storageSince` | the values of a pointer after `have`, oldest first; without `have`, or when the row no longer holds it, from the last whole value on (`whole`) |
| `bud_storageGetBoard` | the Key Release Board for one grant tag: the members a board capsule must name under the current epoch seed, their receive keys, and the consumption once claimed |
| `bud_storagePlan` | for a length and one lifetime (`lifetime_epochs`, `lifetime_days` or `lifetime_secs`, rounded up to whole epochs): the canonical layout, the fault base, the placement epoch and the fee, standalone and as a delta, with the chain's limits, lifetime floor, epoch length and capacity left; with `members`, the fee of the same bytes as a volume and the epoch it ends (`volume_ends_epoch`); with `film_sources`, the fee of a QR video that leans on them, item by item (`map_fees`); clients code within the limits it names |
| `bud_storageFindBase` | for a 24-byte sketch: the bases that share a super-feature with it, most shared first, with their lengths, end of life and dependents |
| `bud_storageFindBase` with `traces` (16 hex digits each) and `looks` (528 hex digits each) | the public contents a QR video may lean on, at most 16, nearest first: length, end of life, dependents, name, the row of videos it stands on and the bytes a cold reader fetches for it |
| `bud_storageFindRoot` | the live public objects whose content is called `name` (16 hex digits), at most 16 |
| `bud_storageOfferTraces` | operator only: takes the traces and looks of a live public object into this node's index; a hint, gone at restart |
| `bud_storageGetRetirement` | a retiring base: its kind, start, burning NFT, successor, whether it is overdue, the dependents still to move with the worker each has after `elapsed_blocks`, the rebases so far, the moves `CompleteRetire` must prove and the checkpoint epochs |
| `bud_storageResolveLink` | an Embedded Link (32 hex digits or its 24-character Base45 text): the live public object it names, its content digest and lengths, and whether it fits a Single Frame |
| `bud_storageGetSale` | a Polen sale (`sale`), a listing (`listing`) or an object's listing and `sale_lock_until` (`object`): price, key digest, mode, bond and reservation; a sale's stage, deadline and masked key |
| `bud_storageGetSymbols` | proven symbols of one segment, each with its custody proof |
| `bud_storageGetContent` | a paid public decode, refused for sealed objects and for content over 10 MiB, which is read through its symbols |
| `bud_storageGetText` | a line range of public text of at most 10 MiB, at most 10 000 lines |
| `bud_storageGetTicket` | an open upload ticket: owner, gateway, class, terms, atoms left, end epoch and the total signed so far; with `len` and `lifetime_epochs`, the next member's price and the total to sign for it |
| `bud_storagePutMember` | takes one small open object into the gateway's next volume, paid by a ticket and a signed total |
| `bud_storageGetMember`, `bud_storageFindMember` | a volume member by `volume` and `index`, or by `content_id` from the node's own index: its row, content digest, path to the member root and the source symbols that cover it |
| `bud_storagePrepareBurn`, `bud_storagePrepareRenew` | unsigned transaction bodies for the wallet to sign |

Writes are ordinary signed transactions (`BudTx`). Shares reach their holders
through `bud_storagePutSymbols` (`{"holder", "object", "segment", "items"}`,
1 to 64 symbols each with its custody proof): every item is checked against
the live, paid record and the rule-drawn holder before it is kept. The
holder's own node persists its share; any other node keeps it in its bounded
cache and relays it to the holder, which checks it again. The upload-gateway
session methods, `bud_storageFetchBundle` and `bud_storageAuditRepairSymbol`
are node-local and not served on the public RPC.

### CLI: `bud storage`

`bud storage` (`src/bin/support/storage_cli.rs`) is the door for a user who has
only the CLI and a wallet key file. Every command takes `--key-file` (and
`--password-file` or `BUD_WALLET_PASSWORD`) and signs with
`--signing-chain-id`.

| command | what it does |
|---|---|
| `put <file>` | Seals the file on this machine (or `--public`), registers it for the lifetime named by `--days`, `--hours`, `--epochs` or `--until <date>` (30 days by default, rounded up to whole epochs; below the chain's floor of seed lag plus acknowledgment window plus one epoch it is refused before anything is sent), waits for the placement and hands each holder its share through `bud_storagePutSymbols`; `--mint` mints and binds a `SocialFi` NFT; with `--public --dictionary <object>` it codes the file against that shared dictionary when that pays. Content longer than one object goes as parts under a map; `--dedup`, `--ref <object>` and `--ref-file <file>:<object>` store it as a map over what it repeats when that costs less. With `bud-qrv` beside the program the content is stored as a QR video: `--version-of <object>` names the version it follows, `--raw` stores it without one, and `--qr-video <out>` writes the video to a file and sends nothing. The whole fee is checked against the spendable balance first. The catalog gains the entry and the chain's pointer moves to the new version. |
| `scenes <file>` (`--sealed`) | Writes the file's QR video without storing it: scenes, QR codes, characters of text, bytes already in B.U.D., fee. |
| `price <file>` (or `--bytes N`, `--sealed`) | The fee for a lifetime, the physical bytes, the parts and the capacity left; sends nothing. |
| `dictionary --class <class> --out <file> <samples...>` | Trains a shared dictionary for one class of small public objects from sample files (at most `--max-bytes`, 64 KiB by default) and writes it out to publish with `put --public`. |
| `deliver [<object>] --file <file>` | Finishes a delivery `put` gave up waiting for: the sealing salt derives from the root, the path and the content, so the file rebuilds the same object. A composite continues from its journal. Also finishes the catalog version this machine sealed last. |
| `get <name\|commitment> --out <file>` | Fetches each segment's symbols in turn, accepts the segment under a root proven against the record and writes its bytes to `<file>.part`, renamed once the whole content checks; `--grant <file>` opens one another wallet granted. |
| `text <object>` | Prints the object's lines (`--from`, `--lines`); with `--bof` writes its canonical text byte for byte (`--out <file>` or standard output), with `--armor b94\|z85\|b32768` a shorter one; `--import <file\|-> --out <file>` reads a text back into the content (`--offline --expect <commitment>` with no node); `--explain` prints a map's entries. |
| `qr <object>` | A public QR video is drawn as itself: `--out-dir` writes pictures of `--ust-uste 1\|3\|6\|9\|24` symbols each, `--play <dir> --out <file>` reads the content back from them. Any other object, and with `--broadcast` every object, is drawn as its fountain symbols: `--out-dir` renders one QR PNG per frame; `--single <png>` writes a small object as one Single Frame symbol; `--play <dir or png> --out <file>` reads frames, or the one symbol, back into the bytes; `--play <path> --text-out <file>` writes the object's text instead; `qr --from-text <file> --out <path>` renders the object a text carries with no node. |
| `qr-measure` | Sets the glyph pictures and the reference mode side by side over a modelled screen and camera (`--channel good\|middle\|poor`, `--scenes <n>`); asks no node. |
| `qr-import <input> --out <file>` | Reads a content back from any film of its symbols (a public one with no node): a directory of pictures, an APNG, a GIF, a frame stream, and any other film through `ffmpeg`. A film with a hole names the segment, the frames it lost and how many more it needs. |
| `link <object>` | Prints a public object's Embedded Link and its Base45 corner text; `--resolve <link>` answers the object a link names; `--mark <preview.pgm> --out <marked.pgm>` marks a live public object's preview; `link <picture.pgm> --scan` reads the link a picture carries and resolves it. |
| `ls` | The wallet's objects and the grants it gave and received, from the catalog. |
| `status <object>` | Custody, expiry and placement; the time left in epochs, hours and as the UTC moment it ends. |
| `renew <object> --days N` (or `--hours`, `--epochs`, `--until`) | `RenewObject`; the fee covers the object and every base whose paid life it extends. |
| `challenge-reencode <object> --max-deposit <atoms>` | `ChallengeReencode`: a second committee opens the shorter encoding accepted for the object. The deposit is lost when it opens. |
| `rewrite <object>` | Writes a sealed object again over its nearest contents, over `--version-of <object>` or `--alone` (`ReencodeSealed`). Same key; the old object is kept for the probation. |
| `rollback <old object>` | `RollbackReencode`: the old object stands again. |
| `keep` | Looks after what this wallet's contents lean on ("How long a source lives" above); `--now` samples the sources at once. Run it at least once a month. |
| `live publish --name <name>` | Publishes standard input as a live stream, and stores it as one content when it ends. |
| `live watch\|follow <account>/<nonce>` | Writes a live stream as it comes; makes this node hand out one another node has. |
| `coll put\|get\|scan <name>` | A collection of keys and values, or with `--rows` of rows: a write stores what changed, every 64th the whole. `<account>/<name>` reads a public one, `<account>/sealed-<tag>` a shared one. |
| `coll share <name> --to <receive key>` | Lets somebody read a sealed collection. |
| `coll have\|play\|take <name>` | Brings a second device up to date from screen to camera: what it has, the values after that, and taking them. |
| `put-collection <folder> --name <name>` | Writes a folder's files by name as members of this wallet's volumes, each beside the nearest sixteen before it ("Collections" above). Run again, it adds the new files. |
| `delete <object>` | `DeleteObject`, and the catalog drops the entry. What leans on the object is written again without it first. |
| `grant <object> --to <receive key>` | `IssueViewGrant` (`--once`, `--until <epoch>`); mints an NFT first when the object has none, and writes the capsule for the grantee (`--out`). |
| `revoke <grant tag>` | `RevokeViewGrant` with the secret the Data Root rederives. |
| `publish <object>` | Sealed to public: a new public object, `MoveNft`, the sealed object deleted. |
| `reseal <object>` | Public to sealed: a new sealed object, `MoveNft` with the sealed metadata commitment, the public object deleted. |
| `receive-key` | The wallet's X-Wing receive key, which others seal grants to. |
| `sell <object> --price <atoms>` | `ListForSale` on Polen with the object's content key digest, the wallet's receive key and a bond (`--bond`, default the price); mints an NFT first when the object has none. |
| `buy <listing> --ticket <file>` | Refuses a ticket file that exists already and an answer whose terms are not the listing's. Encapsulates a shared secret to the seller's receive key from a fresh seed, writes the seed to the ticket, then `BuySale`. Refuses a node whose answer is not the terms the listing id stands for. |
| `answer <listing>` | The seller's side: decapsulates each sale awaiting its key and sends `AnswerSale` with the masked content key. |
| `unlock <ticket> --out <file>` | Unmasks the posted key and checks its digest: a right key opens the object; a wrong one sends `DisputeSale` with the seed. |
| `close-sale <sale>` | `CloseSale` once the sale's window passed. |

A new machine needs only the words: `bud wallet import`, then `bud storage ls`
and `bud storage get` derive the catalog tag, read the pointer, open the
catalog and every object it lists. The machine's device id (in
`<key file>.storage/device`) enters every new content-key path, so two machines
never derive one key for two objects.

`put`, `deliver`, `get`, `publish` and `reseal` stream: the file is read again
at each pass and one segment is in memory at a time, so a 4 GiB file costs the
same memory as a 40 MiB one. `publish` and `reseal` view the old object into a
private file in the state directory and upload the new one from it, removing
the file when they return.

### Streaming upload and view

`crates/bud-core/src/stream.rs` codes, seals and views an object of any length with one
segment of it in memory. An upload reads its source (`Reopen`: a file, or any
content that can be opened again) in passes:

1. A sealed object's salt derives from the content (`seal_salt_stream`), so
   the first pass hashes it.
2. The content id and, block by block, the codec's choice: content up to one
   8 MiB block is coded as the in-memory path codes it, larger content as a
   block frame. Coded blocks go to a spool file beside the wallet state;
   content the codecs do not shrink is read again from the source. The BOF-1
   header is the one the in-memory path writes, so both paths make the same
   object.
3. The object's bytes (header, salt, 64 KiB sealed chunks, padding) stream
   through the fountain coder segment by segment: each segment's committed
   symbols and root come out in turn and the object commitment folds as they
   pass. `StreamUpload::record` runs this once for the record to register.
4. Delivery runs the same pass again (`for_each_segment`): it is
   deterministic, so every segment's root matches the registered one and its
   shares are cut and sent as the placement names them. A source that changed
   since the first pass is refused.

A view (`view_stream`) asks for one segment at a time: the candidate symbols
and the roots holders claim for it. A segment is accepted only when a root
proven against the record's segments root codes from its symbols; its bytes go
through an incremental parser (header, salt, sealed chunks, inner frame, codec
blocks) straight to the output, so every sealed chunk is authenticated as it
opens. The object commitment and the content id are checked at the end; the
CLI writes to a `.part` file and keeps it only then.

Memory is one segment (11.9 MB under P0), its committed symbol space (up to
16384 symbols of 2911 bytes) and one codec block. `tests/bud_stream_memory.rs`
uploads and views a generated sealed object with the two running side by side
and holds the whole process under 256 MB resident: 48 MiB by default, and with
`BUD_STREAM_TEST_BYTES` at 4 GiB and 16 GiB in the nightly run. The gateway
upload session (`src/bud/upload.rs`) buffers its input and takes small
objects only (2 MiB, `MAX_BUFFERED_UPLOAD_BYTES`), and its open answer says
so (`max_upload_bytes`, `composite: false`); longer content is coded on the
client.

### Gateway uploads

A user who reaches only a gateway (a browser, a phone) uploads through
`bud_storageUploadOpen`, `bud_storageUploadAppend` and
`bud_storageUploadFinish`. The finish answers the coded record; the owner
signs its `RegisterObject` with their own wallet and names the gateway in its
`gateway` field (the gateway signs nothing). The shares wait in the node's
delivery queue (`src/bud/delivery.rs`) with `delivery: pending`; once the
registration is on chain and the placement is drawn, the node's delivery loop
(`src/network/gateway_delivery.rs`) pushes each holder its share on
`/budlum/bud/custody/2`, and a failed push goes again on a later round.
`bud_storageUploadStatus` answers the stage and the shares and symbols
delivered. An object whose registration does not come within an hour is
dropped, and so is a delivered one an hour after its delivery.

Content up to 2 MiB is taken for free and held in memory while it is coded.
Anything longer needs an upload ticket (`"ticket"` at the open) and goes to
the spool (`src/bud/gateway_spool.rs`), a directory beside the node's
database. Each chunk names its `offset`, and comes with the uploader's
signature over the bytes sent on the ticket so far (`signed_total`,
`keys_hex`, `signature_hex`); a chunk sent twice changes nothing, and
`bud_storageUploadStatus {session_id}` answers the next byte. The finish hands
the content to a worker off the chain actor: it codes one segment at a time,
cuts content longer than one object into parts and maps, and the status then
names every object to register, parts first. The queue keeps the bytes, not
the symbols: a segment is coded again when its shares go out and held to its
root. Manifests beside the files bring the queue back after a restart. When
the spool is full, the open answers `status: "wait"` and `retry_after_secs`.
An abandoned session lapses six hours after its last chunk; the gateway then
redeems the ticket for five percent of what storing the signed bytes would
have cost, the share it earns on a finished upload, and the rest goes back.
A gateway's operator sets `[gateway] spool_max_bytes` (64 GiB), `sessions`
(64), `sessions_per_account` (4) and, if wanted, `daily_bytes_per_account`
and `deepen` ("The network makes itself smaller" above);
none of them is a chain rule. The tests: `a_gateway_upload_reaches_every_first_holder`,
`an_upload_finish_before_registration_delivers_nothing`,
`a_full_delivery_queue_refuses_new_sessions`, `a_failed_push_is_sent_again`,
`an_interrupted_gateway_upload_resumes_at_its_byte`,
`a_session_above_the_free_allowance_needs_a_ticket`,
`an_abandoned_session_pays_the_gateway_for_the_bytes_it_signed`,
`a_full_spool_delays_and_does_not_refuse`,
`a_four_gib_gateway_upload_holds_one_segment_in_memory`
and `gateway_upload_is_open_on_testnet`.

### Shared volumes

An object of at most one mebibyte need not be placed on its own. It can be a
member of a volume (`crates/bud-core/src/volume.rs`): a public object of one segment that
starts with a member table and holds the joined members in blocks of 64 KiB,
each coded alone. The chain keeps the volume's record, the Merkle root of its
members and, once a member is deleted, one bit a member
(`src/bud/registry/volumes.rs`). The table holds no content digest; the leaf
of a member binds its owner, length, flags and content digest, so a reader
checks one member with one path.

A wallet has two ways in. With an upload ticket
(`src/bud/registry/tickets.rs`) it prepays a gateway and signs a running total
for each small file; the gateway sends no transaction per file and redeems the
ticket once, with the last total. What is not collected comes back, also when
the ticket's seven days run out. Or the wallet packs its own files into a
volume it registers itself; only there may members be sealed.

A gateway runs with `[gateway] key_file` (`--gateway-key-file`). Its desk
(`src/bud/volume_desk.rs`) sorts members by class and by the thirty-day bucket
their lifetime ends in, closes a volume when it is full or its epoch ends, and
registers, delivers and compacts it (`src/network/volume_duty.rs`). Members
that wait for their registration live in the gateway's memory: if it stops
before that, they are lost and must be sent again. The mainnet refuses the key
on disk, so the desk does not run there.

The volume pays for its placed bytes until its bucket ends, and at least
`fees.volume_member_min_fee` a member. A gateway charges each member its part
of a full volume, so a volume that closes half empty costs the gateway the
difference.

A member is deleted by the owner its row names or by the holder of the NFT
bound to it. When less than half of a volume's bytes are live, its owner moves
the live members to a new volume: the chain rebuilds the new root from the old
leaves, content digests stay, and bound NFTs follow.

```bash
bud storage volume ticket --key-file me.json --gateway <address> --max-fee 500000
bud storage volume put    --key-file me.json --ticket <ticket> post.json photo.webp
bud storage volume get    --key-file me.json --content <digest> --out post.json
bud storage volume batch  --key-file me.json --name notes a.txt b.txt
bud storage volume get    --key-file me.json --volume notes --file a.txt --out a.txt
```

The tests: `crates/bud-core/src/volume_tests.rs`, `src/tests/bud_volumes.rs` and
`small_object_volumes_is_open_on_testnet`.

### Sites

`bud bns publish-site --name <label>.bud --path <dir>` uploads every file of
the directory as its own public object, on the same streaming path as `bud
storage put --public` (`src/bin/support/storage_site.rs`). A `SiteManifest`
maps each route (`/index.html`, `/css/site.css`, ...) to the file's
`ContentRef` and type; it is a public object too, and `BnsSetContent` points
the name at it once every object is registered and every holder of every
segment has its share. Only the types the gateway serves are admitted (html,
css, txt, js, json, png, jpeg, webp, svg, woff2, mp4, webm, mp3, m4a, ogg) and
a site needs an `index.html`. A file longer than one object is stored as parts
under a map, and the manifest names the map. A second publish uploads only what changed: a file live under the wallet
with confirmed custody is kept, and an unconfirmed one is delivered again.
Every object of the site is brought to the same end, so no file lapses before
its manifest; `--prune` deletes the objects the previous manifest named and
this one does not, except those the wallet's drive, its other names or a
subdomain still stand on. `bud bns renew-site` extends every object to one new end,
and `bud bns site-status` lists each object and the first epoch one lapses.

The gateway (`budlum-gateway`) resolves the name against its checkpoints,
reads the manifest and the route's object and checks each body against the
content id the manifest names. With `[bud] mode = "symbols"`, the default, it
collects the symbols from the holders and decodes itself; the paid decode is
the fallback. Its answers name the verified app bundle in `x-bud-app-bundle`
(`src/bns/README.md`, "App bundles"). A route answers `Range`; a file longer
than 10 MiB is not held but streamed from the segments the range needs, as
`/o/<commitment>/content` is (below). The tests:
`a_site_file_longer_than_one_object_is_published_as_a_composite`,
`the_gateway_serves_a_composite_site_file_by_range`,
`a_published_site_is_served_by_the_gateway_from_its_manifest`,
`publish_site_delivers_every_share_before_it_returns`,
`a_second_publish_uploads_only_changed_files`,
`the_gateway_decodes_a_site_from_symbols_without_a_paid_decode` and
`site_publishing_is_open_on_testnet`.

### Frames, pictures and containers

An object's frames are its symbols with a 26 byte header each; the video
is a view of the object and is never stored. `bud storage qr <object>
--out-dir <dir>` frames the object's verified bytes one segment at a time
and writes them as:

| `--format` | What is written |
| --- | --- |
| `png-dir` (default) | `000000.png`, `000001.png`, ... one picture each |
| `apng` | `<commitment hex>.apng`: one file that plays by itself at the profile's fps |
| `frames` | `<commitment hex>.budfrms`: exactly `52 + frames x (4 + 26 + symbol)` bytes |

A picture carries `--planes` (1 or 3) times `--tiles AxB` (1 to 4 each)
symbols; `--raster dense` draws one pixel a module, 1 bit grey for one
plane and a 4 bit palette for three, and `screen` (default) draws RGB at
four pixels a module. The side of a picture is at most 1 024 pixels: three
planes of 4 x 4 version 40 symbols is 740 pixels and carries 48 frames.
The layout rides in the picture's `buDl` chunk and the reader samples every
module at its pixel centre; the QR detector reads only a picture of one
symbol a plane, never a tiled one.

`--optical p1[:<version>,<symbol>,<fps>]` reframes the object for a camera
without changing it or its record. `--self-contained` writes every base of
a derivative or a map beside the object, as `<commitment hex>.<extension>`.

`bud storage qr <object> --play <path> --out <file>` reads a directory, an
APNG or a frame stream file in any order, decodes at most four segments at
once into a spool file, holds the result to the record's commitment and
opens the content the way `get` does: sealed, derivative and map objects
included, a base read first from the containers beside the played one.
`--offline --expect <commitment>` calls no node and holds the object to the
commitment given; a sealed object needs its catalog key and so a node.

The camera path is closed until measured. `--score <dir>` reads the pictures
a camera took and prints the slots read, the repeats and the symbols each
segment still misses; a layout opens for cameras when at least three phones
and two screens read 90 percent of its frames and `--repair` rebuilds the
object. No rate is claimed for a layout no camera has read.

Two more ways are prepared for that measurement, in `crates/bud-camera`, a
crate no node links (it reckons with fractions):

- **P2, glyph pictures** (`--optical p2-a` to `p2-d`, `p2-e27`, `p2-e64`,
  `p2-f`). A 1 024 pixel picture is an anchor in every corner, a strip that
  shows every glyph, and a grid of glyphs, each a shape in a colour. The
  reader finds the anchors, straightens the photo and learns from the strip
  what each glyph looks like through this screen and this lens.
- **The reference mode** (`--optical reference[:<cell px>]`). A session shows
  one lock scene, then two pilots for every colour; over them every cell
  shows every colour twice, in an order that follows from the session's
  seed. The receiver keeps how each cell shows each colour at its own place,
  evened out over the cells beside it, and reads the data scenes against
  that: they carry four small corner marks and nothing else that is not
  data. A scene whose checks hold is one more lesson, the lesson is repeated
  every 64 data scenes, and a receiver that comes late starts from the
  colours it can tell apart.

Both carry the wire frames of the object, so a lost picture costs repair
symbols only. Pictures are written with `--format png-dir`; `--play` and
`--score` need the same `--optical` word, and `--score` then prints the share
read and the net bytes a second. `bud storage qr-measure` sets all of them
side by side over a modelled screen and camera (`good`, `middle`, `poor`):

<!-- camera-model:begin -->
| Channel (model) | Way | Frames read | Net bytes a second |
| --- | --- | --- | --- |
| good | P2-A | 12 of 12 | 261990 |
| good | P2-B | 20 of 20 | 436650 |
| good | P2-C | 24 of 24 | 523980 |
| good | P2-D | 48 of 48 | 1047960 |
| good | P2-E27 | 44 of 44 | 960630 |
| good | P2-E64 | 52 of 52 | 1135290 |
| good | P2-F | 0 of 220 | 0 |
| good | reference, 4 px | 28 of 28 | 483010 |
| good | reference, 3 px | 48 of 48 | 828017 |
| middle | P2-A | 12 of 12 | 261990 |
| middle | P2-B | 20 of 20 | 436650 |
| middle | P2-C | 24 of 24 | 523980 |
| middle | P2-D | 48 of 48 | 1047960 |
| middle | P2-E27 | 0 of 44 | 0 |
| middle | P2-E64 | 0 of 52 | 0 |
| middle | P2-F | 0 of 220 | 0 |
| middle | reference, 4 px | 28 of 28 | 483010 |
| middle | reference, 3 px | 48 of 48 | 828017 |
| poor | P2-A | 0 of 12 | 0 |
| poor | P2-B | 0 of 20 | 0 |
| poor | P2-C | 0 of 24 | 0 |
| poor | P2-D | 0 of 48 | 0 |
| poor | P2-E27 | 0 of 44 | 0 |
| poor | P2-E64 | 0 of 52 | 0 |
| poor | P2-F | 0 of 220 | 0 |
| poor | reference, 4 px | 28 of 28 | 483010 |
| poor | reference, 3 px | 0 of 48 | 0 |
<!-- camera-model:end -->

These are numbers of a model. Three phones and two screens have not been
measured, so `optical_camera` stays closed.

### The object host

A gateway with a `[bud]` source answers the reserved label `bud`
(`bud.<suffix>`) with the views of any live object by its commitment, with
no name and no command line:

| Path | Answer |
| --- | --- |
| `GET /o/<commitment>/text` | The canonical `BUD-OBJECT 1` text, `text/plain`, streamed |
| `GET /o/<commitment>/frames` | The frame stream file, `52 + frames x (4 + 26 + symbol)` bytes, two repair frames a segment |
| `GET /o/<commitment>/content` | The content of a public object, whole or the `Range` asked for. Of a QR video, the bytes that went straight (a song, an AV1 film) come out of their own symbols; what the machine wrote is refused with 502, for the gateway runs no machine |
| `GET /o/<commitment>/film` | The QR video a public object stores, with the objects it leans on in `X-Bud-Sources` and its content's length in `X-Bud-Content-Length`; 404 for any other object |
| `GET /o/<commitment>/view?w=<width>` | A JPEG of a public PNG, JPEG, GIF or WebP whose longest edge is 64, 128, 256, 512 or 1 024, made by the gateway and marked `BUD-Derived: 1`: it is not held to the commitment. It is kept in the view cache (`view_cache_bytes`) and nowhere else. 404 for a sealed object, content over 64 MiB, a picture over 64 million pixels and anything that is no picture; 20 seconds to make one |
| `GET /o/<commitment>/qr` | A static page that reads the frame stream and draws it on a canvas (`?planes=3&tiles=2x2&px=4&fps=10`); the gateway draws no picture |

With `machine_module = "<path>/bud_web.wasm"` in its configuration (built by
`budlum-tools web-client --machine <path>`) the gateway's `/qr` page plays a QR video as its
24-symbol colour pictures (`?line=1|3|6|9|24&fps=10`), reads each picture
back from its own canvas, and rebuilds the content in the browser from what
it read and nothing else. The objects the video leans on are fetched and
played first, the same way. The page's policy allows WebAssembly from the
gateway's own host; no site under a name can ask for that policy.

The text and the frames are written from the object's symbols as the holders hand
them out: the record must be the one every configured node answers, each
segment is accepted only under a root its path proves, and the whole is
held to the commitment before the last segment is written. A byte that is
not proven is never written: a view whose symbols do not prove is refused
before the answer starts, and one that stops later ends short of its
length. The length is named first: the text's from the header and the
object length (`text_len`), the frame stream's from the record. A sealed
object's text is served too; its bytes are ciphertext and its symbols are
public. The answers carry the commitment as their `ETag`, an immutable
cache header and the gateway's rate and fill budgets. `bud` is a reserved
label: the object host is answered before any name is looked at, so no
site can stand there (`a_site_name_cannot_shadow_the_object_host`).

`content` reads only what a range needs (`crates/bud-core/src/public_read.rs`): of a raw
object the segments that hold it, of a block frame the blocks that cover it,
of a map its literals and the same ranges of its bases. Every segment is held
to its object's commitment before a byte of it is used. The digest of the
content is checked when the whole is asked for; a range is made of committed
bytes and cannot be held to a digest of the whole. Verified segments stay in
`cache_dir/view` within `view_cache_bytes` (16 GiB), so a film watched twice is
collected once (`a_seek_reads_only_the_segments_it_needs`,
`a_range_of_a_public_object_is_served_from_the_symbols_that_cover_it`). A
gateway writes at most 64 such answers at once and drops one whose client has
taken nothing for a minute.

### Live content

Live content (`src/bud/live.rs`) is a chain of objects: each segment is an
object with the live flag (bit1) and a `prev_object` link to the segment
before it, the first linking to the stream id. On testnet the chain carries
between the parties of a session: a party call is a sealed live chain, kept
by its parties alone (below; `bud_live_is_open_on_testnet`, gated by the
party chain and call tests).

**Live streams.** One publisher, many viewers
(`live_stream_is_open_on_testnet`). `ffmpeg … -f mpegts - | bud storage live
publish --name <name>` cuts what comes in every 2 seconds, or at 4 MiB. Each
slice is a public live object that stands alone, so a viewer starts at the
newest one; the publisher registers and pays it like any object, shows it to
its own node (`bud_livePush`) and delivers it to its holders beside that. The
stream id is the hash of the publisher's account and a nonce, and
`<account>/<nonce>` is what viewers are given.

A node hands streams out from a hub (`src/bud/live_broadcast.rs`): the newest
8 slices of at most 16 streams, 256 MiB in all, and at most 1 024 viewers a
stream over RPC (`bud_liveNext`) and as many other nodes over
`/budlum/bud/live/1`. A viewer asks for what follows the slice it has, so a
slow one costs the node nothing and skips ahead; one silent for 30 seconds
gives its place back. An operator makes a node take a stream from another
(`bud storage live follow`), and every such node has viewers of its own.

`bud storage live watch` checks that each slice names the one before it and
that the chain registers it to the publisher within three minutes: a node that
hands out something else is found out by then, not before. The first slice a
viewer sees is believed until that check.

When the input ends, a reference map over the slices, their owner's parts,
makes the stream one ordinary public content (maps of maps past 1 024 slices);
`bud_liveEnd` tells the viewers which. Slices are not coded against each other,
because a map's base may not lean on a third object.

One more row is closed for the same reason: the storage mirror attestation
of `src/bud/app_bundle.rs` is accepted by no door
(`storage_mirror_is_closed_on_testnet`).

### Party custody: messages and calls between validators

A party session (`crates/bud-core/src/party/`) is 2 to 8 validators that keep their
messages, voice messages and calls themselves. The network stores none of
it: no placement is drawn, no storage fee is charged, and a node that is not
a party holds no byte of the session (`no_third_node_ever_holds_a_party_object`).

- **Session.** `session_id = H("BDLM_BUD_PARTY_SESSION_V1", count, parties,
  nonce)`. The opener draws a 32-byte secret and sends it to each party in
  an X-Wing capsule sealed to that party's receive key, bound to the session
  id. A sender's key is `H("BDLM_BUD_PARTY_KEY_V1", secret, session, sender)`
  and link `seq` is sealed under `H("BDLM_BUD_PARTY_LINK_KEY_V1", sender key,
  seq)`. There is no forward secrecy: the parties keep the history, so they
  keep the secret.
- **Chains.** Each sender's links are sealed live objects (flags SEALED and
  LIVE) whose `prev_object` is the link before, the first naming
  `H("BDLM_BUD_PARTY_CHAIN_V1", session, sender)`. A head is the last
  commitment with the link count and bytes; a reordered or dropped link
  breaks the chain (`a_reordered_or_dropped_link_breaks_the_chain`).
- **Wire.** `/budlum/bud/party/1` carries `Hello`, `Key`, `Push`, `Fetch`
  and `Close` in a canonical bounded encoding (`crates/bud-core/src/party/wire.rs`,
  fuzzed by `bud_party_wire_decode`). A peer is a party only as the
  validator whose registered transport key is its libp2p identity; a push
  from any other peer is refused before the store reads it
  (`a_push_from_a_peer_that_is_not_the_named_validator_is_refused`).
- **Store and delivery.** The node keeps sessions in its database under
  `BUD_PARTY:` (`src/network/party.rs`); session secrets are masked under a
  key only the node's identity derives. A link waits until every other party
  takes it, retried with a doubling backoff and at once when a peer
  connects (`an_offline_party_receives_its_messages_when_it_returns`). A
  full store refuses with `StoreFull` and the sender's status says so
  (`a_full_store_refuses_and_says_so`). A node whose disk lost its links
  fetches them back from the other parties
  (`a_lost_store_is_refilled_from_the_other_party`): each chain from its own
  sender first, whose answer is final, because every party holds the secret
  its links open with (`a_refill_takes_a_chain_from_its_own_sender`).
- **Calls.** `bud party call --segment-ms N` (default 250, 100 to 2000)
  reads u32-length-prefixed records from stdin and pushes every window's
  records as one raw link. While a party has 32 links still to take, no new
  link is made: the segments wait and join the next one, so nothing is
  dropped. `bud_partyCallNext` hands out what waits, and a slow reader gets
  the oldest joined so it catches up and loses nothing
  (`a_slow_receiver_coalesces_and_loses_nothing`). Push-to-receipt time is
  `budlum_bud_party_latency_ms`, link size `budlum_bud_party_link_kib` and
  pushes made again `budlum_bud_party_resends_total`. The nightly runs a
  ten-minute 250 KB/s call between two nodes on one machine and holds the
  95th percentile from push to opened bytes under the window plus 150 ms
  (`party_call_p95_stays_under_the_window_plus_150_ms`); no figure for a
  real network is written here until one is measured.
- **Close and archive.** `Close` compares every party's heads: `Closed` when
  they agree, `Mismatch` when one does not. `bud party export` writes every
  message opened, for the user; `--sealed` writes the archive instead, every
  link byte for byte with the session's nonce, which verifies against the
  heads it was made from.

Configuration (`[party]` in the node file): `store_max_bytes` (default
64 GiB), `max_kbps` (the kilobytes a second one peer may push into one session,
default 8000),
`allow` and `deny` (validator addresses whose sessions the node takes or
refuses) and `max_parties`. One opener holds at most 256 open sessions at a
node, and a peer opens at most 30 sessions a minute.

| Command | What it does |
|---|---|
| `bud party open --with <validator>[,<validator>] [--call]` | Open a session; prints its id |
| `bud party send <session> <file>` / `--text <t>` | Send a file, cut into links of at most 4 MiB (a voice message is one), or a text |
| `bud party recv <session> [--out <folder>] [--wait <s>]` | Write every waiting message into the folder, or the next one to stdout |
| `bud party call <session> [--segment-ms 250]` | Stream u32-length-prefixed segments from stdin; the others' come out on stdout in sender order |
| `bud party ls` / `status <session>` | Sessions, heads, what waits and what was refused |
| `bud party close <session>` | Compare heads with every party |
| `bud party export <session> --out <f> [--sealed]` | Every message opened, or the sealed archive |
| `bud party refill <session>` | Fetch back lost links from the other parties |
| `bud party delete <session>` | Remove this node's copy; the others keep theirs |

The commands use the operator RPC (`bud_partyOpen`, `bud_partySend`,
`bud_partyNext`, `bud_partyStatus`, `bud_partyClose`, `bud_partyList`,
`bud_partyDelete`, `bud_partyExport`, `bud_partyRefill`,
`bud_partyCallPush`, `bud_partyCallNext`, `bud_partyCheckArchive`); the public
listener refuses them.

Two nodes that reach each other directly need nothing else
(`party_custody_is_open_on_testnet`).

#### Behind NAT

A party nobody can dial is reached through a relay
(`party_relay_is_open_on_testnet`). A Full validator offers one in its
registration (`relay_offer`: its public IP addresses and kilobits a second)
and in its node file:

```toml
[p2p]
relay_offer_kbps = 8000
relay_offer_addrs = ["/ip4/203.0.113.7/tcp/5001"]
# When this node itself is reached through relays: "auto" (when its peers
# cannot dial it), "always" or "never".
relay = "auto"
```

Two parties meet at a relay without telling each other which: both read the
offers from the validator directory and rank them by a hash of the relay and
the party being reached (`crates/bud-party/src/relay.rs`). The party keeps a
reservation at two of its first four relays, and whoever wants it tries those
four. A node learns from its peers whether it can be dialed (libp2p `autonat`),
and a relayed connection becomes a direct one where both networks let a hole
be punched (`dcutr`).

A relay joins connections the two ends encrypt between themselves. It sees
whom it joins and how much passes, and keeps nothing. One circuit carries at
most 64 MiB in at most 10 minutes; the capacity offered sets how many are open
at once, never over 64, and 12 parties may wait at one relay. A longer session
takes the next circuit. A node hidden behind sentries uses no relay.

#### On a phone

A phone is a validator with a registered transport key, so it is a party like
any other (`party_mobile_is_open_on_testnet`). `PartyPhone` in `mobile/ffi`
gives the app `open`, `send`, `next`, `call_push`, `call_next`, `close`,
`network_changed` and `stop`. Behind it runs the same service a node runs
(`crates/bud-party`), over a folder of its own, and a connection that speaks
the party protocol and no other. The app answers for the validator directory:
a directory that lies about a transport key puts another peer in that party's
place, so the app must ask a node its owner trusts. Two such phones exchange a
voice message, a call and what one missed while it was off, through a relay, in
`two_phone_emulators_complete_a_voice_message`; no real phone has run it.

#### Party records on chain

A session's parties can put the heads they agreed on on chain. One party
registers the record (`RegisterPartyRecord`: the session id, the parties
sorted, one head a party in party order, the lifetime) and confirms it by
registering; every other party confirms with its own `ConfirmPartyRecord`.
Every party must be in the validator directory, from two to `bud.party.max_parties`
of them, and the signer among them. The record key is
`H("BDLM_BUD_PARTY_RECORD_V1", session, parties, heads)`, and one key is
registered once. A record not confirmed by every party within
`bud.party.pending_secs` drops at the epoch step.

The registrar pays `bud.fees.min_fee` for every started year of the lifetime,
all of it to the custody endowment account and counted in the Network
Security Pool total; `RenewPartyRecord` extends a record at the same rate. A
record drops at its end with its NFT bindings. An address confirms at most
`bud.party.max_records_per_account` records; one it did not confirm takes none
of its room.

Once every party confirmed, each party may mint one NFT over the record (an
`NftMint` naming the record key; sealed, with no length) and bind it with
`BindPartyNft`. A bound NFT does not transfer and binds to no object;
`UnbindPartyNft` frees it. `LeavePartyRecord` takes the signer's confirmation
and binding off the record, and a record no party confirms any more is
deleted; one that every party had confirmed stays for the others until its
paid end. The record says which validators talked and how many links each
sent: it is public, and `bud party record` asks for consent before it sends
it. It does not say the bytes still exist; the chain does not audit party
custody.

| Command | What it does |
|---|---|
| `bud party record <session> --days N [--yes-public]` | Register the session's heads, after consent |
| `bud party confirm <record>` | Confirm a record another party registered, once this node's heads are the record's |
| `bud party mint <record or session>` | Mint an NFT over a confirmed record (a session's latest one) and bind it |
| `bud party unbind <record>` | Take your NFT off the record |
| `bud party renew <record> --days N` | Extend the record |
| `bud party leave <record>` | Leave the record |
| `bud party records <address>` | The records an address is a party to (`bud_storageGetPartyRecords`) |
| `bud party promote <session> --days N [--grant-all --receive-keys <k>,<k>]` | Put the session on the network (below) |
| `bud party check <session> <archive>` | Check an archive read back from the network against this node's heads (`bud_partyCheckArchive`) |

#### Promotion to the network

A party who wants the session to stand on the network makes it an ordinary
object; no consensus path is new. `bud party promote` takes the session's
sealed archive from the node, uploads it as a sealed object the usual way
(parts and a map past the object ceiling), paying, placed, delivered and
acknowledged like any object. If the wallet bound a party NFT to a record of
the session, it sends `UnbindPartyNft` and then `BindNft` to the uploaded
object: the NFT's lineage gains a `promote` link from the record's mint to the
sealed object, it binds to no other kind of object and to no other owner's,
and once bound to the object it transfers like any NFT. With `--grant-all`,
every other party gets a grant on the object, one wallet receive key each in
party order; each reads the archive back with `bud storage get` and checks
it with `bud party check`, which opens every link with the node's session
keys and compares the chains with the heads the node keeps.

### Browser and phone client (`crates/bud-client`)

`bud-client` stores and reads content on the user's own device: the file is
coded, and sealed when asked, there, and the gateway carries symbols. It is
built from `bud-core` and `bud-codec`, holds one segment in memory, and
reaches its surroundings through one trait, `Host`: calls to the node's API,
the wallet that signs the registration, a clock and a progress report.

| where | file | scratch | calls |
|---|---|---|---|
| browser (`src/web.rs`, `js/`) | `File.slice()` in a worker | the origin private file system | `fetch`, six at a time |
| phone (`src/blocking.rs`, `mobile/ffi/src/storage.rs`) | the file | the app's cache directory | the app's `StorageDevice`, one thread per call |

A page has one entry, `js/index.js`:

```js
const bud = openBud({ gateway, register, machine: openMachine() });
const { object } = await bud.put(file, { class: "kale", days: 365, sealed: true, onSeal, onProgress });
bud.get(object, { key });         // a ReadableStream of checked bytes
bud.read(object, start, end);     // a range of a public object
```

`put` asks `bud_storagePlan` for the price and the space each segment
commits, makes the record in one pass, has the wallet register it, waits for
the placement and sends each holder its share through `bud_storagePutSymbols`.
A refusal for rate is waited out and sent again; a batch no holder took is
counted in the answer's `undelivered`, and a second `put` of the same file
with `registered` finishes it. Content longer than one object is refused with
the way that takes it: an upload session at a gateway.

`get` and `read` ask `bud_storageGetPlacement` and `bud_storageGetSymbols` and
trust neither: each symbol is held to its segment root, the root to the
record, and the whole to its content id. A range fetches the segments that
hold it and no others.

**QR videos on the device.** A content the device can hold (160 MB on a phone,
500 MB on a desktop browser) is put as a QR video and played back here, with
the sources fetched as symbols. A page runs the machine in workers of their
own (`js/machine.js`): a desk that holds the contents and up to eight hands
that each do one lane or place. A worker that falls takes its crew with it,
the file is then stored without a video, and the next file finds a new crew.
The jobs are cut the same everywhere, so a page writes the bytes the command
line writes. A phone links the machine (`--features machine`). Without one,
`get` names the command that plays the object. `put` accepts `sources`, the
objects to lean on; to finish an upload it takes what the registration named.
A sealed content asks no node what it is near to.

A WebAssembly build links no C library (`bud-codec` without its `zstd-c`
feature): it compresses with the pure-Rust encoder, which is fast and
shortens less than libzstd at the CLI's levels, so a file stored without a
video may give two objects. Both read everywhere. `budlum-tools web-client` writes the module, `js/test.mjs`
puts 1 GiB through it with the memory of a four-segment file, and the codec's
and the client's tests run on a 32-bit target in CI.

### Client SDK and the wallet's data

`src/bud/client.rs` is what a wallet or the CLI runs: `prepare_upload` and
`seal` code (and seal) an object on the device, `share_items` cuts each
holder's share with its proofs, `open_view` checks fetched symbols against the
record and decodes them, `grant` builds a grant row and its capsule. Their
streaming forms, `prepare_upload_stream`, `seal_stream` and
`open_view_stream`, keep one segment in memory, and `cut_share` cuts a share
from the segment a stream hands over; `roots_from_answer` reads the segment
roots a holder claims, which a view proves before it trusts them.

`crates/bud-core/src/wallet_data.rs` holds the key hierarchy under the Data Root
(`KDF(seed, "bud/data-root/v1")`, which grants no spending authority): one
content key per `(device, object index)`, the catalog tag and key, the receive
seed and vault keys. The catalog is a sealed object listing the wallet's
objects and grants; each version names the previous one in `prev_object`,
every device appends only to its own log, and merging is deterministic. Before
an operation a device records how much of the other logs it had read, and the
view replays each operation after what its device had seen: a deletion, a move
or a revocation written on one machine holds for what another wrote before it
(`what_one_device_does_to_an_entry_of_another_holds_whichever_number_is_lower`).
`BudTx::SetCatalog` keeps one pointer per catalog tag, so a new device holding
only the seed derives the tag, reads `bud_storageGetCatalog`, opens the
catalog and reaches every object.

**Pointers and collections.** `BudTx::SetPointer { tag, object, prev }`
(open from `bud.activation.pointer_1`, 0 on testnet) names the latest of a row
of objects under a tag of the signer's account. The new value names the one
the pointer has, so two devices never lose each other's write; the object is
live and the signer's. The registry keeps the row back to its last whole
value: values 0, 64, 128, … lean on nothing before them. A pointer goes with
the last object it named, and an account keeps at most 1 024. A re-encoded or
replaced value keeps its place in the row under its first commitment.

`BUD-COLLECTION-1` (`crates/bud-core/src/table.rs`) is a table under such a
pointer: a checkpoint holds the whole table, a log what changed since the
value it names. It holds keys and values, or rows. `bud_storageSince` gives a
follower only the logs it lacks, and a cold reader the last checkpoint and
what came after. Unless it is public, a collection is sealed under one key
derived from its name; its tag gives the name away to nobody. `coll share`
publishes that key sealed to each member's receive key, so all of them open
every value, those written later included; taking a member out needs a new
collection. Two devices also sync with no network: `coll have` shows what one
has as a QR code, `coll play` draws only the values after it, `coll take`
reads them.

The node never assembles frames
of an object for a viewer and never holds a sealed object's plaintext: coding
and sealing happen on the client. `every_storage_method_is_answered_by_the_storage_service`
(`src/rpc/method_class.rs`) holds the declared set equal to the service's.

**Guardian shares.** A lost seed loses the data unless the Data Root was
shared out beforehand. `DataRoot::guardian_shares(t, n, fill)` splits the
32-byte root `t`-of-`n` with Shamir over GF(2^8) (the AES field, the same
code as the Key Release Board's mask), and `DataRoot::recover` rebuilds it
from any `t`. A share is 51 bytes: version, threshold, point, value, and the
first 16 bytes of `H("bud/guardian-check/v1", root)`; that check refuses
shares of two roots mixed together and a tampered or short set, which would
otherwise rebuild a wrong root silently. Guardians rebuild the Data Root and
every data key below it; they never rebuild the seed, which the root is a
one-way derivation of, so no guardian set can spend.
`guardians_rebuild_the_data_root_and_never_the_seed` states this, and
`crates/wallet-core/src/data_root.rs` writes the same shares byte for byte
(`guardian_shares_match_the_node_and_rebuild_the_root` pins the node's
vector).

**Device keys.** Each device writes under its own `(device, index)` content
keys and appends only to its own catalog log, so a lost device is dropped by
ceasing to read its log; per-device signing policy belongs to the account
layer, not to the data keys.

## 7. Private files: circles, volumes and the hour seal

What a person keeps for themselves and shares with a few others never appears
on the chain as a file. The chain records sealed volumes of four fixed
lengths, opened with tickets that name nobody, and one root an hour. This
section says what each part is; `docs/OPERATIONS.md` says how a node takes
part.

### What an observer sees

| who | sees | does not see |
|---|---|---|
| the chain and every node | a volume of 64, 512, 4 096 or 262 144 scenes, a random tag, three commitments, an owner of one use | how many files, which, of what kind, whose |
| a holder | sealed symbols | the content, its reader |
| a relay | who asks, how many bytes went by | the question and its answer |
| the node that answers | the question | who asks |
| the board that sells tickets | an account bought tickets of a class | which volume, lane or meter each opened |

What stays visible: an account buys tickets at a certain time, the number of
volumes recorded in an hour, and the sizes. A deck of at least 16 tickets a
class, a rest of one epoch before use, a drawn ticket at each use and a
renewal at a moment of its own in the last 30 days keep a purchase from
being matched to a use; they do not make it impossible when few people use
the network. Members of one circle hold the same circle keys, so inside a
circle a member could write a call or tunnel packet in another's name; the
key tree itself (RFC 9420) is signed by each device.

### Tickets (`crates/bud-core/src/ticket.rs`)

`BuyTickets` pays for up to 64 blinded names of one-time owners. The seven
board members of the season sign them with BLS12-381 without being able to
read them; five answers, unblinded and summed, are a ticket of 49 bytes. The
chain never counts more tickets of a class spent than it sold.

| class | opens | priced on |
|---|---|---|
| `s`, `m`, `l`, `xl` | a volume of 64, 512, 4 096 or 262 144 scenes for 90 days | its bytes, three months kept |
| `carry64m`, `carry4g`, `carry256g` | a meter that pays a relay for so many bytes | its bytes, carried once |
| `lane` | a lane for 90 days | 4 GiB carried once; doubles with every tenth of the network's lanes that is taken |

There are two prices, a terabyte carried and a terabyte kept for a month.
Validators vote for the next season's (`bud tickets price`,
`VoteTicketPrice`).

### Sealed volumes (`crates/bud-core/src/sealed_volume.rs`)

A volume is a sealed BOF-1 object like any other: it is placed, audited and
served unchanged. Inside is a frame with a table of items, each a file with
the NFT it was born with, then their bodies as one QR video. Small files share
a volume; a file for a link has one of its own. `meta_commitment` commits to
the table, so an NFT that leaves its volume shows twelve hashes and nothing of
the others. `bud_storageGetObject` gives a volume's `meta_commitment`.

Three transactions of an account exist beside tickets:
`RegisterSealedVolume` records a volume for a price, `MoveSealedNft` moves an
NFT of it, and `IssueSealedNft` takes one out onto the chain with its birth
epoch. An owner of one use does the same with lane messages and no
account.

### The hour seal (`crates/bud-core/src/lane.rs`, `src/bud/lane/`)

A device lists every piece that leaves it under one root an hour. At the end
of the hour it says one *word* of 75 bytes: owner, place, key, digest. The key
is the next of a hash chain, so it proves the word before it and no signature
is needed. A key leaves the device only when the place before it stands in a
final block. An *act* (record a volume, move a sealed NFT, give a volume up,
bind a meter to a relay) needs a word that announced it, final by then.

Up to 65 536 devices share one relay's lane: a device hands over 32 blinded
bytes and gets back a way to the relay's word, which it checks. An hour in
which nothing left sends a random root. A device whose relay fails it asks
another after ten minutes and then speaks on its own lane.

The words stand beside the witnesses of a block and are pruned with them. The
hours stay: 32 bytes an hour, one tree over all of them, whose root is under
the state root. So `bud receipt <file> --out <receipt>` proves for ever which
hour of the network a file existed by. `bud verify-receipt` checks one against
`--hours-root`; `budlum-light --receipt` takes that root from a finality
certificate.

An owner of one use writes its volume again by recording a new one and giving
the old one up; `ReencodeSealed` and `RollbackReencode` are for objects of an
account.

### Questions and envelopes

`/budlum/bud/relayed/1`: a question is sealed to the X-Wing key of the node
that answers and carried by another. Both ways are padded to a few lengths.
One scene with a short answer is free; more is paid from a meter, 64 steps
long, one key a step. A relay lends one mebibyte before the meter names it in
a final block and after that carries one step ahead of the keys it holds. What
may be asked is `METHODS` in `crates/bud-core/src/relayed.rs`; no method in it
names an account.

An envelope for a device that is off waits thirty days with the five
validators nearest to a tag of its box and the day. The chain hears nothing of
it.

A node writes no sealed object's name into its log and no time at which one
was read. It counts the bytes it served of sealed objects by size class.

### Circles (`crates/bud-circle`)

A circle is a key tree (RFC 9420 with the X-Wing key exchange) and nothing
else: no server, no administrator, no address. Its journal and its files lie
in volumes under tags only its members can compute; the chain's first-come
rule on tags puts them in order. A device taken out has no key of the next
epoch. A deleted file's volume is written anew without it within seven days
and the old volume's key is forgotten by every device.

| lost | what brings it back |
|---|---|
| one device | another device of the person, which takes the lost one out |
| every device | the wallet's 24 words, the recovery sheet with its passphrase, or enough guardians' shares: `bud home restore` |
| the person | the heirs' circle opens the last monthly will after the days of silence the person chose |

Removing a guardian gives the others new shares. The old share still counts
towards the old root: whoever could gather enough old shares can still use
them. `bud guardians remove` says so.

### Reporting a file

`bud report <file> --to <validator>` shows one file: its row, its bytes and
the proof that the volume holds it. The validator's node checks the proof and
keeps the report beside its mail; it judges nothing. The operator reads the
reports with `bud validator reports --dir <mail>.reports` and may decline the
volume with `bud validator decline --object <commitment>` (`DeclineContent`);
its shares are renewed elsewhere.

### Commands

`bud home start` makes a device a home; the work is done by `bud-home`
(`crates/bud-home`), which `bud` finds beside itself or in `BUD_HOME_HELPER`.
It keeps its state in `--home`, `BUD_HOME` or `~/.bud`, sealed under the
device's key, never sees the account key and signs nothing. The Data Root
reaches it on standard input for the commands that need it and is not kept.

| command | what it does |
|---|---|
| `bud home start --key-file <wallet>`, then `--relay <url>=<address>` or `--own <node>` | Makes this device a home. `restore` brings everything back; `way` changes how it reaches the network. |
| `bud circle new\|join\|invite\|remove\|seal-again\|leave\|list` | Circles and their devices. An invitation opens for the device that asked and no other. A device taken out opens nothing written later; `seal-again` writes what this device added before into new volumes as well. |
| `bud file put\|get\|list\|flush\|bin\|restore` | Files of a circle; `bin` keeps one 30 days, `bin --for-good` does not. |
| `bud file grant\|revoke <file> --to <circle>` | Gives a file to another circle. A small file is written into its volume; a large one is shared by its key. |
| `bud file taker`, `bud tickets buy --hand-over <file>`, `bud file hand-over`, `bud file take-over` | Hands a sealed NFT on. The one who takes writes a name, the owner buys a ticket for that file and writes a sealed letter, the taker's device checks every owner since the birth before it takes the file. |
| `bud tick` | Everything that is due: send, read, tidy, renew, seal the hour. Run it at least once an hour while files leave the device. |
| `bud sync <folder>` | A folder and a circle hold the same files. Changed on both sides, both stand. |
| `bud search <words>` | Names and texts, answered on the device. |
| `bud import <archives>`, `bud export <out>` | Google Takeout and iCloud archives, or an edit list; the whole circle as a tar archive. |
| `bud lineage <video>` | Which second came from which second of which file, and the hour each source was sealed. |
| `bud receipt`, `bud verify-receipt` | See the hour seal above. |
| `bud report` | See above. |
| `bud link new\|list\|revoke` | A file for somebody without a wallet: `/c/<tag>#<key>`. The key stays in the browser, which opens the volume itself. `--passphrase-file`, `--days`. Who downloaded the file keeps it. |
| `bud tickets list\|buy\|price` | Tickets in hand, buying them, a validator's price vote. |
| `bud guardians`, `bud sheet`, `bud heirs` | Recovery and inheritance. |
| `bud drive` | The files as a network drive (WebDAV) on this device, and the door for apps. |
| `bud app give\|invite\|take\|list` | A circle of its own for an app; the pass is shown once. |
| `bud air send\|receive` | A file from this screen to a camera with no network. Not sealed: who sees the screen sees the file. |

### Edits (`crates/bud-origin`)

An edit is stored as a record over its sources: a timeline (KMR1), light
(KIK1) and sound (KSC1), all in whole numbers, so every device draws the same
frames. No frame of a source is stored again. A record is packed with its
sources when it is handed on. An edit that only cuts and joins is exported by
copying packets. Lists of other programs (OpenTimelineIO, FCPXML, EDL) become
records; what a list says and a record cannot is named to the person.

### Calls (`crates/bud-call`)

A call goes device to device or through a relay's `/budlum/call/1`, which
copies sealed packets. Every voice packet has one length; a video frame shows
its size in steps of 256 bytes. A recording is the packets that were sent. A
node with `bud-party` keeps its older party calls (section 6).

### RPC of this section

| method | answers |
|---|---|
| `bud_laneSubmit` | takes at most 1 024 lane messages and says what became of each |
| `bud_laneOwner` | an owner by number or by the name its ticket was written to |
| `bud_laneReceipt`, `bud_laneHour` | the network half of a receipt; an hour's way to the newest root |
| `bud_ticketSeason`, `bud_ticketPurchase` | a season's board, keys and prices; a purchase with the board's answers |
| `bud_sealedMove` | the state an owner gave a sealed NFT on to |
| `bud_publicDigestPrefix` | public contents whose digest begins with 20 given bits, so a wallet learns that a file is public without naming it |
| `bud_relayedServers`, `bud_relayed` | who answers sealed questions; passes one on |
| `bud_mailboxPut` | leaves an envelope |
| `bud_meterOpen`, `bud_meterPay` | tells a relay of a meter; pays it |
| `bud_sharedLaneGive`, `bud_sharedLanePlace` | gives a relay an hour's root; the way to its word |
| `bud_listRelays` | validators that offer a relay |

### Tests that state the above

`tests/end_to_end` runs people's homes, relays and validators in one process:
a day of a thousand devices without a transaction
(`a_thousand_devices_live_a_day_without_a_transaction`), a month of two people
whose names, digests and words are then looked for in the chain's state, its
blocks and every line a node could log
(`a_private_month_leaves_only_volumes_on_chain`), a printed receipt read by
cameras, and the hours of an edit's clips. The archives of
`tests/archives.rs` are read from `BUD_ARCHIVES` and `BUD_MESSENGER`; without
them the tests make contents of their own and print `SIMULATION`.
`benches/lane.rs` times the checks of words, acts, tickets and claims.

### Decisions

Where the plan of this section left a choice, or the code showed it wrong,
this is what was built and why.

- **A lane message is not a transaction.** Tickets, volumes, hour roots and
  claims reach a block as lane messages with a state of their own, so no
  account signs them and none pays for them in sight. The header carries
  their roots.
- **Re-encoding is a transaction.** `ReencodeObject` and `ReencodeSealed` change
  a record that already stands, and the first is voted on, so both stay with
  an account.
- **The gate of a kind of volume opens with the chain.** A new chain starts
  under the new rules (`BudParams::NEW_CHAIN`). A chain that already runs
  takes each rule at an epoch governance names, and keeps the old one until
  then.
- **An account can still register an object of its own.** The account path
  serves public objects, sealed objects that hang on an NFT, and a sealed
  volume of somebody who does not mind being named. The lane is the only path
  that names nobody.
- **The black glyph of P2-B has white stripes.** Black stripes on black are no
  stripes: its four shapes were one, and the picture was never read.
- **The machine's copy search never looks further back than its own
  distance.** As written in the plan it could move behind its own marks on
  content of a short period.
- **Messages are deflated before they are sealed.** The envelope still has one
  of the fixed lengths, so the saving tells an observer nothing.
- **Meters follow one another.** A device opens the next one before the last
  is used up, so a relay sees no gap that marks a large transfer.
- **A one-time view is sealed with the secret of its link as well.** The board
  releases to whoever claims first. A stranger can use the view up and reads
  nothing.
- **Presence is a signed checkpoint or a produced block.** With many small
  validators an honest one can go weeks without a block.
- **Tables that a stranger can fill forget.** Replay guards, deliveries, ended
  grants and receipts stay for their time and leave; none refuses for ever.
- **The gallery and the phone apps are not in this repository.** What they
  need from the node, the client library and the camera is here, with its
  tests.
