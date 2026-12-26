# Identity

What a person or an institution can prove with Budlum, and the commands that
do it. The live rehearsal runs every command of this page
(`xtask/tools/src/testnet_rehearsal_identity.rs`).

## Where identities live

A DID (`did:bud:<account>`) and its credentials are written on a chain with
`PoA` consensus: the kind an institution runs for itself
(`config/personas/enterprise-poa.toml`). The public hub refuses `register`,
`issue`, `revoke` and `recover`. It holds what belongs to a hub account:
accounts on other chains and `.bud` names.

The chain holds commitments, never values. The values of a credential stay in
a file on the machine of the person they are about.

A small chain of one authority:

```bash
budlum-core --gen-key authority.key          # prints the authority's address
budlum-core --network=devnet --consensus=poa --role=rpc \
  --genesis-file=genesis.json --validators-file=validators.json \
  --validator-key-file=authority.key
```

`./genesis.json` is `config/devnet-genesis.json` with the authority in
`poa_authorities` and an allocation for every account that pays fees;
`./validators.json` is `{"validators": ["<authority>"]}`. Each command below
takes `--rpc-url` and `--signing-chain-id 45262`.

## A DID

```bash
bud identity register --key-file citizen.key \
  --guardian 0x<a> --guardian 0x<b> --threshold 2 --wait
bud identity resolve --did did:bud:<citizen>
```

The account that registers speaks for the DID; `--method` lists others.

## A credential

The issuer commits to the fields, the subject agrees, the issuer sends:

```bash
bud identity prepare --issuer 0x<registrar> --subject 0x<citizen> \
  --schema civil-registry/v1 --fields fields.json --valid-epochs 500 \
  --out birth.json --openings-out birth-openings.json
bud identity consent --key-file citizen.key --credential birth.json --out consent.json
bud identity issue --key-file registrar.key --credential birth.json --consent consent.json --wait
```

`./fields.json` is an object of texts. `./birth-openings.json` holds the values
and their salts: it goes to the subject alone. A consent counts until the
subject's account sends its next transaction. `bud identity revoke` ends a
credential for good.

## Showing one field to one reader

```bash
bud identity present --key-file citizen.key --template template.txt \
  --openings birth-openings.json --requester 0x<reader> \
  --document-out shown.txt --receipt-out shown.json
bud identity check-presentation --document shown.txt --receipt shown.json --requester 0x<reader>
```

`template.txt` is the document with `{{field}}` where a value belongs. Only
the fields it names are opened. The receipt is signed by an account that speaks
for the subject, and names the reader, the document and the epoch: shown to
somebody else, or beside another text, it proves nothing. The check asks the
chain as it stands now, so a credential that ended or was revoked, and a key
the guardians replaced, make an earlier document worthless.

The receipt holds the salts of what it opens. Whoever has it can try values
until one fits, so keep it as private as the document.

## A lost key

Guardians hand the DID to a new account. Each approval counts in one epoch,
which `--for-epoch` can set ahead, and until the guardian's account sends its
next transaction:

```bash
bud identity approve-recovery --key-file guardian-b.key --subject 0x<citizen> \
  --new-account 0x<new> --for-epoch <n> --out approval.json
bud identity recover --key-file guardian-a.key --subject 0x<citizen> \
  --new-account 0x<new> --approval approval.json --wait
```

The guardian who sends the recovery approves it by sending. From that block on
the old account speaks for the DID no more, and the new one presents its
credentials with `--subject 0x<citizen>`.

## Accounts and names on the hub

```bash
bud identity binding-statement --address 0x<hub account> --account solana:<genesis>:<key>
bud identity bind-account --key-file wallet.key --account solana:<genesis>:<key> \
  --signature <hex> --wait
bud identity unbind-account --key-file wallet.key --account solana:<genesis>:<key> --wait
bud bns dns-bind --key-file wallet.key --name <name>.bud --domain <web domain>
```

The other account signs exactly the statement the first command prints: an
EVM account with a personal signature (EIP-191), a Solana account with its
Ed25519 key. `dns-bind` lists the web domain in the name and prints the `TXT`
record that completes the binding in the domain's zone;
`bud bns dns-check --domain <web domain>` checks both halves.
