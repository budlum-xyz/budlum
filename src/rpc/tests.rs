#[cfg(test)]
mod rpc_tests {
    use crate::chain::blockchain::Blockchain;
    use crate::chain::chain_actor::{ChainActor, ChainHandle};
    use crate::consensus::pow::PoWEngine;
    use crate::core::address::Address;
    use crate::core::transaction::Transaction;
    use crate::data_market::DataAsset;
    use crate::network::node::Node;
    use crate::rpc::api::BudlumApiServer;
    use crate::rpc::server::{RpcMode, RpcSecurityConfig, RpcServer};
    use std::sync::Arc;

    /// The shape a record endpoint keeps: its object or list, or the null that
    /// means "there is no such thing yet". A bare `false` or a number from an
    /// endpoint documented to answer with a record is a node that stopped
    /// answering, and a caller cannot tell that from an empty result.
    fn record_answered(value: &serde_json::Value) -> bool {
        value.is_object() || value.is_array() || value.is_null()
    }

    /// What an uploader commits for `profile` on a new chain.
    fn open_space(profile: &crate::bud::limits::Profile) -> crate::bud::pipeline::SpacePlan {
        let params = crate::bud::params::BudParams::NEW_CHAIN;
        let class = crate::bud::placement::Durability::Kale;
        crate::bud::pipeline::SpacePlan::of(profile, &params, 0, class).unwrap()
    }

    async fn setup() -> (RpcServer, ChainHandle) {
        let consensus = Arc::new(PoWEngine::new(0));
        let blockchain = Blockchain::new(consensus, None, 45262, None);
        setup_with_blockchain(blockchain).await
    }

    async fn setup_with_blockchain(blockchain: Blockchain) -> (RpcServer, ChainHandle) {
        let (chain_actor, chain) = ChainActor::new(blockchain);
        tokio::spawn(async move {
            chain_actor.run().await;
        });
        let node_struct = Node::new(chain.clone()).unwrap();
        let node_client = node_struct.get_client();
        (
            RpcServer::with_security_and_mode(
                chain.clone(),
                node_client,
                RpcSecurityConfig::operator_default(),
                RpcMode::Operator,
            ),
            chain,
        )
    }

    async fn free_loopback() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("an ephemeral loopback port");
        listener.local_addr().expect("the bound socket address")
    }

    async fn request(addr: std::net::SocketAddr, path: &str, headers: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("the server accepted a connection");
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{headers}Connection: close\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("the request was written");
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut response),
        )
        .await
        .expect("the server closed the response")
        .expect("the response was read");
        String::from_utf8(response).expect("the test response is UTF-8")
    }

    /// The whole identity read surface runs against this one fixture: a
    /// registry holding a subject, an issuer, and one issued credential, and
    /// a receipt produced by the presentation engine itself - not a mock of
    /// one. Every refusal asserted below is the engine's own refusal,
    /// surfaced through the RPC layer unchanged.
    fn presentation_fixture() -> (
        crate::registry::IdentityRegistry,
        Address,
        Address,
        crate::registry::PresentationReceipt,
        String,
        [u8; 32],
        crate::registry::CredentialCommitment,
    ) {
        use crate::registry::test_support::{presentation, register, Holder};
        use crate::registry::{
            credential_id, field_commitment, value_digest_of, CredentialCommitment,
            FieldCommitment, IdentityOp, IdentityRegistry, SlotDisclosure,
        };
        let poa = crate::domain::ConsensusKind::PoA;
        // The subject is a wallet account, as `bud wallet create` makes one.
        let mut holder = Holder::new(1);
        let subject = holder.address();
        let issuer = Address::from([2u8; 32]);
        let requester = Address::from([3u8; 32]);
        let mut registry = IdentityRegistry::new();
        register(&mut registry, subject, &[issuer], 0);
        register(&mut registry, issuer, &[], 0);
        let salt = [0xA5u8; 32];
        let credential = CredentialCommitment {
            issuer,
            subject,
            schema: "kyc".to_string(),
            fields: vec![FieldCommitment {
                name: "age".to_string(),
                commitment: field_commitment("kyc", "age", &salt, &value_digest_of("forty-two")),
            }],
            issued_at: 0,
            expires_at: None,
        };
        let id = credential_id(&credential);
        registry
            .apply(
                &poa,
                IdentityOp::Issue {
                    credential: credential.clone(),
                },
                0,
            )
            .expect("issue against the seeded records");
        let (filled, mut receipt) = presentation(
            &registry,
            &requester,
            &subject,
            "age: {{age}}",
            &[SlotDisclosure {
                slot: "age".to_string(),
                credential_id: id,
                field: "age".to_string(),
                value: "forty-two".to_string(),
                salt,
            }],
            0,
        )
        .expect("the fixture must fill");
        holder.say(&mut receipt, 45_262);
        (
            registry, subject, requester, receipt, filled, id, credential,
        )
    }

    #[tokio::test]
    async fn object_layer_reads_answer_absent_and_refuse_malformed_ids() {
        let (server, _chain) = setup().await;

        let charter = server
            .get_charter(u32::MAX)
            .await
            .expect("every u32 is a valid charter lookup");
        assert!(charter.is_null());

        let valid_id = format!("0x{}", hex::encode([0xEEu8; 32]));
        let class = server
            .get_asset_class(valid_id.clone())
            .await
            .expect("a well-formed unknown class id answers null");
        assert!(class.is_null());
        let class_error = server
            .get_asset_class("not-hex".to_owned())
            .await
            .unwrap_err();
        assert_eq!(class_error.code(), -32602);

        let asset = server
            .get_asset(valid_id)
            .await
            .expect("a well-formed unknown asset id answers null");
        assert!(asset.is_null());
        let asset_error = server.get_asset("0x00".to_owned()).await.unwrap_err();
        assert_eq!(asset_error.code(), -32602);
    }

    #[tokio::test]
    async fn bud_identity_resolve_refuses_malformed_and_answers_null_for_absent() {
        let (server, _chain) = setup().await;
        let malformed = server.identity_resolve("did:bud:zz".to_string()).await;
        assert_eq!(malformed.unwrap_err().code(), -32602);
        let absent = server
            .identity_resolve(crate::registry::did_of(&Address::from([9u8; 32])))
            .await
            .expect("a well-formed DID is a question, not an error");
        assert!(
            absent.is_null(),
            "an unknown subject reads as absent: {absent}"
        );
    }

    #[tokio::test]
    async fn bud_identity_resolve_renders_the_record_and_refuses_the_cased_did() {
        let (registry, subject, _requester, _receipt, _filled, _id, _credential) =
            presentation_fixture();
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        blockchain.state.identity = registry.into();
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let value = server
            .identity_resolve(crate::registry::did_of(&subject))
            .await
            .expect("a seeded subject resolves");
        assert_eq!(value["recoveryThreshold"], 1);
        assert_eq!(value["methods"][0]["kind"], "account-policy");
        assert_eq!(value["methods"][0]["liveNow"], true);
        assert!(
            !value["credentialRoot"].is_null(),
            "the issued credential must show up in the subject's record"
        );
        assert_eq!(value["guardians"].as_array().map(Vec::len), Some(1));
        // What a guardian needs to sign an approval the door accepts.
        assert_eq!(value["recoveryNonce"], 0);
        assert_eq!(value["epoch"], 0);

        // The lowercase-only rule is the registry's and the RPC inherits it:
        // an uppercased DID is refused, never normalized into a second key.
        // The cased probe needs an address whose hex carries letters: the
        // fixture subject is [1u8; 32], all digits, so uppercasing *its* DID
        // is a no-op and the old probe accidentally asserted on a valid DID.
        let lettered = Address::from([0xABu8; 32]);
        let upper = crate::registry::did_of(&lettered)
            .to_uppercase()
            .replacen("DID:BUD:", "did:bud:", 1);
        assert_ne!(upper, crate::registry::did_of(&lettered));
        let err = server.identity_resolve(upper).await.unwrap_err();
        assert_eq!(err.code(), -32602);
    }

    /// The statement a remote key signs is built from this answer alone: the
    /// hub account in its canonical form and the number that moves on with
    /// every binding.
    #[tokio::test]
    async fn bud_identity_accounts_answers_what_a_binding_signs_and_refuses_a_bad_address() {
        let (server, _chain) = setup().await;
        let hub = Address::from([0xC3; 32]);
        let value = server
            .identity_accounts(format!("0x{}", hub.to_hex()))
            .await
            .expect("an address without bindings answers");
        assert_eq!(value["nextNonce"], 0);
        let account = value["hubAccount"].as_str().expect("the hub account");
        assert_eq!(value["accounts"][0]["caip10"], account);
        let parsed = crate::unification::interop::AccountId::parse(account).expect("CAIP-10");
        assert_eq!(parsed.address_bytes().expect("bytes"), hub.as_bytes());
        let refused = server
            .identity_accounts("0x12".to_string())
            .await
            .unwrap_err();
        assert_eq!(refused.code(), -32602);
    }

    #[tokio::test]
    async fn bud_identity_credential_verdict_follows_the_registry() {
        let (registry, _subject, _requester, _receipt, _filled, id, _credential) =
            presentation_fixture();
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        blockchain.state.identity = registry.into();
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let value = server
            .identity_credential(format!("0x{}", hex::encode(id)))
            .await
            .expect("a valid id is a question");
        assert_eq!(value["valid"], true);
        assert_eq!(value["schema"], "kyc");
        assert!(value["refusal"].is_null(), "no refusal rides a valid read");
        assert_eq!(value["fields"][0]["name"], "age");

        let unknown = server
            .identity_credential(format!("0x{}", hex::encode([0xEEu8; 32])))
            .await
            .expect("an unknown id is an absent record, not a call error");
        assert!(unknown.is_null());
        let short = server.identity_credential("0x00".to_string()).await;
        assert_eq!(short.unwrap_err().code(), -32602);
    }

    #[tokio::test]
    async fn bud_identity_verify_presentation_binds_and_survives_a_revocation() {
        let (mut registry, _subject, requester, receipt, filled, _id, credential) =
            presentation_fixture();
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        blockchain.state.identity = registry.clone().into();
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let requester_hex = format!("0x{}", requester.to_hex());
        let ok = server
            .identity_verify_presentation(receipt.clone(), requester_hex.clone(), filled.clone())
            .await
            .expect("a good presentation is an answer, not an error");
        assert_eq!(ok["valid"], true);

        // A real subject signature does not make a zero-disclosure receipt
        // credential evidence. This traverses the public RPC -> chain actor ->
        // registry verifier path, not only the helper's unit test.
        let empty_document = "No identity fields";
        let mut empty_receipt = crate::registry::PresentationReceipt {
            requester,
            subject: receipt.subject,
            document_digest: crate::registry::test_support::digest_of(empty_document),
            epoch: 0,
            entries: Vec::new(),
            said: None,
        };
        crate::registry::test_support::Holder::new(1).say(&mut empty_receipt, 45_262);
        let empty = server
            .identity_verify_presentation(
                empty_receipt,
                requester_hex.clone(),
                empty_document.to_string(),
            )
            .await
            .expect("an empty receipt is a validity=false answer, not an RPC error");
        assert_eq!(empty["valid"], false);
        assert!(
            empty["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("opens no credential fields")),
            "the API must refuse a signed receipt without disclosure entries: {empty}"
        );

        let repurposed = server
            .identity_verify_presentation(
                receipt.clone(),
                requester_hex.clone(),
                "age: forty-three".to_string(),
            )
            .await
            .expect("a refusal is still an answer");
        assert_eq!(repurposed["valid"], false);
        assert!(
            repurposed["reason"]
                .as_str()
                .is_some_and(|r| r.contains("different document")),
            "the engine's own WrongDocument words, verbatim: {repurposed}"
        );

        let malformed_request = server
            .identity_verify_presentation(
                receipt.clone(),
                "not-an-address".to_string(),
                filled.clone(),
            )
            .await;
        assert_eq!(malformed_request.unwrap_err().code(), -32602);

        // The revocation door: the SAME receipt against a registry that has
        // revoked in the meantime must turn yesterday's acceptance into
        // today's refusal - that is the point of the read path existing at
        // all, and it is the engine's rule, not an RPC-side opinion.
        registry
            .apply(
                &crate::domain::ConsensusKind::PoA,
                crate::registry::IdentityOp::Revoke {
                    credential: credential.clone(),
                },
                0,
            )
            .expect("the issuer revokes its own credential");
        let consensus = Arc::new(PoWEngine::new(0));
        let mut revoked_chain = Blockchain::new(consensus, None, 45262, None);
        revoked_chain.state.identity = registry.into();
        let (revoked_server, _chain) = setup_with_blockchain(revoked_chain).await;
        let after = revoked_server
            .identity_verify_presentation(receipt, requester_hex, filled)
            .await
            .expect("revocation is an answer");
        assert_eq!(after["valid"], false);
        assert!(
            after["reason"]
                .as_str()
                .is_some_and(|r| r.contains("is not usable")),
            "the CredentialNotValid frame must survive: {after}"
        );
    }

    /// `bud_estimateGas` must answer with a number this chain would charge.
    ///
    /// It returned the literal `21000` for every transaction type. That is
    /// Ethereum's transfer intrinsic; this chain has no gas metering at all.
    /// The live protocol is a flat fee - `validate_transaction` rejects
    /// `fee < base_fee`, rejects a divergent `max_fee`, rejects any
    /// `priority_fee` - so `21000` was not an estimate of anything.
    ///
    /// Canary: restore `Ok(Self::to_hex(21000))` and this fails, because the
    /// Devnet base fee is 1.
    #[tokio::test]
    async fn estimate_gas_returns_the_flat_fee_floor_not_an_ethereum_constant() {
        let (server, chain) = setup().await;

        let mut tx = Transaction::new_with_chain_id(
            Address::from([1u8; 32]),
            Address::from([2u8; 32]),
            100,
            0, // no fee set: the caller is asking what the floor is
            0,
            vec![],
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();

        let estimate = server.estimate_gas(tx).await.unwrap();
        let value = u64::from_str_radix(estimate.trim_start_matches("0x"), 16).unwrap();

        let base_fee = chain.get_base_fee().await;
        assert_eq!(
            value, base_fee,
            "the estimate must be the fee floor the chain enforces, not 21000"
        );
        assert_ne!(
            value, 21_000,
            "21000 is Ethereum's number, not this chain's"
        );
    }

    /// The actor must see sender and payload, not only type and amount:
    /// subsequent governance proposals in one epoch require a higher fee.
    /// Quoting `base_fee` alone would leave a wallet signing a rejected vote.
    #[tokio::test]
    async fn estimate_gas_includes_escalating_governance_proposal_fee() {
        use crate::core::governance::ProposalType;
        use crate::core::transaction::TransactionType;

        let proposer = Address::from([23u8; 32]);
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        blockchain.state.base_fee = 7;
        blockchain
            .state
            .governance
            .create_proposal(proposer, ProposalType::ChangeBaseFee(100), 0, 10)
            .expect("one earlier proposal doubles this sender's fee");
        assert_eq!(
            blockchain.state.required_governance_proposal_fee(&proposer),
            14
        );
        let (server, _) = setup_with_blockchain(blockchain).await;

        let mut vote = Transaction::new_with_chain_id(
            proposer,
            Address::zero(),
            0,
            0,
            0,
            vec![42; 10],
            45262,
            TransactionType::Vote,
        );
        vote.hash = vote.calculate_hash();
        let quote = server.estimate_gas(vote.clone()).await.unwrap();
        assert_eq!(
            u64::from_str_radix(quote.trim_start_matches("0x"), 16).unwrap(),
            14
        );

        vote.data.truncate(9); // ordinary ballot, not a proposal
        vote.hash = vote.calculate_hash();
        let ballot_quote = server.estimate_gas(vote).await.unwrap();
        assert_eq!(
            u64::from_str_radix(ballot_quote.trim_start_matches("0x"), 16).unwrap(),
            7
        );
    }

    /// A caller that already priced its transaction above the floor gets its
    /// Own fee back - that is what will be charged, since the flat-fee protocol
    /// Takes `tx.fee` verbatim once it clears `base_fee`.
    #[tokio::test]
    async fn estimate_gas_ok_reflects_a_fee_the_caller_already_set() {
        let (server, chain) = setup().await;
        let base_fee = chain.get_base_fee().await;
        let chosen = base_fee + 500;

        let mut tx = Transaction::new_with_chain_id(
            Address::from([3u8; 32]),
            Address::from([4u8; 32]),
            100,
            chosen,
            0,
            vec![],
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();

        let estimate = server.estimate_gas(tx).await.unwrap();
        let value = u64::from_str_radix(estimate.trim_start_matches("0x"), 16).unwrap();
        assert_eq!(
            value, chosen,
            "a fee above the floor is charged as-is, so it is the estimate"
        );
    }

    /// The estimate must not vary by transaction type, because the charge does
    /// Not. A schedule-based answer would price these three differently and be
    /// Wrong three times.
    #[tokio::test]
    async fn estimate_gas_is_the_same_for_every_transaction_type() {
        use crate::core::transaction::TransactionType;
        let (server, chain) = setup().await;
        let base_fee = chain.get_base_fee().await;

        for tx_type in [
            TransactionType::Transfer,
            TransactionType::Stake,
            TransactionType::ContractCall,
        ] {
            let mut tx = Transaction::new_with_chain_id(
                Address::from([5u8; 32]),
                Address::zero(),
                1,
                0,
                0,
                vec![],
                45262,
                tx_type.clone(),
            );
            tx.hash = tx.calculate_hash();
            let estimate = server.estimate_gas(tx).await.unwrap();
            let value = u64::from_str_radix(estimate.trim_start_matches("0x"), 16).unwrap();
            assert_eq!(
                value, base_fee,
                "flat fee means one answer for {tx_type:?}, not a per-type schedule"
            );
        }
    }

    /// `bud_gasPrice` and `bud_estimateGas` must agree on the floor. They are
    /// The two numbers a wallet combines, and they were sourced from different
    /// Places - one from the live chain, one from a constant.
    #[tokio::test]
    async fn gas_price_ok_agrees_with_estimate_gas() {
        let (server, _) = setup().await;

        let price = server.gas_price().await.unwrap();
        let price = u64::from_str_radix(price.trim_start_matches("0x"), 16).unwrap();

        let mut tx = Transaction::new_with_chain_id(
            Address::from([6u8; 32]),
            Address::from([7u8; 32]),
            1,
            0,
            0,
            vec![],
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();
        let estimate = server.estimate_gas(tx).await.unwrap();
        let estimate = u64::from_str_radix(estimate.trim_start_matches("0x"), 16).unwrap();

        assert_eq!(
            price, estimate,
            "the advertised price and the estimated cost must come from the same source"
        );
    }

    #[tokio::test]
    async fn rpc_discover_answers_the_openrpc_document() {
        let (server, _) = setup().await;
        let doc = server.rpc_discover().await.unwrap();
        assert_eq!(doc["openrpc"], crate::rpc::openrpc::OPENRPC_VERSION);
        assert!(doc["methods"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "rpc.discover"));
    }

    #[tokio::test]
    async fn test_rpc_chain_info() {
        let (server, _) = setup().await;
        let chain_id = server.chain_id().await.unwrap();
        println!("bud_chainId: {chain_id}");
        assert_eq!(
            chain_id,
            format!("0x{:x}", crate::core::transaction::DEFAULT_CHAIN_ID)
        );
    }

    #[tokio::test]
    async fn test_rpc_block_methods() {
        let (server, bc) = setup().await;
        let block_number = server.block_number().await.unwrap();
        println!("bud_blockNumber: {block_number}");

        assert_eq!(block_number, "0x0");

        let genesis = bc.get_block(0).await.unwrap();
        let genesis_hash = genesis.hash.clone();
        let hex_genesis_hash = if genesis_hash.starts_with("0x") {
            genesis_hash
        } else {
            format!("0x{genesis_hash}")
        };

        let block_by_hash = server
            .get_block_by_hash(hex_genesis_hash.clone())
            .await
            .unwrap();
        println!(
            "bud_getBlockByHash: {}",
            serde_json::to_string_pretty(&block_by_hash).unwrap()
        );
        assert_eq!(block_by_hash["hash"], hex_genesis_hash);
        assert!(block_by_hash["parentHash"]
            .as_str()
            .unwrap()
            .starts_with("0x"));

        let block_by_num = server.get_block_by_number(0).await.unwrap();
        assert_eq!(block_by_num["hash"], hex_genesis_hash);

        let missing_block = server.get_block_by_number(999).await.unwrap();
        assert!(missing_block.is_null());
    }

    #[tokio::test]
    async fn test_rpc_account_methods() {
        let (server, bc) = setup().await;
        let addr = Address::from_hex(&"01".repeat(32)).unwrap();
        bc.fund_development_account(&addr)
            .await
            .expect("devnet faucet");

        let balance = server.get_balance(addr.to_string()).await.unwrap();
        println!("bud_getBalance: {balance}");
        assert_eq!(balance, "0x3b9aca00");
    }

    #[tokio::test]
    async fn test_rpc_transaction_methods() {
        let (server, bc) = setup().await;
        let keypair = crate::crypto::primitives::KeyPair::generate().unwrap();
        let from = Address::from(keypair.public_key_bytes());

        bc.credit_development_account(&from, 1000)
            .await
            .expect("devnet credit");

        let bob = Address::from_hex(&"02".repeat(32)).unwrap();
        let mut tx = Transaction::new(from, bob, 100, vec![]);
        tx.fee = 1;
        tx.sign(&keypair);
        let hex_tx_hash = format!("0x{}", tx.hash);

        server.send_raw_transaction(tx.clone()).await.unwrap();

        let retrieved_tx = server
            .get_transaction_by_hash(hex_tx_hash.clone())
            .await
            .unwrap();
        println!(
            "bud_getTransactionByHash: {}",
            serde_json::to_string_pretty(&retrieved_tx).unwrap()
        );
        assert_eq!(retrieved_tx["hash"], hex_tx_hash);
        assert!(retrieved_tx["signature"]
            .as_str()
            .unwrap()
            .starts_with("0x"));

        let receipt = server
            .get_transaction_receipt(hex_tx_hash.clone())
            .await
            .unwrap();
        // A second read of the same pending receipt answers the same way.
        let again = server
            .get_transaction_receipt(hex_tx_hash.clone())
            .await
            .expect("a pending receipt query must not error");
        assert_eq!(again, receipt);
        println!(
            "bud_getTransactionReceipt (pending): {}",
            serde_json::to_string_pretty(&receipt).unwrap()
        );

        assert!(receipt.is_null());
    }

    #[tokio::test]
    async fn test_rpc_error_cases() {
        let (server, _) = setup().await;

        let alice = Address::zero();
        let bob = Address::zero();
        let tx = Transaction::new(alice, bob, 100, vec![]);
        let result = server.send_raw_transaction(tx).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code(), -32602);
        assert!(
            !err.message().is_empty(),
            "an invalid-params refusal must carry a reason"
        );
        println!("Error Case (Invalid Params): {err}");
    }

    #[tokio::test]
    async fn test_rpc_tx_precheck() {
        let (server, bc) = setup().await;
        let keypair = crate::crypto::primitives::KeyPair::generate().unwrap();
        let from = Address::from(keypair.public_key_bytes());

        let bob = Address::from_hex(&"02".repeat(32)).unwrap();
        let mut tx = Transaction::new(from, bob, 100, vec![]);
        tx.fee = 1;
        let precheck = server.tx_precheck(tx.clone()).await.unwrap();
        println!(
            "bud_txPrecheck (no sig): {}",
            serde_json::to_string_pretty(&precheck).unwrap()
        );
        assert_eq!(precheck["accepted"], false);
        assert!(precheck["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "invalid_signature"));

        bc.credit_development_account(&from, 1000)
            .await
            .expect("devnet credit");

        let precheck2 = server.tx_precheck(tx.clone()).await.unwrap();
        assert_eq!(precheck2["accepted"], false);

        tx.sign(&keypair);
        let precheck3 = server.tx_precheck(tx).await.unwrap();
        println!(
            "bud_txPrecheck (with sig): {}",
            serde_json::to_string_pretty(&precheck3).unwrap()
        );
        assert_eq!(precheck3["accepted"], true);
    }

    /// Any account registers a `PoW` domain with a work floor of its choice, up
    /// to 128 bits. A floor above 64 bits made `json!` panic, and with it
    /// every read of the domain list.
    #[tokio::test]
    async fn a_work_floor_wider_than_a_json_number_reads_back() {
        let mut domain = crate::domain::default_domain(
            7,
            crate::domain::ConsensusKind::PoW,
            45262,
            "pow-header-chain-v1",
            1,
        );
        let floor = 6u128 << 64;
        domain
            .pow_parameters
            .as_mut()
            .expect("a work domain")
            .min_cumulative_work = floor;
        let mut blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        blockchain
            .register_consensus_domain(domain.clone())
            .expect("registers");
        let ed25519 = crate::crypto::scheme::SchemeId::ED25519.0;
        blockchain.state.scheme_registry =
            crate::crypto::scheme::SchemeStatusRegistry::with_disabled(&[ed25519]).expect("listed");
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let listed = server.get_consensus_domains().await.expect("the list");
        let row = listed
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["domainId"] == 7))
            .expect("domain 7");
        assert_eq!(
            row["powParameters"]["min_cumulative_work"],
            format!("0x{floor:x}")
        );

        let info = server.get_domain_info(7).await.expect("the domain");
        // The operator bond is a deposit: no part of it is called slashable,
        // and without an installed ceiling no bridge window is open.
        assert_eq!(
            info["economicSecurity"],
            serde_json::json!({
                "operatorBondAtoms": domain.operator_bond.to_string(),
                "slashableBondAtoms": "0",
                "bridgeWindowCeilingAtoms": "0",
            })
        );
        assert!(domain.operator_bond > 0, "a bond that could be miscounted");
        assert_eq!(info["signerSetChanges"], "0x0");
        assert!(info["admittedAuthorities"].is_null(), "no admins");
        let record: crate::domain::ConsensusDomain =
            serde_json::from_str(info["record"].as_str().expect("a record")).expect("reads back");
        assert_eq!(record, domain);

        // The answer is what a producer and the author of a set change read:
        // with the schemes whose signature half has to stay zero.
        let read = crate::domain::follow::HubDomain::from_info(&info).expect("reads");
        assert_eq!((read.record, read.set_changes), (domain, 0));
        assert!(read.admitted.is_none());
        assert_eq!(read.schemes.disabled(), [ed25519]);
        for field in [
            "record",
            "disabledSchemes",
            "admittedAuthorities",
            "signerSetChanges",
            "zkState",
        ] {
            let mut partial = info.clone();
            partial.as_object_mut().expect("an object").remove(field);
            assert!(
                crate::domain::follow::HubDomain::from_info(&partial).is_err(),
                "an answer without {field} is not read as if it had none"
            );
        }
    }

    #[tokio::test]
    async fn test_rpc_settlement_methods() {
        let domain = crate::domain::default_domain(
            1,
            crate::domain::ConsensusKind::PoW,
            45262,
            "pow-header-chain-v1",
            1,
        );
        // a domain registers in block (`SettlementTx::RegisterDomain`);
        // the fixture writes the registry before the actor starts.
        let mut blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        blockchain
            .register_consensus_domain(domain.clone())
            .unwrap();
        crate::cross_domain::bridge_tx::install_test_ceiling(&mut blockchain.state, 1);
        let (server, chain) = setup_with_blockchain(blockchain).await;

        let mut block = crate::core::block::Block::new(1, "aa".repeat(32), vec![]);
        block.timestamp = 1234;
        block.state_root = "11".repeat(32);
        block.tx_root = block.calculate_tx_root();
        block.hash = block.calculate_hash();
        let commitment =
            crate::domain::DomainCommitment::from_block(&domain, &block, [2u8; 32], [3u8; 32], 0)
                .unwrap();
        chain
            .submit_domain_commitment(commitment.clone())
            .await
            .unwrap();
        // A commitment accepted through the test-only compatibility shim is
        // not a checkpoint block. The preview is readable, but it must not be
        // exposed as a committed global header or survive as one in the RPC.
        let preview = chain.build_global_header(None).await.unwrap();

        let info = server.get_settlement_info().await.unwrap();
        assert_eq!(info["globalHeight"], 0);
        assert_eq!(info["domainCommitmentCount"], 1);
        assert_eq!(info["proofMarketActiveTasks"], 0);
        assert_eq!(info["proofMarketPendingReceipts"], 0);
        assert_eq!(info["proofMarketEscrowedCreators"], 0);
        assert!(info["proofMarketRoot"].is_string());
        assert!(info["latestGlobalHash"].is_null());
        assert_eq!(
            info["pendingGlobalHash"],
            format!("0x{}", preview.calculate_hash())
        );

        let header = server.get_global_header(0).await.unwrap();
        assert!(header.is_null(), "uncommitted previews must not be served");

        let missing = server.get_global_header(999).await.unwrap();
        assert!(missing.is_null());

        let commitments = server.get_domain_commitments().await.unwrap();
        let commitments = commitments.as_array().unwrap();
        assert_eq!(commitments.len(), 1);
        assert_eq!(commitments[0]["domainId"], 1);
        assert_eq!(
            commitments[0]["domainBlockHash"],
            format!("0x{}", hex::encode(commitment.domain_block_hash))
        );

        let domains = server.get_consensus_domains().await.unwrap();
        assert_eq!(domains.as_array().unwrap().len(), 1);
        assert_eq!(domains[0]["domainId"], 1);

        // One commitment by (domain, height), with its registry proof; a
        // height nothing was accepted at is refused.
        let one = server
            .get_domain_commitment(1, commitment.domain_height)
            .await
            .expect("an accepted commitment is served with its proof");
        assert_eq!(one["commitment"]["domainId"], 1);
        assert!(one["registryRoot"].is_string());
        assert!(server
            .get_domain_commitment(1, commitment.domain_height + 1_000)
            .await
            .is_err());

        // The bridge guard of a domain with a ceiling, and a refusal for a
        // domain the guard holds no record for.
        let guard = server
            .get_bridge_guard(1)
            .await
            .expect("an installed ceiling is readable");
        assert_eq!(guard["status"]["state"], "active");
        assert!(server.get_bridge_guard(77).await.is_err());

        let poa_domain = crate::domain::default_domain(
            2,
            crate::domain::ConsensusKind::PoA,
            1338,
            "poa-authority-quorum",
            0,
        );
        let refused = server
            .register_consensus_domain(poa_domain)
            .await
            .expect_err("out-of-block domain registration is refused");
        assert!(
            refused.message().contains("SettlementTx::RegisterDomain"),
            "the refusal names the transaction door: {}",
            refused.message()
        );
        assert_eq!(
            server
                .get_consensus_domains()
                .await
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let mut block2 = block.clone();
        block2.index = 2;
        block2.previous_hash = block.hash.clone();
        block2.hash = block2.calculate_hash();
        let raw_commitment =
            crate::domain::DomainCommitment::from_block(&domain, &block2, [4u8; 32], [5u8; 32], 1)
                .unwrap();
        let raw_err = server
            .submit_domain_commitment(raw_commitment.clone())
            .await
            .unwrap_err();
        assert!(raw_err
            .message()
            .contains("Raw domain commitment submission is disabled"));

        let raw_rejected_commitments = server.get_domain_commitments().await.unwrap();
        assert_eq!(raw_rejected_commitments.as_array().unwrap().len(), 1);

        let new_commitment =
            crate::domain::DomainCommitment::from_block(&domain, &block2, [4u8; 32], [5u8; 32], 1)
                .unwrap();
        let mut new_commitment = new_commitment;
        // PoW head must show difficulty bits; work floor is 1000/conf.
        let mut pow_hash = [0u8; 32];
        pow_hash[1] = 0x0f;
        new_commitment.domain_block_hash = pow_hash;
        let proof2 = crate::domain::FinalityProof::PoWHeaderChain { headers: vec![] };
        new_commitment.finality_proof_hash = crate::domain::hash_finality_proof(&proof2).unwrap();
        let result = server
            .submit_verified_domain_commitment(crate::domain::VerifiedDomainCommitment {
                commitment: new_commitment.clone(),
                proof: proof2,
            })
            .await;
        // Legacy PoW finality retired - valid-looking PoW
        // Proofs now reject. Previously this finalized successfully.
        assert!(result.is_err(), "D3: legacy self-declared PoW must reject");

        let commitments2 = server.get_domain_commitments().await.unwrap();
        assert_eq!(commitments2.as_array().unwrap().len(), 1);

        let mut block3 = block.clone();
        block3.index = 3;
        block3.previous_hash = block2.hash.clone();
        block3.hash = block3.calculate_hash();
        let mut verified_commitment =
            crate::domain::DomainCommitment::from_block(&domain, &block3, [6u8; 32], [7u8; 32], 2)
                .unwrap();
        let mut pow_hash2 = [0u8; 32];
        pow_hash2[1] = 0x0f;
        verified_commitment.domain_block_hash = pow_hash2;
        let proof = crate::domain::FinalityProof::PoWHeaderChain { headers: vec![] };
        verified_commitment.finality_proof_hash =
            crate::domain::hash_finality_proof(&proof).unwrap();
        let verified_payload = crate::domain::VerifiedDomainCommitment {
            commitment: verified_commitment.clone(),
            proof,
        };
        let verified_result = server
            .submit_verified_domain_commitment(verified_payload)
            .await;
        // Legacy PoW finality retired - must reject.
        assert!(
            verified_result.is_err(),
            "D3: legacy self-declared PoW must reject"
        );

        let mut block4 = block.clone();
        block4.index = 4;
        let weak_proof = crate::domain::FinalityProof::PoWHeaderChain { headers: vec![] };
        let mut weak_commitment =
            crate::domain::DomainCommitment::from_block(&domain, &block4, [8u8; 32], [9u8; 32], 3)
                .unwrap();
        weak_commitment.finality_proof_hash =
            crate::domain::hash_finality_proof(&weak_proof).unwrap();
        let weak_payload = crate::domain::VerifiedDomainCommitment {
            commitment: weak_commitment,
            proof: weak_proof,
        };
        assert!(server
            .submit_verified_domain_commitment(weak_payload)
            .await
            .is_err());

        let commitments3 = server.get_domain_commitments().await.unwrap();
        assert_eq!(commitments3.as_array().unwrap().len(), 1);

        // The relayed submit path requires the sender to be an active relayer.
        // Bonding on this node alone would change the registry outside a
        // block, so the RPC door refuses and names the transaction that does
        // the work. The test bonds the relayer directly in the
        // chain state it owns - the same row a signed RoleBond transaction
        // would write inside block execution - and then uses it as the
        // message sender.
        // The message envelope is signed: the V4 address IS the
        // Ed25519 public key, so the relayer is derived from the key that
        // signs.
        let relayer_keys = crate::crypto::primitives::KeyPair::generate().unwrap();
        let relayer = Address::from(relayer_keys.public_key_bytes());
        chain
            .credit_development_account(&relayer, 5_000)
            .await
            .expect("devnet credit");
        let bond_refusal = server
            .registry_bond_relayer(format!("0x{}", relayer.to_hex()), 2_000)
            .await
            .expect_err("out-of-block relayer bonding is refused");
        assert!(
            bond_refusal
                .message()
                .contains("signed RoleBond transaction with role 3"),
            "the refusal names the transaction door: {}",
            bond_refusal.message()
        );

        let mut cross_domain_msg = crate::cross_domain::CrossDomainMessage::new(
            crate::cross_domain::message::CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height: 10,
                event_index: 0,
                nonce: 42,
                sender: relayer,
                recipient: Address::zero(),
                payload_hash: [9u8; 32],
                kind: crate::cross_domain::MessageKind::BridgeLock,
                expiry_height: 100,
            },
        );
        cross_domain_msg.sign_sender_ed25519(&relayer_keys);

        // The relay is a transaction now: the RPC method registers nothing
        // itself, so it refuses and names the transaction door that does the
        // work. The door is out-of-block registration, refused for every
        // caller - on this PoW chain without a signer just as on any other.
        let signerless = server
            .submit_cross_domain_message(cross_domain_msg.clone())
            .await
            .expect_err("out-of-block message registration is refused");
        assert!(
            signerless
                .message()
                .contains("Out-of-block cross-domain message registration")
                && signerless.message().contains("RelayCrossDomainMessage"),
            "the refusal names the transaction door: {}",
            signerless.message()
        );

        // The relay travels as a signed transaction: `message_registry` is
        // in the state root, so nothing is registered until a block carries
        // it. The chain below holds a signer, so the transaction can be
        // built at all - but the door above stays shut either way.
        let node_keys = crate::crypto::primitives::KeyPair::generate().unwrap();
        let node_addr = Address::from(node_keys.public_key_bytes());
        let node_signer = Arc::new(crate::crypto::signer::KeyPairSigner::new(node_keys));
        let mut relay_bc = Blockchain::new(
            Arc::new(crate::consensus::pos::PoSEngine::with_signer(
                crate::consensus::pos::PoSConfig::default(),
                None,
                node_signer.clone(),
            )),
            None,
            45262,
            None,
        );
        relay_bc.state.add_balance(&relayer, 5_000);
        relay_bc
            .state
            .bond_relayer(&relayer, 2_000)
            .expect("the relayer bonds");
        relay_bc.state.add_balance(&node_addr, 5_000);
        relay_bc.state.add_balance(&relayer, 100_000_000);
        let (relay_server, relay_chain) = setup_with_blockchain(relay_bc).await;
        // The relayed message is carried by a signed transaction whose
        // signer is the message sender (the V4 address IS the
        // Ed25519 public key) and an active relayer. The direct RPC door
        // stays shut; the transaction path is the one that works.
        let base_fee = relay_chain.get_base_fee().await;
        let mut relay_tx = crate::core::transaction::Transaction::new_with_chain_id(
            relayer,
            Address::zero(),
            0,
            base_fee,
            0,
            Vec::new(),
            relay_chain.get_chain_id().await,
            crate::core::transaction::TransactionType::RelayCrossDomainMessage(
                cross_domain_msg.clone(),
            ),
        );
        relay_tx.sign(&relayer_keys);
        relay_chain
            .add_transaction(relay_tx)
            .await
            .expect("the relay is queued as a transaction");
        assert_eq!(
            relay_chain.get_mempool_size().await,
            1,
            "the relay is queued as a transaction"
        );
        let queued = relay_server
            .get_cross_domain_message(format!("0x{}", hex::encode(cross_domain_msg.message_id)))
            .await
            .expect("the read answers");
        assert!(
            queued.is_null(),
            "registration needs a block: the queued relay is not in the state root: {queued}"
        );

        let asset_id = crate::cross_domain::AssetId([42u8; 32]);
        let refused = server
            .register_bridge_asset(asset_id, 1)
            .await
            .expect_err("out-of-block bridge asset registration is refused");
        assert!(
            refused.message().contains("BridgeTx::RegisterAsset"),
            "the refusal names the transaction door: {}",
            refused.message()
        );

        // (security audit) the bridge-lock → mint → burn → unlock
        // Happy path is exercised by `src/tests/bridge_lifecycle.rs` (an
        // integration test against the internal `Blockchain` API), not via
        // RPC. The RPC `bud_lockBridgeTransfer` is removed because it
        // allowed unauthenticated permanent DoS of any `asset_id`.
        //
        // What this RPC test still proves: domain registration, weak-proof
        // rejection, the relayed submit path with its active-relayer gate,
        // and the global-header refusal/read surface - the full settlement
        // surface minus the deprecated `lock_bridge_transfer` flow.
        let _ = Address::from([11u8; 32]);
        let _ = Address::from([12u8; 32]);

        // /: the global header is built in block at every
        // finality checkpoint. Sealing one from RPC is refused and names the
        // read methods, and the read method answers.
        let refused = server
            .seal_global_header()
            .await
            .expect_err("sealing a global header out of block is refused");
        assert!(
            refused.message().contains("bud_getGlobalHeader"),
            "the refusal names the read method: {}",
            refused.message()
        );
        assert!(server.get_global_header(1).await.is_ok());
    }

    /// /: the external-domain writes are `ExternalDomain`
    /// transactions applied in block. Their operator RPCs refuse and name
    /// the transaction; prover slashing is closed and says why. Nothing is
    /// registered.
    #[tokio::test]
    async fn the_external_domain_write_rpcs_refuse_and_name_their_doors() {
        let (server, _bc) = setup().await;
        let key = format!("0x{}", "11".repeat(32));
        let refusals = [
            (
                server
                    .register_external_domain(serde_json::json!({}))
                    .await
                    .expect_err("registration is a transaction"),
                "ExternalDomainTx::Register",
            ),
            (
                server
                    .submit_external_evidence(serde_json::json!({}))
                    .await
                    .expect_err("evidence is a transaction"),
                "ExternalDomainTx::SubmitEvidence",
            ),
            (
                server
                    .readmit_external_domain(key.clone(), "recovered".to_string())
                    .await
                    .expect_err("readmission is a transaction"),
                "ExternalDomainTx::Readmit",
            ),
            (
                server
                    .schedule_external_fork(key.clone(), 2, 3, 500, 10)
                    .await
                    .expect_err("a fork is a transaction"),
                "ExternalDomainTx::ScheduleFork",
            ),
            (
                server
                    .bond_external_prover(serde_json::json!({}))
                    .await
                    .expect_err("a prover bond is a transaction"),
                "ExternalDomainTx::BondProver",
            ),
            (
                server
                    .set_external_quorum_policy(serde_json::json!({}))
                    .await
                    .expect_err("a quorum policy is a transaction"),
                "ExternalDomainTx::SetQuorumPolicy",
            ),
            (
                server
                    .slash_external_prover(serde_json::json!({}))
                    .await
                    .expect_err("prover slashing is closed"),
                "no proof that an accepted attestation was false",
            ),
        ];
        for (err, needle) in refusals {
            assert!(
                err.message().contains(needle),
                "the refusal names {needle}: {}",
                err.message()
            );
        }
        let domains = server.get_external_domains().await.unwrap();
        assert_eq!(domains["domains"], serde_json::json!([]));
    }

    /// The operator-only admin surface refuses on a public listener: the
    /// mode gate runs before any peer-state work and answers with the
    /// static -32004 string shared by every admin endpoint, so clients do
    /// not learn whether the peer id was valid or the peer even exists.
    #[tokio::test]
    async fn rpc_tests_admin_ban_refused_on_public_listener() {
        let consensus = Arc::new(PoWEngine::new(0));
        let blockchain = Blockchain::new(consensus, None, 45264, None);
        let (chain_actor, chain) = ChainActor::new(blockchain);
        tokio::spawn(async move {
            chain_actor.run().await;
        });
        let node_struct = Node::new(chain.clone()).unwrap();
        let node_client = node_struct.get_client();
        let public_server = RpcServer::with_security_and_mode(
            chain.clone(),
            node_client,
            RpcSecurityConfig::operator_default(),
            RpcMode::Public,
        );
        let refused = public_server
            .admin_ban_peer("12D3KooWanything".to_string())
            .await
            .expect_err("public listener must refuse the operator-only method");
        assert_eq!(refused.code(), -32004);
        let refused_rotate = public_server
            .admin_update_sentries(vec![])
            .await
            .expect_err("public listener must refuse bud_adminUpdateSentries");
        assert_eq!(refused_rotate.code(), -32004);
        let refused_status = public_server
            .admin_sentry_status()
            .await
            .expect_err("public listener must refuse bud_adminSentryStatus");
        assert_eq!(refused_status.code(), -32004);
    }

    /// Every operator-gated mutating method answers -32004 on a public
    /// listener, before any argument is parsed or any state is touched.
    #[tokio::test]
    async fn rpc_tests_operator_methods_refused_on_public_listener() {
        let consensus = Arc::new(PoWEngine::new(0));
        let blockchain = Blockchain::new(consensus, None, 45265, None);
        let (chain_actor, chain) = ChainActor::new(blockchain);
        tokio::spawn(async move {
            chain_actor.run().await;
        });
        let node_struct = Node::new(chain.clone()).unwrap();
        let node_client = node_struct.get_client();
        let public_server = RpcServer::with_security_and_mode(
            chain.clone(),
            node_client,
            RpcSecurityConfig::operator_default(),
            RpcMode::Public,
        );
        let address = format!("0x{}", "01".repeat(32));
        let codes = [
            public_server
                .register_external_domain(serde_json::json!({}))
                .await
                .expect_err("registerExternalDomain")
                .code(),
            public_server
                .registry_bond_relayer(address.clone(), 1)
                .await
                .expect_err("registryBondRelayer")
                .code(),
            public_server
                .registry_bond_prover(address, 1)
                .await
                .expect_err("registryBondProver")
                .code(),
            public_server
                .request_prune(None)
                .await
                .expect_err("requestPrune")
                .code(),
            public_server
                .seal_global_header()
                .await
                .expect_err("sealGlobalHeader")
                .code(),
        ];
        assert_eq!(codes, [-32004; 5]);
    }

    /// On an operator listener the peer-id format is validated before any
    /// work is handed to the node: a syntactically empty id stops at
    /// -32602 and the mode gate did not fire, proving validation order
    /// (mode check, then format check) end to end.
    #[tokio::test]
    async fn rpc_tests_admin_ban_validates_peer_id_on_operator_listener() {
        let (server, _chain) = setup().await;
        let empty = server
            .admin_ban_peer(String::new())
            .await
            .expect_err("empty peer id must fail format validation");
        assert_eq!(empty.code(), -32602);
    }

    /// The external evidence intake carries an unsigned submitter, so the
    /// public listener must refuse it before the payload is even parsed.
    #[tokio::test]
    async fn rpc_tests_submit_external_evidence_refused_on_public_listener() {
        let consensus = Arc::new(PoWEngine::new(0));
        let blockchain = Blockchain::new(consensus, None, 45265, None);
        let (chain_actor, chain) = ChainActor::new(blockchain);
        tokio::spawn(async move {
            chain_actor.run().await;
        });
        let node_struct = Node::new(chain.clone()).unwrap();
        let node_client = node_struct.get_client();
        let public_server = RpcServer::with_security_and_mode(
            chain.clone(),
            node_client,
            RpcSecurityConfig::operator_default(),
            RpcMode::Public,
        );
        let refused = public_server
            .submit_external_evidence(serde_json::json!({}))
            .await
            .expect_err("public listener must refuse external evidence");
        assert_eq!(refused.code(), -32004);
    }

    /// The re-encode check refuses a body over the shared 1 MiB cap before
    /// it decodes or encodes anything.
    /// The estimate for a transfer of `amount` whose own fee is unset.
    async fn estimate_for_transfer(server: &RpcServer, amount: u64) -> u64 {
        let mut tx = Transaction::new_with_chain_id(
            Address::from([21u8; 32]),
            Address::from([22u8; 32]),
            amount,
            0,
            0,
            vec![],
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();
        let estimate = server.estimate_gas(tx).await.unwrap();
        u64::from_str_radix(estimate.trim_start_matches("0x"), 16).unwrap()
    }

    ///  lock. `bud_estimateGas` has to answer with the fee the chain
    /// will charge, which for a transfer is the floor PLUS the proportional
    /// cut. Quoting the floor alone under-priced every large transfer, and the
    /// wallet then sent a transaction the admission rule refused.
    #[tokio::test]
    async fn estimate_gas_carries_the_proportional_cut() {
        let mut blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        blockchain
            .state
            .registry
            .set_params(crate::registry::RegistryParams::testnet_defaults());
        let (server, chain) = setup_with_blockchain(blockchain).await;
        let base_fee = chain.get_base_fee().await;
        let amount = 1_000_000_000;

        let mut tx = Transaction::new_with_chain_id(
            Address::from([21u8; 32]),
            Address::from([22u8; 32]),
            amount,
            0,
            0,
            vec![],
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();
        let required = chain
            .get_required_fee(tx.clone())
            .await
            .expect("the chain actor answers");
        let estimate = u64::from_str_radix(
            server
                .estimate_gas(tx)
                .await
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();

        assert!(
            required > base_fee,
            "a transfer of {amount} carries a proportional cut above the floor of {base_fee}"
        );
        assert_eq!(
            estimate, required,
            "the estimate is the fee the admission rule enforces, not the bare floor"
        );
        assert!(
            estimate_for_transfer(&server, amount).await > estimate_for_transfer(&server, 1).await,
            "the estimate must grow with the transferred amount"
        );
    }

    /// The bridge and relayer reads answer on an empty chain and
    /// refuse a malformed id instead of answering `null`: absence is a claim,
    /// and a caller cannot tell it from a typo it should fix.
    #[tokio::test]
    async fn bridge_and_relayer_reads_answer_and_refuse_a_malformed_id() {
        let (server, _chain) = setup().await;
        let id = format!("0x{}", "aa".repeat(32));
        assert!(
            server
                .get_bridge_transfer(id.clone())
                .await
                .unwrap()
                .is_null(),
            "an unknown message id is answered with null"
        );
        assert_eq!(
            server
                .get_bridge_transfer("0xnothex".to_string())
                .await
                .unwrap_err()
                .code(),
            -32602,
            "a malformed id is a client error"
        );
        assert_eq!(
            server
                .get_bridge_transfer(format!("0x{}", "aa".repeat(31)))
                .await
                .unwrap_err()
                .code(),
            -32602,
            "a short id is refused, not padded"
        );
        let summary = server.get_relayer_status(None).await.unwrap();
        assert!(!summary.is_null(), "the queue summary always answers");
        assert_eq!(
            server
                .get_relayer_status(Some("0xnothex".to_string()))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
    }

    /// first descent: the registry and validator reads. Each row
    /// answers on a fresh chain, and each read that parses an address refuses a
    /// malformed one by naming the field. An empty object for a typo would read
    /// to a caller as "no such validator", which is a different answer than the
    /// one the node is able to give.
    #[tokio::test]
    async fn rpc_registry_and_validator_reads_answer_and_refuse_a_malformed_address() {
        let (server, _chain) = setup().await;
        let owner = Address([7u8; 32]);
        let owner_hex = owner.to_hex();

        assert_eq!(
            server.registry_query(owner_hex.clone(), 0).await.unwrap()["registered"],
            serde_json::json!(false),
            "an address with no registry row answers with the shape, not an error"
        );
        assert!(
            server
                .registry_query("0xzz".to_string(), 0)
                .await
                .unwrap_err()
                .message()
                .contains("Invalid address"),
            "a malformed address is invalid params, naming the field that failed"
        );
        assert_eq!(
            server.registry_active_members(0).await.unwrap()["count"],
            serde_json::json!(0),
            "an empty role answers with a zero count"
        );
        let validator_view = server.get_validator(owner_hex.clone()).await.unwrap();
        assert!(
            validator_view.is_object() || validator_view.is_null(),
            "one validator lookup is an object or null, never a list"
        );
        assert!(
            server
                .get_validator("0xzz".to_string())
                .await
                .unwrap_err()
                .message()
                .contains("Invalid address"),
            "the validator read refuses a malformed owner like its siblings"
        );
        assert_eq!(
            server.validator_list().await.unwrap()["total"],
            serde_json::json!(1),
            "a fresh devnet chain lists its genesis bootstrap validator"
        );
        assert!(
            server.validator_profile(owner).await.unwrap()["found"].is_boolean(),
            "a profile lookup for an unknown validator says so in the record"
        );
        assert!(
            server
                .get_validator_delegations(owner)
                .await
                .unwrap()
                .is_object(),
            "delegations answer with the totals object even when empty"
        );
    }

    /// second descent: the name reads. An unregistered name is a
    /// null answer, never an error: absence is what the caller asked about. The
    /// prepare half keeps its refusal, because a template built over a broken
    /// owner address would be signed and broadcast as is.
    #[tokio::test]
    async fn rpc_bns_reads_answer_null_and_the_prepare_refuses_a_malformed_owner() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let seller = crate::bns::BNS_PRIMARY_SELLERS[0];
        let buyer = Address([9u8; 32]);
        let seeded_offer_id = blockchain
            .state
            .marketplace
            .create_name_offer(
                seller,
                crate::bns::CreateNameOffer {
                    name: "bids.bud".to_string(),
                    price_atoms: 25_000,
                    duration: 365,
                    kind: crate::bns::OfferKind::Primary,
                    expires_at_epoch: 100,
                },
                0,
            )
            .expect("seed offer");
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        assert!(
            server
                .bns_resolve("nothing-here".to_string())
                .await
                .unwrap()
                .is_none(),
            "an unregistered name resolves to nothing, not to an error"
        );
        assert!(
            server
                .bns_resolve_full("nothing-here".to_string())
                .await
                .unwrap()
                .is_null(),
            "the full record of an absent name is JSON null"
        );
        assert!(
            server
                .bns_resolve_content("nothing.bud".to_string())
                .await
                .unwrap()
                .is_null(),
            "an absent name carries no content"
        );
        assert!(
            server
                .bns_resolve_subdomain("nothing-here".to_string(), "shop".to_string())
                .await
                .unwrap()
                .is_none(),
            "a subdomain of an absent parent is absent too"
        );
        assert!(
            server.bns_get_offer(999_999).await.unwrap().is_null(),
            "an unknown offer id answers null"
        );
        let got_offer = server.bns_get_offer(seeded_offer_id).await.unwrap();
        assert_eq!(got_offer["name"], "bids.bud");
        let listed = server
            .bns_list_offers(Some("Primary".to_string()), None, None)
            .await
            .unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert!(
            server
                .bns_list_offers(Some("InvalidKind".to_string()), None, None)
                .await
                .unwrap_err()
                .message()
                .contains("Invalid BNS offer kind"),
            "unknown offer kind filter must be refused"
        );
        assert!(
            server
                .bns_prepare_create_offer(
                    seller.to_hex(),
                    "bids".to_string(),
                    25_000,
                    365,
                    "Primary".to_string(),
                    100,
                )
                .await
                .unwrap_err()
                .message()
                .contains("Invalid BNS name"),
            "missing .bud suffix must be refused at RPC prepare"
        );
        assert!(
            server
                .bns_prepare_create_offer(
                    seller.to_hex(),
                    "ab.bud".to_string(),
                    25_000,
                    365,
                    "Primary".to_string(),
                    100,
                )
                .await
                .unwrap_err()
                .message()
                .contains("Invalid BNS name"),
            "label shorter than 3 chars must be refused at RPC prepare"
        );
        let prepared_offer = server
            .bns_prepare_create_offer(
                seller.to_hex(),
                "fresh.bud".to_string(),
                25_000,
                365,
                "Primary".to_string(),
                100,
            )
            .await
            .unwrap();
        assert!(prepared_offer["tx_template"].is_object());
        assert!(
            server
                .bns_prepare_create_offer(
                    "0xzz".to_string(),
                    "fresh.bud".to_string(),
                    25_000,
                    365,
                    "Primary".to_string(),
                    100,
                )
                .await
                .unwrap_err()
                .message()
                .contains("Invalid seller address"),
            "the template door names the seller field it could not parse"
        );
        let prepared_buy = server
            .bns_prepare_buy_name(buyer.to_hex(), seeded_offer_id)
            .await
            .unwrap();
        assert_eq!(prepared_buy["price_atoms"], 25_000);
        assert!(server
            .bns_prepare_buy_name(buyer.to_hex(), 999_999)
            .await
            .unwrap_err()
            .message()
            .contains("not found"));
        let prepared_cancel = server
            .bns_prepare_cancel_offer(seller.to_hex(), seeded_offer_id)
            .await
            .unwrap();
        assert!(prepared_cancel["tx_template"].is_object());
        assert!(server
            .bns_prepare_cancel_offer(buyer.to_hex(), seeded_offer_id)
            .await
            .unwrap_err()
            .message()
            .contains("Only the offer seller"));
        assert_eq!(
            server.bns_reverse_resolve(buyer.to_hex()).await.unwrap(),
            None
        );
        assert!(server
            .bns_reverse_resolve("0xnot-hex".to_string())
            .await
            .unwrap_err()
            .message()
            .contains("Invalid address"));
        let prepared_addr = server
            .bns_prepare_set_address(
                "bids.bud".to_string(),
                seller.to_hex(),
                Some(buyer.to_hex()),
                Some(2),
            )
            .await
            .unwrap();
        assert!(prepared_addr["tx_template"].is_object());
        assert!(server
            .bns_prepare_set_address(
                "bids".to_string(),
                seller.to_hex(),
                Some(buyer.to_hex()),
                None,
            )
            .await
            .unwrap_err()
            .message()
            .contains("Invalid BNS name"));
        let prepared_storage = server
            .bns_prepare_set_storage(
                "bids.bud".to_string(),
                seller.to_hex(),
                hex::encode([0x33u8; 32]),
                7,
            )
            .await
            .unwrap();
        assert!(prepared_storage["tx_template"].is_object());
        assert_eq!(prepared_storage["storage_domain_id"], 7);
        assert!(server
            .bns_prepare_set_storage("bids.bud".to_string(), seller.to_hex(), "33".to_string(), 7)
            .await
            .unwrap_err()
            .message()
            .contains("Storage root must be 32 bytes"));
        let prepared_primary = server
            .bns_prepare_set_primary_name(seller.to_hex(), Some("bids.bud".to_string()))
            .await
            .unwrap();
        assert!(prepared_primary["tx_template"].is_object());
        assert!(server
            .bns_prepare_set_primary_name(seller.to_hex(), Some("ab.bud".to_string()))
            .await
            .unwrap_err()
            .message()
            .contains("Invalid BNS name"));
        assert!(server
            .bns_get_records("bids.bud".to_string())
            .await
            .unwrap()
            .is_null());
        assert!(server
            .bns_get_records("bids".to_string())
            .await
            .unwrap_err()
            .message()
            .contains("Invalid BNS name"));
        let mut updates = std::collections::BTreeMap::new();
        updates.insert(
            "com.github".to_string(),
            Some("https://github.com/budlum-xyz".to_string()),
        );
        let prepared_records = server
            .bns_prepare_set_records("bids.bud".to_string(), seller.to_hex(), updates)
            .await
            .unwrap();
        assert!(prepared_records["tx_template"].is_object());
        let mut bad_updates = std::collections::BTreeMap::new();
        bad_updates.insert("url".to_string(), Some("javascript:alert(1)".to_string()));
        assert!(server
            .bns_prepare_set_records("bids.bud".to_string(), seller.to_hex(), bad_updates)
            .await
            .unwrap_err()
            .message()
            .contains("Unsafe or oversized"));
        assert!(server
            .bns_list_subdomains("bids.bud".to_string())
            .await
            .unwrap()
            .is_null());
        assert!(server
            .bns_list_subdomains("bids".to_string())
            .await
            .unwrap_err()
            .message()
            .contains("Invalid BNS name"));
        let prepared_rm = server
            .bns_prepare_remove_subdomain(
                "bids.bud".to_string(),
                "pay".to_string(),
                seller.to_hex(),
            )
            .await
            .unwrap();
        assert!(prepared_rm["tx_template"].is_object());
        assert!(server
            .bns_prepare_remove_subdomain(
                "bids.bud".to_string(),
                "-bad-".to_string(),
                seller.to_hex(),
            )
            .await
            .unwrap_err()
            .message()
            .contains("Invalid subdomain label"));
        assert!(server
            .bns_resolve_content("bids.bud".to_string())
            .await
            .unwrap()
            .is_null());
        assert!(server
            .bns_resolve_content("bids".to_string())
            .await
            .unwrap_err()
            .message()
            .contains("Invalid BNS name"));
        let hex32 = format!("0x{}", "11".repeat(32));
        let reference = |kind: &str| {
            serde_json::json!({
                "kind": kind,
                "digest": hex32,
                "len": 1024,
                "object_commitment": hex32,
                "nft_id": null,
            })
        };
        let prepared_content = server
            .bns_prepare_set_content(
                "bids.bud".to_string(),
                seller.to_hex(),
                Some(reference("public")),
            )
            .await
            .unwrap();
        assert!(prepared_content["tx_template"].is_object());
        assert_eq!(prepared_content["content"]["len"], 1024);
        // `null` clears, and is a template too.
        let cleared = server
            .bns_prepare_set_content("bids.bud".to_string(), seller.to_hex(), None)
            .await
            .unwrap();
        assert!(cleared["content"].is_null());
        assert!(server
            .bns_prepare_set_content(
                "bids.bud".to_string(),
                seller.to_hex(),
                Some(reference("sealed")),
            )
            .await
            .unwrap_err()
            .message()
            .contains("requires nft_id"));
        assert!(server
            .bns_prepare_set_content(
                "bids.bud".to_string(),
                seller.to_hex(),
                Some(serde_json::json!({"kind": "public", "digest": "0x11"})),
            )
            .await
            .unwrap_err()
            .message()
            .contains("content digest"));
        assert!(server
            .bns_prepare_set_subdomain_content(
                "bids.bud".to_string(),
                "shop".to_string(),
                seller.to_hex(),
                Some(reference("sealed")),
            )
            .await
            .unwrap_err()
            .message()
            .contains("requires nft_id"));
        let listed_names = server
            .bns_list_names_by_owner(seller.to_hex())
            .await
            .unwrap();
        assert!(listed_names["names"].is_array());
        assert!(server
            .bns_list_names_by_owner("0xnot-hex".to_string())
            .await
            .unwrap_err()
            .message()
            .contains("Invalid owner address"));
        let proof_val = server
            .bns_get_proof("bids.bud".to_string(), None)
            .await
            .unwrap();
        assert_eq!(proof_val["included"], false);
        // The short names answer exactly as the long ones do.
        let short_proof = server
            .bns_proof("bids.bud".to_string(), None)
            .await
            .unwrap();
        assert_eq!(short_proof, proof_val);
        assert!(server
            .bns_proof("bids".to_string(), None)
            .await
            .unwrap_err()
            .message()
            .contains("Invalid BNS name"));
        assert_eq!(server.bns_reverse(buyer.to_hex()).await.unwrap(), None);
        assert!(server
            .bns_reverse("0xnot-hex".to_string())
            .await
            .unwrap_err()
            .message()
            .contains("Invalid address"));
        let short_primary = server
            .bns_prepare_set_primary(seller.to_hex(), Some("bids.bud".to_string()))
            .await
            .unwrap();
        assert!(short_primary["tx_template"].is_object());
        assert!(server
            .bns_prepare_set_primary(seller.to_hex(), Some("ab.bud".to_string()))
            .await
            .unwrap_err()
            .message()
            .contains("Invalid BNS name"));
        assert!(server
            .bns_get_proof("bids".to_string(), None)
            .await
            .unwrap_err()
            .message()
            .contains("Invalid BNS name"));
    }

    #[tokio::test]
    async fn compatibility_network_identity_matches_native_chain_reads() {
        let (server, _chain) = setup().await;
        assert_eq!(
            server.compat_net_version().await.unwrap(),
            server.net_version().await.unwrap()
        );
        assert_eq!(
            server.eth_chain_id().await.unwrap(),
            server.chain_id().await.unwrap()
        );
        assert_eq!(
            server.eth_block_number().await.unwrap(),
            server.block_number().await.unwrap()
        );
        assert_eq!(
            server.compat_net_listening().await.unwrap(),
            server.net_listening().await.unwrap()
        );
        assert!(server
            .web3_client_version()
            .await
            .unwrap()
            .starts_with("budlum-core/v"));
        assert_eq!(server.eth_accounts().await.unwrap(), serde_json::json!([]));
    }

    #[tokio::test]
    async fn rpc_validator_directory_reads_live_consensus_state() {
        let (server, _chain) = setup().await;
        let address = format!("0x{}", hex::encode([7u8; 32]));
        assert!(server.get_validator(address).await.unwrap().is_null());
        assert_eq!(server.list_relays().await.unwrap()["count"], 0);
        assert_eq!(server.list_gateways().await.unwrap()["count"], 0);
        assert_eq!(
            server
                .get_validator("0x1234".into())
                .await
                .unwrap_err()
                .code(),
            -32602
        );
    }

    #[tokio::test]
    async fn rpc_validator_read_does_not_hide_unmigrated_genesis_directory() {
        let blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let mut blockchain = blockchain;
        let owner = Address::from([0x71; 32]);
        blockchain.state.add_validator(owner, 1_000);
        assert!(blockchain.state.validator_directory.is_empty());
        let (server, _chain) = setup_with_blockchain(blockchain).await;
        let err = server
            .get_validator(format!("0x{}", owner.to_hex()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), -32603);
        assert!(err.message().contains("not initialized"));
    }

    /// The governance and `PoA` onboarding reads answer what state holds:
    /// proposals newest first with paging, one proposal by id or `null`,
    /// and the onboarding record of one domain.
    #[tokio::test]
    async fn rpc_governance_and_poa_onboarding_reads_answer_state() {
        use crate::core::governance::ProposalType;
        let mut blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let proposer = Address::from([0x51; 32]);
        for byte in 1..=3u8 {
            blockchain
                .state
                .governance
                .create_proposal(
                    proposer,
                    ProposalType::WhitelistVerifier {
                        address: Address::from([byte; 32]),
                    },
                    0,
                    10,
                )
                .unwrap();
        }
        let admin = Address::from([0x61; 32]);
        let applicant = Address::from([0x62; 32]);
        blockchain.state.poa_onboarding.add_admin(4, admin);
        blockchain
            .state
            .poa_onboarding
            .submit_application(4, applicant, [7u8; 32], 0)
            .unwrap();
        blockchain
            .register_consensus_domain(crate::domain::default_domain(
                4,
                crate::domain::ConsensusKind::PoA,
                45262,
                "poa-authority-quorum",
                1,
            ))
            .unwrap();
        let frozen = Address::from([0x63; 32]);
        for unfreeze in [false, true, false] {
            blockchain
                .state
                .apply_poa_compliance_request(4, admin, frozen, [8u8; 32], unfreeze, 0)
                .unwrap();
        }
        let ids = blockchain
            .state
            .governance
            .proposals
            .iter()
            .map(|p| p.id)
            .collect::<Vec<_>>();
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let all = server.get_proposals(None).await.unwrap();
        let listed = all
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["id"].as_u64().unwrap())
            .collect::<Vec<_>>();
        let mut newest_first = ids.clone();
        newest_first.reverse();
        assert_eq!(listed, newest_first);
        let paged = server.get_proposals(Some(ids[2])).await.unwrap();
        assert_eq!(paged.as_array().unwrap().len(), 2);
        assert_eq!(paged[0]["id"].as_u64(), Some(ids[1]));

        let one = server.get_proposal(ids[0]).await.unwrap();
        assert_eq!(one["id"].as_u64(), Some(ids[0]));
        assert_eq!(one["proposer"], serde_json::to_value(proposer).unwrap());
        assert_eq!(
            server.get_proposal(u64::MAX).await.unwrap(),
            serde_json::Value::Null
        );

        let record = server.get_poa_onboarding(4).await.unwrap();
        assert_eq!(record["domain"].as_u64(), Some(4));
        assert_eq!(record["admins"], serde_json::to_value(vec![admin]).unwrap());
        assert_eq!(record["members"][0]["status"], "Pending");
        assert_eq!(record["members"][0]["live"], false);
        assert_eq!(record["audit"].as_array().unwrap().len(), 1);
        // The freezes of the domain and their trail, with who stood behind
        // each: a frozen operator can read why its audit export is refused.
        assert_eq!(record["frozen"].as_array().unwrap().len(), 1);
        assert_eq!(
            record["frozen"][0]["address"],
            serde_json::to_value(frozen).unwrap()
        );
        let trail = record["freeze_audit"].as_array().unwrap();
        let actions = trail.iter().map(|e| &e["action"]).collect::<Vec<_>>();
        assert_eq!(
            actions,
            ["AccountFrozen", "AccountUnfrozen", "AccountFrozen"]
        );
        assert_eq!(trail[1]["admin"], serde_json::to_value(admin).unwrap());
        // An application admits nobody: the empty list says no signature
        // counts, where null would say the registered set counts.
        let info = server.get_domain_info(4).await.unwrap();
        assert_eq!(info["admittedAuthorities"], serde_json::json!([]));
        let empty = server.get_poa_onboarding(5).await.unwrap();
        assert!(empty["members"].as_array().unwrap().is_empty());
        assert!(empty["frozen"].as_array().unwrap().is_empty());
        assert!(empty["freeze_audit"].as_array().unwrap().is_empty());
    }

    /// With the chain actor gone the governance and `PoA` reads refuse
    /// instead of answering "nothing": an empty list would claim a state
    /// nobody read.
    #[tokio::test]
    async fn rpc_governance_and_poa_onboarding_reads_refuse_without_the_chain() {
        let blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let (chain_actor, chain) = ChainActor::new(blockchain);
        drop(chain_actor);
        let node_client = Node::new(chain.clone()).unwrap().get_client();
        let server = RpcServer::with_security_and_mode(
            chain,
            node_client,
            RpcSecurityConfig::operator_default(),
            RpcMode::Operator,
        );
        for err in [
            server.get_proposals(None).await.unwrap_err(),
            server.get_proposal(0).await.unwrap_err(),
            server.get_poa_onboarding(4).await.unwrap_err(),
        ] {
            assert_eq!(err.code(), -32603);
            assert!(err.message().contains("chain actor closed"));
        }
    }

    #[tokio::test]
    async fn rpc_object_layer_reads_refuse_until_state_proofs_are_activated() {
        let blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45260, None);
        let (server, _chain) = setup_with_blockchain(blockchain).await;
        let id = format!("0x{}", hex::encode([9u8; 32]));
        for err in [
            server.get_charter(9).await.unwrap_err(),
            server.get_asset_class(id.clone()).await.unwrap_err(),
            server.get_asset(id).await.unwrap_err(),
        ] {
            assert_eq!(err.code(), -32004);
            assert!(err.message().contains("object_layer_closed"));
        }
        assert_eq!(
            server
                .get_asset_class("0x1234".into())
                .await
                .unwrap_err()
                .code(),
            -32602
        );
    }

    /// Public B.U.D. reads consult the actor's state-rooted registry;
    /// an empty ledger is not an unavailable actor or fabricated custody.
    #[tokio::test]
    async fn rpc_bud_reads_consensus_state_and_validate_identifiers() {
        let (server, _chain) = setup().await;
        let id = format!("0x{}", hex::encode([3u8; 32]));
        let custody = server
            .storage_get_custody(serde_json::json!({"validator": id.clone()}))
            .await
            .unwrap();
        assert_eq!(custody["validator"], hex::encode([3u8; 32]));
        assert_eq!(custody["count"], 0);
        assert!(custody["objects"].as_array().is_some_and(Vec::is_empty));
        assert!(server
            .storage_get_object(serde_json::json!({"object": id}))
            .await
            .unwrap()
            .is_null());
        for err in [
            server
                .storage_get_custody(serde_json::json!({"validator": "0x1234".to_string()}))
                .await
                .unwrap_err(),
            server
                .storage_get_object(serde_json::json!({"object": "0x1234".to_string()}))
                .await
                .unwrap_err(),
        ] {
            assert_eq!(err.code(), -32602);
            assert!(err.message().contains("must be 32 bytes"));
        }
    }

    #[tokio::test]
    async fn rpc_bud_live_symbols_content_placement_nft_and_bns_end_to_end() {
        use crate::bud::content_id::ContentKey;
        use crate::bud::content_ref::ContentRef;
        use crate::bud::custody::symbol_leaf;
        use crate::bud::limits::{BudLimits, Profile};
        use crate::bud::pipeline::{prepare_public_upload, prepare_sealed_upload};
        use crate::bud::seal::SEAL_SALT_LEN;
        use crate::bud::symbol_protocol::{
            build_symbol_range_response_with_path, verify_symbol_range_response,
            SymbolRangeRequest, VerifiedSymbolItem, MAX_SYMBOLS_PER_REQUEST,
        };
        use crate::bud::view::MIN_PAID_VIEW_FEE_ATOMS;
        use crate::consensus::pow::PoWEngine;
        use crate::socialfi::derive_bud_nft_id;

        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let payload = b"B.U.D. live node retrieval, NFT binding, and verifiable symbols".repeat(4);
        let pub_up = prepare_public_upload(
            &payload,
            &profile,
            &BudLimits::default(),
            open_space(&profile),
        )
        .unwrap();
        let pub_key = pub_up.record.commitment;

        let sealed_up = prepare_sealed_upload(
            b"sealed object must reject paid fallback decode",
            &ContentKey([0x55u8; 32]),
            [0x66u8; SEAL_SALT_LEN],
            &profile,
            &BudLimits::default(),
            open_space(&profile),
        )
        .unwrap();
        let sealed_key = sealed_up.record.commitment;

        let alice = Address::from([0xA1u8; 32]);
        let payer = Address::from([0xB2u8; 32]);
        let receipt_id = [0x77u8; 32];

        let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        bc.state
            .bud
            .set_directory(crate::bud::registry::BudRegistry::full_directory(4));
        bc.state
            .bud
            .register_placed(alice.0, pub_up.record.clone(), 0, 50)
            .unwrap();
        bc.state
            .bud
            .register_placed(alice.0, sealed_up.record.clone(), 0, 50)
            .unwrap();
        // Two holders of segment 0, as the rule drew them, and the ranges they keep.
        let seg0: Vec<_> = bc
            .state
            .bud
            .shares_of(&pub_key)
            .into_iter()
            .filter(|s| s.segment == 0)
            .collect();
        let held = |i: usize| {
            let share = seg0[i].share;
            (
                share.validator,
                share.first_esi,
                share.symbols.min(MAX_SYMBOLS_PER_REQUEST),
            )
        };
        let (holder_first, first_esi_a, count_a) = held(0);
        let (holder_second, first_esi_b, count_b) = held(1);
        let n_holders = bc
            .state
            .bud
            .shares_of(&pub_key)
            .iter()
            .map(|s| s.share.validator)
            .collect::<std::collections::BTreeSet<_>>()
            .len() as u64;

        let social_id = bc
            .state
            .nft_registry
            .mint(
                alice,
                crate::socialfi::NftMint::public(
                    pub_key,
                    pub_up.record.content_id,
                    Some("Alice".to_string()),
                ),
                0,
            )
            .unwrap();
        let bud_nft = derive_bud_nft_id(social_id);
        bc.state
            .bud
            .bind_nft(bud_nft, alice.0, Some(alice.0), &pub_key)
            .unwrap();

        bc.state
            .bns_registry
            .register("livebud.bud".to_string(), alice, 0, 50)
            .unwrap();
        let cref = ContentRef::new(pub_up.record.content_id, pub_key, Some(bud_nft)).unwrap();
        bc.state
            .bns_registry
            .set_content("livebud.bud", &alice, &bc.state.bud, Some(cref), 0)
            .unwrap();
        bc.state
            .bud
            .record_paid_view(payer.0, pub_key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 0)
            .unwrap();
        // A second paid view of the same object, spent on its text below.
        let text_receipt = [0x7Au8; 32];
        bc.state
            .bud
            .record_paid_view(payer.0, pub_key, text_receipt, MIN_PAID_VIEW_FEE_ATOMS, 0)
            .unwrap();

        // A market-bound commitment: the paid view door must refuse it
        // before touching storage, receipts, or symbols.
        let listed_owner = alice;
        let listed_asset = DataAsset::new(
            listed_owner,
            // The length a real listing carries: the guards below look
            // content up by a digest alone.
            crate::bud::ContentId::from_public_digest([0x77u8; 32], 4096),
            [0x66; 32],
            false,
        );
        let listed_asset_id = listed_asset.asset_id;
        bc.state
            .marketplace
            .register_data_asset(listed_asset)
            .unwrap();
        bc.state
            .marketplace
            .protected_content
            .bind(
                crate::bud::ContentId::from_public_digest([0x77u8; 32], 4096),
                listed_asset_id,
                listed_owner,
                listed_owner,
            )
            .unwrap();

        // Eight board keys, four in each lane: enough for a board capsule to
        // name its seven members.
        for i in 1..=8u8 {
            let lane = if i <= 4 {
                crate::consensus::ldf::sig::Lane::A
            } else {
                crate::consensus::ldf::sig::Lane::B
            };
            bc.state
                .bud
                .register_board_key(
                    [0x80 + i; 32],
                    Some(lane),
                    vec![i; crate::crypto::hpke::HPKE_PUBLIC_KEY_LEN],
                )
                .unwrap();
        }

        let (op_server, chain) = setup_with_blockchain(bc).await;
        let pub_node = Node::new(chain.clone()).unwrap();
        let pub_server = RpcServer::with_security_and_mode(
            chain,
            pub_node.get_client(),
            RpcSecurityConfig::default(),
            RpcMode::Public,
        );

        // A name that binds content serves its app bundle: the name's
        // proof, its owner and the record it serves. A malformed name is
        // refused before the chain is asked.
        let livebud = String::from("livebud.bud");
        let bundle = pub_server.bns_get_app_bundle(livebud, None).await.unwrap();
        assert_eq!(bundle["name"], "livebud.bud");
        let malformed = String::from("Not A Name");
        assert!(pub_server
            .bns_get_app_bundle(malformed, None)
            .await
            .is_err());

        let full_hex = format!("0x{}", hex::encode(holder_first));
        let mob_hex = format!("0x{}", hex::encode(holder_second));
        let pub_hex = format!("0x{}", hex::encode(pub_key));
        let sealed_hex = format!("0x{}", hex::encode(sealed_key));
        let payer_hex = format!("0x{}", hex::encode(payer.0));
        let receipt_hex = format!("0x{}", hex::encode(receipt_id));

        let leaves: Vec<(u32, [u8; 32])> = pub_up.segments[0]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let path = pub_up.segment_path(0).unwrap();
        let slice =
            |first: u32, count: u32| &pub_up.segments[0][first as usize..(first + count) as usize];
        let full_items = build_symbol_range_response_with_path(
            &SymbolRangeRequest {
                object: pub_key,
                segment: 0,
                first_esi: first_esi_a,
                count: count_a,
            },
            &leaves,
            &path,
            slice(first_esi_a, count_a),
        )
        .unwrap()
        .items;
        let mob_items = build_symbol_range_response_with_path(
            &SymbolRangeRequest {
                object: pub_key,
                segment: 0,
                first_esi: first_esi_b,
                count: count_b,
            },
            &leaves,
            &path,
            slice(first_esi_b, count_b),
        )
        .unwrap()
        .items;
        let full_json: Vec<_> = full_items
            .iter()
            .map(|item| serde_json::to_value(item).unwrap())
            .collect();
        let mob_json: Vec<_> = mob_items
            .iter()
            .map(|item| serde_json::to_value(item).unwrap())
            .collect();

        // A share is delivered on the public listener; a tampered symbol fails
        // its Merkle proof and nothing is kept.
        let mut tampered = full_items.clone();
        tampered[0].symbol.data[70] ^= 0xFF;
        let tampered_json = vec![serde_json::to_value(&tampered[0]).unwrap()];
        assert_eq!(
            pub_server
                .storage_put_symbols(serde_json::json!({"holder": full_hex.clone(), "object": pub_hex.clone(), "segment": 0, "items": tampered_json}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
        assert_eq!(
            pub_server
                .storage_put_symbols(serde_json::json!({"holder": full_hex.clone(), "object": pub_hex.clone(), "segment": 0, "items": []}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );

        // Before symbols are admitted, G8 paid decode fails without burning the receipt.
        assert_eq!(
            pub_server
                .storage_get_content(serde_json::json!({"payer": payer_hex.clone(), "object": pub_hex.clone(), "receipt_id": receipt_hex.clone(), "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS}))
                .await
                .unwrap_err()
                .code(),
            -32000
        );

        // Deliver both verified shares on the public listener. Neither holder
        // is this node, so the shares stay in the bounded cache, unpersisted.
        let stored_full = pub_server
            .storage_put_symbols(serde_json::json!({"holder": full_hex.clone(), "object": pub_hex.clone(), "segment": 0, "items": full_json}))
            .await
            .unwrap();
        assert_eq!(stored_full["stored"], count_a);
        assert_eq!(stored_full["persisted"], false);
        assert_eq!(
            op_server
                .storage_put_symbols(serde_json::json!({"holder": mob_hex, "object": pub_hex.clone(), "segment": 0, "items": mob_json}))
                .await
                .unwrap()["stored"],
            count_b
        );

        // Read verified symbols via Public RPC and authenticate Merkle paths client-side.
        let syms_page = pub_server
            .storage_get_symbols(serde_json::json!({"holder": full_hex.clone(), "object": pub_hex.clone(), "segment": 0, "first_esi": first_esi_a, "count": count_a}))
            .await
            .unwrap();
        let page_items: Vec<VerifiedSymbolItem> = syms_page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                serde_json::from_value(serde_json::json!({
                    "symbol": entry["symbol"].clone(),
                    "proof": entry["proof"].clone(),
                }))
                .unwrap()
            })
            .collect();
        assert_eq!(page_items.len(), count_a as usize);
        // The page carries the record's segments root; the items carry their
        // segment root and its path to it.
        let roots = crate::bud::registry::roots_from_json(&syms_page["roots"]).unwrap();
        assert_eq!(roots.segments_root, pub_up.record.segments_root);
        let first = &page_items[0];
        let sym_root = roots
            .resolve(
                0,
                first.symbol.esi,
                &first.proof.segment_root,
                &first.proof.segment_path,
            )
            .unwrap();
        verify_symbol_range_response(
            0,
            sym_root.root,
            u64::from(sym_root.count),
            profile.symbol_size,
            &crate::bud::symbol_protocol::SymbolRangeResponse { items: page_items },
        )
        .unwrap();
        assert_eq!(
            pub_server
                .storage_get_symbols(serde_json::json!({"holder": full_hex, "object": pub_hex.clone(), "segment": 0, "first_esi": 0, "count": 65}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );

        // Placement telemetry reflects live Full + Mobile split.
        let placement = pub_server
            .storage_get_placement(serde_json::json!({"object": pub_hex.clone()}))
            .await
            .unwrap();
        assert_eq!(placement["status"], "live");
        assert_eq!(placement["n_full"], n_holders);
        assert_eq!(placement["n_mobile"], 0);
        assert_eq!(
            pub_server
                .storage_get_placement(serde_json::json!({"object": "0x1234".to_string()}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );

        // A near-copy base search answers a candidate list for a well-formed
        // sketch, and refuses a sketch that is not 48 hex digits.
        let bases = pub_server
            .storage_find_base(serde_json::json!({"sketch": "00".repeat(24)}))
            .await
            .unwrap();
        assert!(bases["candidates"].is_array());
        assert_eq!(
            pub_server
                .storage_find_base(serde_json::json!({"sketch": "0x1234".to_string()}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
        assert!(pub_server
            .storage_find_base(serde_json::json!(["not", "an", "object"]))
            .await
            .is_err());

        // The read doors answer a well-formed request and refuse a malformed
        // one with invalid params.
        let tag = format!("0x{}", hex::encode([0x42u8; 32]));
        let short = "0x1234".to_string();
        let catalog = pub_server
            .storage_get_catalog(serde_json::json!({"tag": tag.clone()}))
            .await
            .unwrap();
        assert!(!catalog.is_string());
        assert_eq!(
            pub_server
                .storage_get_catalog(serde_json::json!({"tag": short.clone()}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
        let board = pub_server
            .storage_get_board(serde_json::json!({"grant_tag": tag.clone()}))
            .await
            .unwrap();
        assert_eq!(
            board["members"].as_array().map(Vec::len),
            Some(crate::bud::key_release::BOARD_MEMBERS)
        );
        assert_eq!(
            pub_server
                .storage_get_board(serde_json::json!({"grant_tag": short.clone()}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
        let lineage = pub_server
            .storage_get_lineage(serde_json::json!({"nft": 9_999_999u64}))
            .await
            .unwrap();
        assert!(lineage.is_null(), "an unknown NFT has no lineage");
        assert_eq!(
            pub_server
                .storage_get_lineage(serde_json::json!({}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
        let retirement = pub_server
            .storage_get_retirement(serde_json::json!({"object": pub_hex.clone()}))
            .await
            .unwrap();
        assert!(retirement.is_null(), "a live object is not retiring");
        assert_eq!(
            pub_server
                .storage_get_retirement(serde_json::json!({"object": short.clone()}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
        let sale = pub_server
            .storage_get_sale(serde_json::json!({"object": pub_hex.clone()}))
            .await
            .unwrap();
        assert!(sale["listing"].is_null(), "the object is not listed");
        assert_eq!(
            pub_server
                .storage_get_sale(serde_json::json!({"sale": short.clone()}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
        let link = crate::bud::embed::EmbeddedLink::for_object(&pub_key);
        let resolved = pub_server
            .storage_resolve_link(serde_json::json!({"link": hex::encode(link.to_bytes())}))
            .await
            .unwrap();
        assert_eq!(resolved["object"], hex::encode(pub_key));
        assert!(pub_server
            .storage_resolve_link(serde_json::json!({"link": "not a link"}))
            .await
            .is_err());
        let plan = pub_server
            .storage_plan(serde_json::json!({"object_len": 4_096u64, "lifetime_epochs": 10u64}))
            .await
            .unwrap();
        assert!(plan.is_object());
        assert_eq!(
            pub_server
                .storage_plan(serde_json::json!({"lifetime_epochs": 10u64}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
        let burn = pub_server
            .storage_prepare_burn(serde_json::json!({"nft": tag.clone()}))
            .await
            .unwrap();
        assert!(burn.to_string().contains("BurnReference"));
        assert_eq!(
            pub_server
                .storage_prepare_burn(serde_json::json!({"nft": short.clone()}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
        let renew = pub_server
            .storage_prepare_renew(
                serde_json::json!({"object": pub_hex.clone(), "extra_epochs": 5u64}),
            )
            .await
            .unwrap();
        assert!(renew.to_string().contains("RenewObject"));
        assert_eq!(
            pub_server
                .storage_prepare_renew(serde_json::json!({"object": pub_hex.clone()}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );

        // Paid fallback decodes public payload once, refuses replay, and refuses sealed objects.
        let decoded = pub_server
            .storage_get_content(serde_json::json!({"payer": payer_hex.clone(), "object": pub_hex.clone(), "receipt_id": receipt_hex.clone(), "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS}))
            .await
            .unwrap();
        assert_eq!(decoded["content_hex"], hex::encode(&payload));
        assert_eq!(
            pub_server
                .storage_get_content(serde_json::json!({"payer": payer_hex.clone(), "object": pub_hex.clone(), "receipt_id": receipt_hex.clone(), "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );
        assert_eq!(
            pub_server
                .storage_get_content(serde_json::json!({"payer": payer_hex.clone(), "object": sealed_hex, "receipt_id": format!("0x{}", hex::encode([0x88u8; 32])), "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );

        // The paid text view decodes the same payload as lines, once per
        // receipt.
        let text_hex = format!("0x{}", hex::encode(text_receipt));
        let text = pub_server
            .storage_get_text(serde_json::json!({"payer": payer_hex.clone(), "object": pub_hex.clone(), "receipt_id": text_hex.clone(), "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS}))
            .await
            .unwrap();
        assert_eq!(
            text["lines"][0],
            core::str::from_utf8(&payload)
                .unwrap()
                .lines()
                .next()
                .unwrap()
        );
        assert_eq!(
            pub_server
                .storage_get_text(serde_json::json!({"payer": payer_hex.clone(), "object": pub_hex.clone(), "receipt_id": text_hex, "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );

        // Market-listed bytes never leave through the paid storage view: the
        // commitment-bound refusal fires before any decode or receipt burn.
        assert_eq!(
            pub_server
                .storage_get_content(serde_json::json!({"payer": payer_hex, "object": format!("0x{}", hex::encode([0x77u8; 32])), "receipt_id": format!("0x{}", hex::encode([0x99u8; 32])), "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS}))
                .await
                .unwrap_err()
                .code(),
            -32004
        );

        // Live BNS content resolves through BlockchainSymbolSource.
        let bns_res = pub_server
            .bns_resolve_content("livebud.bud".to_string())
            .await
            .unwrap();
        assert_eq!(bns_res["bytes"], format!("0x{}", hex::encode(&payload)));

        // The gateway serves the same live content, hex-encoded.
        let fetched = pub_server
            .gateway_fetch_content("livebud.bud".to_string())
            .await
            .expect("the gateway serves a live B.U.D. name");
        assert_eq!(fetched, hex::encode(&payload));

        // NFT object query accepts both SocialFi u64 id and 32-byte hex NftId, refuses malformed.
        let by_id = pub_server
            .storage_get_nft_object(serde_json::json!({"nft": social_id}))
            .await
            .unwrap();
        assert_eq!(by_id["commitment"], hex::encode(pub_key));
        assert_eq!(by_id["socialfi_id"], social_id);
        let by_hex = pub_server
            .storage_get_nft_object(
                serde_json::json!({"nft": format!("0x{}", hex::encode(bud_nft))}),
            )
            .await
            .unwrap();
        assert_eq!(by_hex["commitment"], hex::encode(pub_key));
        assert_eq!(
            pub_server
                .storage_get_nft_object(serde_json::json!({"nft": "not-an-nft"}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );

        // SocialFi endpoints include canonical `bud_nft_id` and live `bud` object binding.
        let post = pub_server.social_get_post(social_id).await.unwrap();
        assert_eq!(post["bud"]["commitment"], hex::encode(pub_key));
        let profile_res = pub_server
            .social_get_profile(format!("0x{}", alice.to_hex()), None, None)
            .await
            .unwrap();
        assert_eq!(profile_res[0]["bud"]["commitment"], hex::encode(pub_key));
        let feed_res = pub_server.social_get_feed(10).await.unwrap();
        assert_eq!(feed_res[0]["bud"]["commitment"], hex::encode(pub_key));
    }

    #[tokio::test]
    async fn rpc_bud_sealed_nft_grant_unwrap_and_verifiable_decrypt_end_to_end() {
        use crate::bud::content_id::ContentKey;
        use crate::bud::custody::symbol_leaf;
        use crate::bud::grants::{build_grant, check_capsule, Capsule, GrantPolicy, GrantTerms};
        use crate::bud::keys::derive_grant_revoke_secret;
        use crate::bud::limits::{BudLimits, Profile};
        use crate::bud::pipeline::{prepare_sealed_upload, view_sealed};
        use crate::bud::seal::SEAL_SALT_LEN;
        use crate::bud::symbol_protocol::{
            build_symbol_range_response_with_path, verify_symbol_range_response,
            SymbolRangeRequest, VerifiedSymbolItem, MAX_SYMBOLS_PER_REQUEST,
        };
        use crate::bud::view::MIN_PAID_VIEW_FEE_ATOMS;
        use crate::consensus::pow::PoWEngine;
        use crate::crypto::hpke::HpkeKeyPair;
        use crate::socialfi::derive_bud_nft_id;

        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let secret_payload =
            b"Confidential sealed NFT payload decrypted solely by HPKE X-Wing grant".repeat(4);
        let owner_key = ContentKey([0xC7u8; 32]);
        let sealed_up = prepare_sealed_upload(
            &secret_payload,
            &owner_key,
            [0x42u8; SEAL_SALT_LEN],
            &profile,
            &BudLimits::default(),
            open_space(&profile),
        )
        .unwrap();
        let sealed_key = sealed_up.record.commitment;

        let alice = Address::from([0xA3u8; 32]);
        let payer = Address::from([0xB4u8; 32]);
        let grant_nonce = [0x31u8; 32];
        let bob_kp = HpkeKeyPair::from_seed(&[0x51u8; 32]).unwrap();
        let charlie_kp = HpkeKeyPair::from_seed(&[0x52u8; 32]).unwrap();

        let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        bc.state.epoch_index = 10;
        bc.state
            .bud
            .set_directory(crate::bud::registry::BudRegistry::full_directory(4));
        bc.state
            .bud
            .register_placed(alice.0, sealed_up.record.clone(), 10, 50)
            .unwrap();
        // Two holders of segment 0, as the rule drew them, and the ranges they keep.
        let seg0: Vec<_> = bc
            .state
            .bud
            .shares_of(&sealed_key)
            .into_iter()
            .filter(|s| s.segment == 0)
            .collect();
        let held = |i: usize| {
            let share = seg0[i].share;
            (
                share.validator,
                share.first_esi,
                share.symbols.min(MAX_SYMBOLS_PER_REQUEST),
            )
        };
        let (holder_a, first_a, count_a) = held(0);
        let (holder_b, first_b, count_b) = held(1);
        let social_id = bc
            .state
            .nft_registry
            .mint(
                alice,
                crate::socialfi::NftMint {
                    object: sealed_key,
                    content_id: sealed_up.record.content_id,
                    meta: crate::socialfi::NftMeta::Sealed {
                        meta_commitment: [0x4d; 32],
                    },
                },
                10,
            )
            .unwrap();
        let bud_nft = derive_bud_nft_id(social_id);
        bc.state
            .bud
            .bind_nft(bud_nft, alice.0, Some(alice.0), &sealed_key)
            .unwrap();

        let revoke_secret = derive_grant_revoke_secret(&[0x71u8; 32], &bud_nft, &grant_nonce);
        let grant_tag = crate::bud::grants::compute_grant_tag(&bud_nft, &grant_nonce);
        let capsule =
            Capsule::direct(bob_kp.public_key(), &grant_tag, &sealed_key, &owner_key).unwrap();
        let terms = GrantTerms {
            revoke_secret: &revoke_secret,
            capsule: &capsule,
            policy: GrantPolicy::DIRECT,
            expires_at_epoch: 25,
            opens_at_epoch: 0,
        };
        let (grant_row, capsule_bytes) = build_grant(&bud_nft, &grant_nonce, &terms, 10).unwrap();
        bc.state
            .bud
            .issue_view_grant(
                &bud_nft,
                &grant_nonce,
                &alice.0,
                (grant_row, &capsule_bytes),
                10,
            )
            .unwrap();

        let (_op_server, chain) = setup_with_blockchain(bc).await;
        let pub_node = Node::new(chain.clone()).unwrap();
        let pub_server = RpcServer::with_security_and_mode(
            chain,
            pub_node.get_client(),
            RpcSecurityConfig::default(),
            RpcMode::Public,
        );

        let leaves: Vec<(u32, [u8; 32])> = sealed_up.segments[0]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let path = sealed_up.segment_path(0).unwrap();
        let slice = |first: u32, count: u32| {
            &sealed_up.segments[0][first as usize..(first + count) as usize]
        };
        let items_a = build_symbol_range_response_with_path(
            &SymbolRangeRequest {
                object: sealed_key,
                segment: 0,
                first_esi: first_a,
                count: count_a,
            },
            &leaves,
            &path,
            slice(first_a, count_a),
        )
        .unwrap()
        .items;
        let items_b = build_symbol_range_response_with_path(
            &SymbolRangeRequest {
                object: sealed_key,
                segment: 0,
                first_esi: first_b,
                count: count_b,
            },
            &leaves,
            &path,
            slice(first_b, count_b),
        )
        .unwrap()
        .items;
        let holder_a_hex = format!("0x{}", hex::encode(holder_a));
        let holder_b_hex = format!("0x{}", hex::encode(holder_b));
        let obj_hex = format!("0x{}", hex::encode(sealed_key));
        let grant_hex = format!("0x{}", hex::encode(grant_tag));

        for (holder_hex, items) in [(&holder_a_hex, &items_a), (&holder_b_hex, &items_b)] {
            let items: Vec<serde_json::Value> = items
                .iter()
                .map(|i| serde_json::to_value(i).unwrap())
                .collect();
            pub_server
                .storage_put_symbols(serde_json::json!({
                    "holder": holder_hex,
                    "object": obj_hex.clone(),
                    "segment": 0,
                    "items": items,
                }))
                .await
                .unwrap();
        }

        // Bob resolves the NFT metadata and reads his unlinkable grant row over RPC.
        let nft_obj = pub_server
            .storage_get_nft_object(serde_json::json!({"nft": social_id}))
            .await
            .unwrap();
        assert_eq!(nft_obj["sealed"], true);
        assert_eq!(nft_obj["commitment"], hex::encode(sealed_key));

        let grant_res = pub_server
            .storage_get_grant(serde_json::json!({"grant_tag": grant_hex.clone()}))
            .await
            .unwrap();
        assert_eq!(grant_res["status"], "active");
        assert_eq!(grant_res["expires_at_epoch"], 25);
        assert_eq!(
            pub_server
                .storage_get_grant(serde_json::json!({"grant_tag": "0x12".to_string()}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );

        // The row carries the capsule's commitment; Bob checks the capsule he
        // was handed against it before opening it. Charlie cannot open it.
        assert_eq!(grant_res["capsule"], hex::encode(grant_row.capsule));
        let capsule = check_capsule(&grant_row, &capsule_bytes).unwrap();
        assert!(capsule.open_direct(&charlie_kp, &grant_tag).is_err());
        let (opened_obj, opened_key) = capsule.open_direct(&bob_kp, &grant_tag).unwrap();
        assert_eq!(opened_obj, sealed_key);
        assert_eq!(opened_key, owner_key);

        // Fetch Merkle-verified symbols from both holders, verify proofs client-side, and decrypt.
        let mut all_syms = Vec::new();
        for (holder_hex, first, count) in [
            (holder_a_hex, first_a, count_a),
            (holder_b_hex, first_b, count_b),
        ] {
            let page = pub_server
                .storage_get_symbols(serde_json::json!({"holder": holder_hex, "object": obj_hex.clone(), "segment": 0, "first_esi": first, "count": count}))
                .await
                .unwrap();
            let page_items: Vec<VerifiedSymbolItem> = page["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    serde_json::from_value(serde_json::json!({
                        "symbol": entry["symbol"].clone(),
                        "proof": entry["proof"].clone(),
                    }))
                    .unwrap()
                })
                .collect();
            let roots = crate::bud::registry::roots_from_json(&page["roots"]).unwrap();
            assert_eq!(roots.segments_root, sealed_up.record.segments_root);
            let head = &page_items[0];
            let sym_root = roots
                .resolve(
                    0,
                    head.symbol.esi,
                    &head.proof.segment_root,
                    &head.proof.segment_path,
                )
                .unwrap();
            verify_symbol_range_response(
                0,
                sym_root.root,
                u64::from(sym_root.count),
                profile.symbol_size,
                &crate::bud::symbol_protocol::SymbolRangeResponse {
                    items: page_items.clone(),
                },
            )
            .unwrap();
            // Each item's own path is what makes its symbol a decoder input.
            all_syms.extend(page_items.iter().map(|item| {
                crate::bud::symbol_protocol::verify_item_symbol(
                    &roots,
                    profile.symbol_size,
                    0,
                    item,
                )
                .unwrap()
            }));
        }
        assert_eq!(
            view_sealed(&sealed_up.record, &opened_key, all_syms).unwrap(),
            secret_payload
        );

        // G8 paid fallback decode must refuse sealed objects unconditionally.
        assert_eq!(
            pub_server
                .storage_get_content(serde_json::json!({"payer": format!("0x{}", hex::encode(payer.0)), "object": obj_hex, "receipt_id": format!("0x{}", hex::encode([0x99u8; 32])), "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS}))
                .await
                .unwrap_err()
                .code(),
            -32602
        );

        // Once consensus epoch reaches expires_at_epoch, `bud_storageGetGrant` reports `expired`.
        let mut expired_bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        expired_bc.state.epoch_index = 25;
        expired_bc
            .state
            .bud
            .set_directory(crate::bud::registry::BudRegistry::full_directory(4));
        expired_bc
            .state
            .bud
            .register_placed(alice.0, sealed_up.record, 10, 50)
            .unwrap();
        expired_bc
            .state
            .bud
            .bind_nft(bud_nft, alice.0, Some(alice.0), &sealed_key)
            .unwrap();
        expired_bc
            .state
            .bud
            .issue_view_grant(
                &bud_nft,
                &grant_nonce,
                &alice.0,
                (grant_row, &capsule_bytes),
                10,
            )
            .unwrap();
        let (exp_server, _) = setup_with_blockchain(expired_bc).await;
        let expired_grant = exp_server
            .storage_get_grant(serde_json::json!({"grant_tag": grant_hex}))
            .await
            .unwrap();
        assert_eq!(expired_grant["status"], "expired");
    }

    /// second descent: the node reads. A fresh node has a height of
    /// zero, no peers and nothing to sync, and every one of these reads says so
    /// in its own shape rather than failing. The address reads keep their
    /// refusal: an unparsable address is a client mistake, and it is answered
    /// with the field that failed, never with the zero that would look like an
    /// empty account.
    #[tokio::test]
    async fn rpc_node_reads_answer_zero_and_the_address_reads_name_their_field() {
        let (server, _chain) = setup().await;

        let health = server.health().await.unwrap();
        assert_eq!(
            health["status"],
            serde_json::json!("healthy"),
            "a node that is not syncing is healthy, not merely not red"
        );
        assert_eq!(
            health["blockHeight"],
            serde_json::json!("0x0"),
            "a fresh chain has no blocks to report"
        );
        assert!(
            record_answered(&server.node_info().await.unwrap()),
            "bud_nodeInfo"
        );
        assert!(
            record_answered(&server.get_status().await.unwrap()),
            "bud_getStatus"
        );
        assert!(
            record_answered(&server.get_validator_set().await.unwrap()),
            "bud_getValidatorSet"
        );
        assert!(
            record_answered(&server.get_slashing_history(None, None).await.unwrap()),
            "bud_getSlashingHistory"
        );
        assert!(
            server.get_slashing_history(None, Some(0)).await.is_err(),
            "bud_getSlashingHistory limit=0 must be refused"
        );
        assert!(
            record_answered(&server.get_restaked_validators().await.unwrap()),
            "bud_getRestakedValidators"
        );
        assert!(
            record_answered(&server.get_quantum_alarm().await.unwrap()),
            "bud_getQuantumAlarm"
        );
        assert!(
            record_answered(&server.get_external_intake_digest().await.unwrap()),
            "bud_getExternalIntakeDigest"
        );
        assert!(
            !server.syncing().await.unwrap(),
            "{name} is false before any peer has handed a block",
            name = "bud_syncing"
        );
        assert!(
            server.net_listening().await.unwrap(),
            "{name} reports the listener the caller is talking to",
            name = "bud_netListening"
        );
        assert_eq!(
            server.net_version().await.unwrap(),
            "45262",
            "{name} is the chain id, spelled as the test chain carries it",
            name = "bud_netVersion"
        );
        assert_eq!(
            server.net_peer_count().await.unwrap(),
            "0x0",
            "{name} counts peers, and a lone node has none",
            name = "bud_netPeerCount"
        );

        let stranger = Address([11u8; 32]);
        assert_eq!(
            server.get_nonce(stranger.to_hex()).await.unwrap(),
            "0x0",
            "{name} of an unseen account is zero, not absent",
            name = "bud_getNonce"
        );
        assert!(
            server
                .get_nonce("0xzz".to_string())
                .await
                .unwrap_err()
                .message()
                .contains("Invalid address"),
            "bud_getNonce names the field a caller mistyped"
        );
        assert!(
            server
                .get_account_proof("0xzz".to_string())
                .await
                .unwrap_err()
                .message()
                .contains("Invalid address"),
            "bud_getAccountProof refuses an address it cannot parse"
        );
    }

    /// third descent: the marketplace, data market, AI and directory
    /// listings. Every one of them is a delegation to the chain actor, so on a
    /// fresh chain each answers with an empty collection. The lock worth keeping
    /// is that none of them errors and none of them collapses to a flag: a
    /// wallet that reads `false` where a list belongs renders an outage as an
    /// empty market.
    #[tokio::test]
    async fn rpc_listing_reads_answer_with_their_records() {
        let (server, _chain) = setup().await;

        assert!(
            record_answered(&server.list_relays().await.unwrap()),
            "bud_listRelays"
        );
        assert!(
            record_answered(&server.list_gateways().await.unwrap()),
            "bud_listGateways"
        );
        let season = server.ticket_season(serde_json::json!({})).await.unwrap();
        assert!(season.is_null() || season.get("season").is_some());
        let none = serde_json::json!({ "owner": 0 });
        assert!(server.lane_owner(none).await.unwrap().is_null());
        let empty = serde_json::json!({});
        assert!(server.lane_owner(empty).await.is_err());
        let unsaid = serde_json::json!({ "height": 9, "leaf": "00".repeat(32) });
        assert!(server.lane_receipt(unsaid).await.is_err());
        let open_hour = serde_json::json!({ "hour": 9 });
        assert!(server.lane_hour(open_hour).await.is_err());
        assert!(server
            .lane_submit(serde_json::json!({ "messages": [] }))
            .await
            .is_err());
        let basket = serde_json::json!({ "prefix": "abcde" });
        assert_eq!(
            server.public_digest_prefix(basket).await.unwrap(),
            serde_json::json!([])
        );
        let odd = serde_json::json!({ "prefix": "abc" });
        assert!(server.public_digest_prefix(odd).await.is_err());
        let far = serde_json::json!({ "season": 70_000 });
        assert!(server.ticket_season(far).await.is_err());
        assert!(server.relayed_servers().await.unwrap().is_array());
        // A node that offers no relay carries nothing and seals no hour.
        let meter = serde_json::json!({ "owner": 0, "at": 2, "key": "00".repeat(32) });
        assert!(server.meter_open(meter.clone()).await.is_err());
        assert!(server.meter_pay(meter).await.is_err());
        let hour = serde_json::json!({ "hour": 0, "root": "00".repeat(32) });
        assert!(server.shared_lane_give(hour.clone()).await.is_err());
        assert!(server.shared_lane_place(hour).await.is_err());
        let envelope = serde_json::json!({
            "tag": "00".repeat(32),
            "envelope": "00".repeat(crate::bud::mailbox::ENVELOPE_SIZES[0]),
            "meter": 0,
        });
        assert!(server.mailbox_put(envelope).await.is_err());
        let question = serde_json::json!({ "server": "00".repeat(32), "sealed": "00" });
        assert!(server.relayed(question).await.is_err());
        assert!(
            record_answered(&server.market_get_offers(None, None).await.unwrap()),
            "bud_marketGetOffers"
        );
        assert!(server.market_get_offers(None, Some(0)).await.is_err());
        assert!(
            record_answered(&server.pollen_get_access_grants(None, None).await.unwrap()),
            "bud_dataMarketGetAccessGrants"
        );
        assert!(server
            .pollen_get_access_grants(None, Some(0))
            .await
            .is_err());
        assert!(
            record_answered(&server.pollen_get_data_assets(None, None).await.unwrap()),
            "bud_dataMarketGetDataAssets"
        );
        assert!(server.pollen_get_data_assets(None, Some(0)).await.is_err());
        assert!(
            record_answered(
                &server
                    .pollen_get_purchase_receipts(None, None)
                    .await
                    .unwrap()
            ),
            "bud_dataMarketGetPurchaseReceipts"
        );
        assert!(server
            .pollen_get_purchase_receipts(None, Some(0))
            .await
            .is_err());
        assert!(
            record_answered(
                &server
                    .pollen_get_sale_authorizations(None, None)
                    .await
                    .unwrap()
            ),
            "bud_dataMarketGetSaleAuthorizations"
        );
        assert!(server
            .pollen_get_sale_authorizations(None, Some(0))
            .await
            .is_err());
        assert!(
            record_answered(&server.ai_agent_ranking().await.unwrap()),
            "bud_aiAgentRanking"
        );
        assert!(
            record_answered(&server.ai_get_active_verifiers().await.unwrap()),
            "bud_aiGetActiveVerifiers"
        );
        assert!(
            record_answered(&server.ai_open_requests().await.unwrap()),
            "bud_aiOpenRequests"
        );
        assert!(
            record_answered(&server.ai_verifier_ranking().await.unwrap()),
            "bud_aiVerifierRanking"
        );
        assert!(
            record_answered(&server.ai_verifier_whitelist().await.unwrap()),
            "bud_aiVerifierWhitelist"
        );
        assert!(
            record_answered(&server.ai_stats().await.unwrap()),
            "bud_aiInferenceStats"
        );
        assert!(
            record_answered(&server.budlumxyz_get_apps(None, None).await.unwrap()),
            "bud_hubGetApps"
        );
        assert!(server.budlumxyz_get_apps(None, Some(0)).await.is_err());
        assert!(
            record_answered(
                &server
                    .budlumxyz_get_app_binding_apps(None, None)
                    .await
                    .unwrap()
            ),
            "bud_hubGetAppBindingApps"
        );
        assert!(server
            .budlumxyz_get_app_binding_apps(None, Some(0))
            .await
            .is_err());
    }

    /// the estimate is the fee the chain will actually enforce for
    /// this transaction, not the base fee. Invariant:
    /// `bud_estimateGas` must not quote `base_fee` alone while admission charges
    /// `required_fee`, which bills the proportional cut on a transfer
    /// (`transfer_fee_ppm` of the amount, on top of the base fee) and a
    /// multiplied base fee for a governance proposal. A wallet sized its
    /// transaction from the quote and was previously refused for the fee the RPC had
    /// suggested without proportional accounting.
    ///
    /// Canary: restore `Ok(Self::to_hex(base_fee))` in `estimate_gas` and this
    /// fails: the proportional cut alone is 1% of the amount.
    #[tokio::test]
    async fn estimate_gas_quotes_the_proportional_transfer_fee() {
        use crate::registry::params::PPM_DENOMINATOR;

        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let mut params = *blockchain.state.registry.params();
        params.transfer_fee_ppm = 10_000; // 1% of the amount
        blockchain.state.registry.set_params(params);
        let base_fee = blockchain.state.base_fee;
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let amount = 1_000_000u64;
        let mut tx = Transaction::new_with_chain_id(
            Address::from([1u8; 32]),
            Address::from([2u8; 32]),
            amount,
            0, // the caller is asking what to pay
            0,
            vec![],
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();

        let estimate = server.estimate_gas(tx).await.expect("estimate");
        let estimate = u64::from_str_radix(estimate.trim_start_matches("0x"), 16).expect("hex");

        // The charge the admission rule computes: `required_transfer_fee` is
        // the function `bud_estimateGas` must agree with.
        let proportional = amount * params.transfer_fee_ppm / PPM_DENOMINATOR;
        assert!(
            proportional > 0,
            "the fixture must charge a proportional cut"
        );
        let charged = params.required_transfer_fee(amount, base_fee);
        assert_eq!(charged, base_fee + proportional);
        assert_eq!(
            estimate, charged,
            "the estimate must be what the chain charges, not the base fee alone"
        );
        assert_ne!(
            estimate, base_fee,
            "estimate must include proportional fee in addition to base fee"
        );
    }

    // ---------------------------------------------------------------------
    // Method coverage.
    //
    // Each pair below observes an answer and the refusal the handler names.
    // The behavioural completeness rule in `src/rpc/method_class.rs` checks
    // the actual call and its success/refusal assertion, not just these names.
    // Methods whose trait declaration has no argument require only an answer.
    // ---------------------------------------------------------------------

    #[tokio::test]
    async fn data_market_build_ai_input_ref_ok_and_refused() {
        let (server, _chain) = setup().await;
        let asset = "11".repeat(32);
        let grant = "22".repeat(32);
        let answer = server
            .pollen_build_ai_input_ref(asset.clone(), grant)
            .await
            .unwrap();
        assert_eq!(answer["assetId"], asset);
        assert!(answer["inputRefHex"].as_str().unwrap().starts_with("0x"));
        let error = server
            .pollen_build_ai_input_ref("not-hex".to_string(), "22".repeat(32))
            .await
            .unwrap_err();
        assert_eq!(error.code(), -32602);
    }

    #[tokio::test]
    async fn data_market_prepare_sale_authorization_ok_and_refused() {
        let (server, _chain) = setup().await;
        let seller = test_address(0x41);
        let asset = "11".repeat(32);
        let terms = "33".repeat(32);
        let answer = server
            .pollen_prepare_sale_authorization(
                seller.clone(),
                asset.clone(),
                7,
                1_000,
                2,
                terms.clone(),
            )
            .await
            .unwrap();
        assert_eq!(answer["assetId"], asset);
        assert!(answer["signingHash"].as_str().unwrap().starts_with("0x"));
        let error = server
            .pollen_prepare_sale_authorization(seller, asset, 0, 1_000, 2, terms)
            .await
            .unwrap_err();
        assert_eq!(error.code(), -32602);
    }

    #[tokio::test]
    async fn data_market_prepare_purchase_ok_and_refused() {
        use crate::bud::ContentId;
        use crate::crypto::primitives::KeyPair;
        use crate::data_market::{MarketplaceRegistry, SaleAuthorization, Signature64};

        let seller_keys = KeyPair::from_seed(&[0x41; 32]).unwrap();
        let seller = Address::from(seller_keys.public_key_bytes());
        let buyer_keys = KeyPair::from_seed(&[0x42; 32]).unwrap();
        let buyer = Address::from(buyer_keys.public_key_bytes());
        let asset = DataAsset::new(seller, ContentId::public(b"rpc sale"), [0x51; 32], true);
        let mut authorization =
            SaleAuthorization::new_unsigned(asset.asset_id, seller, 7, 0, 1_000, 2, [0x52; 32]);
        authorization.seller_signature =
            Signature64::from(seller_keys.sign(&authorization.signing_hash()));

        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45267, None);
        blockchain
            .state
            .marketplace
            .register_data_asset(asset)
            .unwrap();
        blockchain
            .state
            .marketplace
            .create_sale_authorization(authorization.clone())
            .unwrap();
        let (server, _chain) = setup_with_blockchain(blockchain).await;
        let payment = [0x53; 32];
        let signing_hash = MarketplaceRegistry::purchase_signing_hash(
            &authorization,
            buyer,
            buyer,
            0,
            10,
            5,
            payment,
        )
        .unwrap();
        let aid = authorization.authorization_id.to_hex();
        let buyer_hex = buyer.to_hex();
        let pc = hex::encode(payment);
        let signature = hex::encode(buyer_keys.sign(&signing_hash));
        let answer = server
            .pollen_prepare_purchase(
                aid.clone(),
                buyer_hex.clone(),
                buyer_hex.clone(),
                10,
                5,
                pc.clone(),
                signature,
            )
            .await
            .unwrap();
        assert_eq!(answer["authorizationId"], aid);
        assert!(answer["note"].as_str().unwrap().contains("prepare-only"));
        let error = server
            .pollen_prepare_purchase(
                aid,
                buyer_hex.clone(),
                buyer_hex,
                10,
                5,
                pc,
                "00".to_string(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), -32602);
    }

    /// A well-formed 32-byte address whose bytes are readable in a failure:
    /// `test_address(7)` is `0x0707..07`.
    fn test_address(seed: u8) -> String {
        let byte = format!("{seed:02x}");
        format!("0x{}", byte.repeat(32))
    }

    #[tokio::test]
    async fn chain_id_ok_reports_the_configured_chain() {
        let (server, _chain) = setup().await;
        let answer = server.chain_id().await.expect("chain id");
        assert_eq!(
            answer,
            format!("0x{:x}", crate::core::transaction::DEFAULT_CHAIN_ID)
        );
    }

    #[tokio::test]
    async fn block_number_ok_is_the_chain_height() {
        let (server, chain) = setup().await;
        let answer = server.block_number().await.expect("block number");
        let height = u64::from_str_radix(answer.trim_start_matches("0x"), 16).expect("hex");
        assert_eq!(height, chain.get_height().await);
    }

    #[tokio::test]
    async fn get_block_by_number_ok_answers_genesis() {
        let (server, _chain) = setup().await;
        let block = server.get_block_by_number(0).await.expect("genesis");
        assert!(!block.is_null(), "height 0 is the genesis block");
        assert_eq!(block["number"], serde_json::json!("0x0"));
    }

    /// A height this node does not hold is `null`, not an error: absence is a
    /// positive answer and the client must be able to tell it from a failure.
    #[tokio::test]
    async fn get_block_by_number_refused_to_invent_a_block_it_does_not_hold() {
        let (server, _chain) = setup().await;
        let answer = server
            .get_block_by_number(u64::MAX)
            .await
            .expect("an absent block is not an error");
        assert!(answer.is_null());
        assert!(!answer.is_object());
    }

    #[tokio::test]
    async fn get_block_by_hash_ok_looks_up_the_genesis_hash() {
        let (server, chain) = setup().await;
        let genesis = chain.get_block(0).await.expect("genesis");
        // The chain stores the hash without the `0x` prefix and the handler
        // strips one if it is there, so both spellings must find the block.
        let bare = genesis.hash.clone();
        let prefixed = format!("0x{bare}");
        assert!(!bare.is_empty(), "the genesis block must carry a hash");
        for hash in [prefixed, bare] {
            let block = server.get_block_by_hash(hash).await.expect("lookup");
            assert_eq!(block["number"], serde_json::json!("0x0"));
        }
    }

    #[tokio::test]
    async fn get_block_by_hash_refused_to_invent_a_block_for_an_unknown_hash() {
        let (server, _chain) = setup().await;
        let answer = server
            .get_block_by_hash(format!("0x{}", "ab".repeat(32)))
            .await
            .expect("absent hash is a null answer");
        assert!(answer.is_null());
        assert!(!answer.is_object());
    }

    #[tokio::test]
    async fn get_balance_ok_reports_a_hex_amount() {
        let (server, _chain) = setup().await;
        let balance = server
            .get_balance(test_address(7))
            .await
            .expect("balance read");
        assert!(balance.starts_with("0x"));
        u64::from_str_radix(balance.trim_start_matches("0x"), 16).expect("hex amount");
    }

    #[tokio::test]
    async fn get_balance_refused_for_a_malformed_address() {
        let (server, _chain) = setup().await;
        let refused = server
            .get_balance("0xnot-an-address".into())
            .await
            .expect_err("a malformed address must be refused");
        assert_eq!(refused.code(), -32602);
        assert!(refused.message().contains("Invalid address"));
    }

    #[tokio::test]
    async fn get_nonce_ok_reports_a_hex_nonce() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let holder = Address::from([8u8; 32]);
        blockchain.state.get_or_create(&holder).nonce = 5;
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let nonce = server
            .get_nonce(format!("0x{}", "08".repeat(32)))
            .await
            .expect("nonce read");
        assert_eq!(
            u64::from_str_radix(nonce.trim_start_matches("0x"), 16).expect("hex nonce"),
            5,
            "the answer must be the account's nonce, not a constant"
        );
    }

    #[tokio::test]
    async fn get_nonce_refused_for_a_short_address() {
        let (server, _chain) = setup().await;
        let refused = server
            .get_nonce("0x1234".into())
            .await
            .expect_err("a short address must be refused");
        assert_eq!(refused.code(), -32602);
    }

    #[tokio::test]
    async fn get_auth_policy_ok_reports_the_devices_and_version() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let root =
            crate::crypto::key_derivation::RootSecret::derive(&[0x71; 32], "").expect("root");
        let mut device = root
            .policy_account(
                0,
                0,
                0,
                &[0; 32],
                crate::crypto::auth_policy::DeviceRow::TestFast,
                0,
            )
            .expect("device");
        let account = Address::from(device.address);
        let keys = device.signer.keys().clone();
        let mut opening = crate::core::transaction::Transaction::new_with_chain_id(
            account,
            Address::from([9u8; 32]),
            1,
            1,
            0,
            Vec::new(),
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        opening
            .sign_v10(&mut device.signer, 0, true, &[0; 32])
            .expect("signs");
        let schemes = blockchain.state.scheme_registry.clone();
        opening
            .authorize_policy(&mut blockchain.state.auth_policies, &schemes, 1, false)
            .expect("open the policy");
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let empty = server
            .get_auth_policy(format!("0x{}", "09".repeat(32)))
            .await
            .expect("an account without a policy answers null");
        assert!(empty.is_null());
        let policy = server
            .get_auth_policy(format!("0x{}", hex::encode(account.as_bytes())))
            .await
            .expect("policy read");
        assert_eq!(policy["version"], 0);
        assert_eq!(policy["devices"][0]["next_leaf"], 1);
        assert_eq!(policy["classical"], hex::encode(keys.ed25519));
        assert_eq!(policy["opening_device"], hex::encode(keys.device.digest()));
        assert_eq!(policy["devices"][0]["tag"], 0);
    }

    #[tokio::test]
    async fn get_auth_policy_refused_for_a_short_address() {
        let (server, _chain) = setup().await;
        let refused = server
            .get_auth_policy("0x1234".into())
            .await
            .expect_err("a short address must be refused");
        assert_eq!(refused.code(), -32602);
    }

    #[tokio::test]
    async fn gas_price_ok_reports_the_base_fee() {
        let (server, chain) = setup().await;
        let price = server.gas_price().await.expect("gas price");
        assert_eq!(
            u64::from_str_radix(price.trim_start_matches("0x"), 16).expect("hex"),
            chain.get_base_fee().await
        );
    }

    /// A transaction whose wire encoding exceeds the transport ceiling is
    /// refused before any fee arithmetic happens.
    #[tokio::test]
    async fn estimate_gas_refused_for_an_oversized_transaction() {
        let (server, _chain) = setup().await;
        let mut tx = Transaction::new_with_chain_id(
            Address::from([1u8; 32]),
            Address::zero(),
            1,
            0,
            0,
            vec![0u8; crate::consensus::budget::MAX_TX_BYTES + 1],
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();
        let refused = server
            .estimate_gas(tx)
            .await
            .expect_err("an oversized transaction must be refused");
        assert_eq!(refused.code(), -32602);
        assert!(refused.message().contains("Transaction too large"));
    }

    /// The success arm: a funded sender signs a V4 transfer over the chain id
    /// and the pool admits it, answering with the hash it was admitted under.
    #[tokio::test]
    async fn send_raw_transaction_ok_returns_the_admitted_hash() {
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);
        let keypair = crate::crypto::primitives::KeyPair::generate().expect("ed25519 key");
        let sender = Address::from(keypair.public_key_bytes());
        blockchain.state.add_balance(&sender, 1_000);
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let mut tx = Transaction::new_with_chain_id(
            sender,
            Address::from([9u8; 32]),
            1,
            1,
            0,
            vec![],
            crate::core::transaction::DEFAULT_CHAIN_ID,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.sign(&keypair);
        let hash = server
            .send_raw_transaction(tx)
            .await
            .expect("a funded, signed transfer is admitted");
        assert!(hash.starts_with("0x"));
        assert_eq!(hash.trim_start_matches("0x").len(), 64);
    }

    /// A signed, well-formed transaction from an account with no funds is
    /// refused by the pool, and the refusal names the pool's reason rather than
    /// a generic failure.
    #[tokio::test]
    async fn send_raw_transaction_refused_for_an_unfunded_sender() {
        let (server, _chain) = setup().await;
        let keypair = crate::crypto::primitives::KeyPair::generate().expect("ed25519 key");
        let mut tx = Transaction::new_with_chain_id(
            Address::from(keypair.public_key_bytes()),
            Address::from([9u8; 32]),
            1,
            1,
            0,
            vec![],
            crate::core::transaction::DEFAULT_CHAIN_ID,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.sign(&keypair);
        let refused = server
            .send_raw_transaction(tx)
            .await
            .expect_err("an unfunded sender cannot pay the amount and the fee");
        assert_eq!(refused.code(), -32602);
        let message = refused.message();
        assert!(
            message.contains("Invalid params") || message.contains("Mempool error"),
            "the refusal must name the pool's reason, got: {message}"
        );
    }

    #[tokio::test]
    async fn send_raw_transaction_refused_without_a_signature() {
        let (server, _chain) = setup().await;
        let mut tx = Transaction::new_with_chain_id(
            Address::from([2u8; 32]),
            Address::from([3u8; 32]),
            10,
            10,
            0,
            vec![],
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();
        let refused = server
            .send_raw_transaction(tx)
            .await
            .expect_err("an unsigned transaction must be refused");
        assert_eq!(refused.code(), -32602);
        assert!(refused.message().contains("Invalid transaction signature"));
    }

    #[tokio::test]
    async fn send_raw_transaction_refused_for_an_oversized_transaction() {
        let (server, _chain) = setup().await;
        let mut tx = Transaction::new_with_chain_id(
            Address::from([2u8; 32]),
            Address::from([3u8; 32]),
            10,
            10,
            0,
            vec![0u8; crate::consensus::budget::MAX_TX_BYTES + 1],
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();
        let refused = server
            .send_raw_transaction(tx)
            .await
            .expect_err("oversized transaction must be refused");
        assert!(refused.message().contains("Transaction too large"));
    }

    #[tokio::test]
    async fn net_version_ok_is_the_chain_id_in_decimal() {
        let (server, chain) = setup().await;
        let version = server.net_version().await.expect("net version");
        assert_eq!(version, chain.get_chain_id().await.to_string());
    }

    /// `net_listening` answers for a listener that is serving. The server
    /// object here is built but not bound to a socket, so the honest assertion
    /// is that the flag is a decision this process makes and not a constant
    /// copied from a comment: it is `true` only while the node handle is alive.
    #[tokio::test]
    async fn net_listening_ok_is_true_for_a_live_node_handle() {
        let (server, _chain) = setup().await;
        assert!(server.net_listening().await.expect("listening"));
    }

    #[tokio::test]
    async fn net_peer_count_ok_is_a_hex_count() {
        let (server, _chain) = setup().await;
        let count = server.net_peer_count().await.expect("peer count");
        assert_eq!(count, "0x0", "a fresh test node has no peers");
    }

    #[tokio::test]
    async fn health_ok_reports_a_status_and_height() {
        let (server, _chain) = setup().await;
        let health = server.health().await.expect("health");
        assert!(health["status"].is_string());
        assert!(health["blockHeight"]
            .as_str()
            .is_some_and(|h| h.starts_with("0x")));
    }

    #[tokio::test]
    async fn node_info_ok_reports_the_listener_and_chain() {
        let (server, chain) = setup().await;
        let info = server.node_info().await.expect("node info");
        assert_eq!(
            info["chainId"],
            serde_json::json!(format!("0x{:x}", chain.get_chain_id().await))
        );
        // The listener column is part of the answer: a client must be able to
        // tell an operator surface from a public one.
        assert_eq!(info["rpcMode"], serde_json::json!("operator"));
    }

    fn assert_ethereum_opening_refusal(
        error: &jsonrpsee::types::error::ErrorObjectOwned,
        method: &str,
        native_door: &str,
    ) {
        assert_eq!(error.code(), -32004, "unexpected code for {method}");
        assert!(
            error.message().contains(method),
            "the refusal must name {method}: {}",
            error.message()
        );
        let data = error.data().map(ToString::to_string).unwrap_or_default();
        assert!(
            data.contains(native_door),
            "{method} must name its native door {native_door}: {data}"
        );
    }

    fn assert_ethereum_filter_error(
        error: &jsonrpsee::types::error::ErrorObjectOwned,
        code: i32,
        reason: &str,
    ) {
        assert_eq!(error.code(), code);
        let data = error.data().map(ToString::to_string).unwrap_or_default();
        assert!(
            data.contains(&format!("\"reason\":\"{reason}\"")),
            "missing machine-readable {reason}: {data}"
        );
    }

    #[tokio::test]
    async fn ethereum_opening_chain_reads_match_native_chain_state() {
        let (server, chain) = setup().await;

        let version = server.web3_client_version().await.unwrap();
        assert!(version.starts_with("budlum-core/v"));
        assert!(version.ends_with(&format!("chain-{}", chain.get_chain_id().await)));

        // These are deliberately the compat handlers, not the similarly named
        // native `bud_netVersion` and `bud_netListening` methods.
        assert_eq!(
            server.compat_net_version().await.unwrap(),
            chain.get_chain_id().await.to_string()
        );
        assert!(server.compat_net_listening().await.unwrap());
        assert_eq!(
            server.eth_chain_id().await.unwrap(),
            format!("0x{:x}", chain.get_chain_id().await)
        );
        assert_eq!(
            server.eth_syncing().await.unwrap(),
            serde_json::json!(false)
        );
        assert_eq!(
            server.eth_block_number().await.unwrap(),
            format!("0x{:x}", chain.get_height().await)
        );
        assert_eq!(
            server.eth_gas_price().await.unwrap(),
            format!("0x{:x}", chain.get_base_fee().await)
        );
        assert_eq!(server.eth_max_priority_fee_per_gas().await.unwrap(), "0x0");
        assert_eq!(server.eth_accounts().await.unwrap(), serde_json::json!([]));
    }

    #[tokio::test]
    async fn ethereum_opening_unsupported_methods_refuse_with_named_native_doors() {
        let (server, _chain) = setup().await;
        let address = format!("0x{}", "11".repeat(20));
        let hash = format!("0x{}", "22".repeat(32));
        let call = serde_json::json!({"to": address, "data": "0x"});

        let error = server
            .eth_get_balance(address.clone(), None)
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_getBalance", "bud_getBalance");
        let error = server
            .eth_get_code(address.clone(), None)
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_getCode", "bud_getAccountProof");
        let error = server
            .eth_get_storage_at(address.clone(), "0x0".into(), None)
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_getStorageAt", "bud_getAccountProof");
        let error = server
            .eth_get_transaction_count(address.clone(), None)
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_getTransactionCount", "bud_getNonce");
        let error = server.eth_call(call.clone(), None).await.unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_call", "bud_txPrecheck");
        let error = server
            .eth_estimate_gas(call.clone(), None)
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_estimateGas", "bud_estimateGas");
        let error = server
            .eth_create_access_list(call.clone(), None)
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_createAccessList", "bud_txPrecheck");
        let error = server
            .eth_fee_history("0x1".into(), "latest".into(), None)
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_feeHistory", "bud_gasPrice");
        let error = server
            .eth_send_raw_transaction("0x00".into())
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_sendRawTransaction", "bud_sendRawTransaction");
        let error = server
            .eth_get_block_by_number("latest".into(), None)
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_getBlockByNumber", "bud_getBlockByNumber");
        let error = server
            .eth_get_block_by_hash(hash.clone(), None)
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_getBlockByHash", "bud_getBlockByHash");
        let error = server
            .eth_get_block_transaction_count_by_number("latest".into())
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(
            &error,
            "eth_getBlockTransactionCountByNumber",
            "bud_getBlockByNumber",
        );
        let error = server
            .eth_get_block_transaction_count_by_hash(hash.clone())
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(
            &error,
            "eth_getBlockTransactionCountByHash",
            "bud_getBlockByHash",
        );
        let error = server
            .eth_get_transaction_by_hash(hash.clone())
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(
            &error,
            "eth_getTransactionByHash",
            "bud_getTransactionByHash",
        );
        let error = server
            .eth_get_transaction_by_block_number_and_index("latest".into(), "0x0".into())
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(
            &error,
            "eth_getTransactionByBlockNumberAndIndex",
            "bud_getBlockByNumber",
        );
        let error = server
            .eth_get_transaction_receipt(hash.clone())
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(
            &error,
            "eth_getTransactionReceipt",
            "bud_getTransactionReceipt",
        );
        let error = server
            .eth_get_block_receipts("latest".into())
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_getBlockReceipts", "bud_getBlockByNumber");
        let error = server
            .eth_get_logs(serde_json::json!({}))
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(&error, "eth_getLogs", "bud_getTransactionReceipt");
        let error = server
            .debug_trace_transaction(hash, None)
            .await
            .unwrap_err();
        assert_ethereum_opening_refusal(
            &error,
            "debug_traceTransaction",
            "bud_getTransactionReceipt",
        );
        let error = server.debug_trace_call(call, None, None).await.unwrap_err();
        assert_ethereum_opening_refusal(&error, "debug_traceCall", "bud_txPrecheck");

        let error = server
            .eth_get_proof(address, serde_json::json!([]), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), -32601);
        assert!(error.message().contains("eth_getProof"));
        assert!(error.message().contains("bud_getAccountProof"));
    }

    #[tokio::test]
    async fn ethereum_bounded_filters_use_hex_ids_connection_ownership_and_honest_refusals() {
        let (server, _chain) = setup().await;
        let mut owner = jsonrpsee::Extensions::new();
        owner.insert(jsonrpsee::ConnectionId(7));

        let filter_id = server
            .eth_new_filter(&owner, serde_json::json!({"topics": []}))
            .await
            .unwrap();
        assert_eq!(filter_id, serde_json::json!("0x0"));
        let filter_id = filter_id.as_str().unwrap().to_string();
        let block_id = server.eth_new_block_filter(&owner).await.unwrap();
        assert_eq!(block_id, serde_json::json!("0x1"));
        let block_id = block_id.as_str().unwrap().to_string();

        let error = server
            .eth_get_filter_changes(&owner, filter_id.clone())
            .await
            .unwrap_err();
        assert_ethereum_filter_error(&error, -32004, "no_execution_environment");
        let error = server
            .eth_get_filter_logs(&owner, filter_id.clone())
            .await
            .unwrap_err();
        assert_ethereum_filter_error(&error, -32004, "no_execution_environment");

        assert_eq!(
            server
                .eth_uninstall_filter(&owner, "0xdead".into())
                .await
                .unwrap(),
            serde_json::json!(false),
            "an unknown id is an ordinary uninstall miss"
        );
        let error = server
            .eth_uninstall_filter(&owner, "not-hex".into())
            .await
            .unwrap_err();
        assert_ethereum_filter_error(&error, -32602, "invalid_filter_id");

        let mut foreign = jsonrpsee::Extensions::new();
        foreign.insert(jsonrpsee::ConnectionId(9));
        let error = server
            .eth_get_filter_changes(&foreign, filter_id.clone())
            .await
            .unwrap_err();
        assert_ethereum_filter_error(&error, -32602, "unknown_filter");
        let error = server
            .eth_get_filter_logs(&foreign, filter_id.clone())
            .await
            .unwrap_err();
        assert_ethereum_filter_error(&error, -32602, "unknown_filter");
        assert_eq!(
            server
                .eth_uninstall_filter(&foreign, filter_id.clone())
                .await
                .unwrap(),
            serde_json::json!(false),
            "a foreign uninstall neither reveals nor removes the filter"
        );

        let anonymous = jsonrpsee::Extensions::new();
        let error = server.eth_new_block_filter(&anonymous).await.unwrap_err();
        assert_ethereum_filter_error(&error, -32603, "connection_identity_unavailable");

        assert_eq!(
            server.eth_uninstall_filter(&owner, block_id).await.unwrap(),
            serde_json::json!(true)
        );
        assert_eq!(
            server
                .eth_uninstall_filter(&owner, filter_id)
                .await
                .unwrap(),
            serde_json::json!(true),
            "the foreign uninstall left the owner's filter live"
        );

        let oversized = serde_json::json!({
            "data": "x".repeat(
                crate::rpc::compat::ethereum::filters::MAX_FILTER_SPEC_BYTES + 1
            )
        });
        let error = server.eth_new_filter(&owner, oversized).await.unwrap_err();
        assert_ethereum_filter_error(&error, -32602, "spec_too_large");
    }

    #[tokio::test]
    async fn aptos_dedicated_listener_serves_rest_without_json_rpc() {
        let consensus = Arc::new(PoWEngine::new(0));
        let blockchain = Blockchain::new(consensus, None, 45267, None);
        let (chain_actor, chain) = ChainActor::new(blockchain);
        tokio::spawn(async move {
            chain_actor.run().await;
        });
        let node_struct = Node::new(chain.clone()).unwrap();
        let server = RpcServer::with_security_and_mode(
            chain,
            node_struct.get_client(),
            RpcSecurityConfig::operator_default(),
            RpcMode::Public,
        );
        let rpc_addr = free_loopback().await;
        let aptos_addr = free_loopback().await;
        server
            .with_aptos_listener(aptos_addr.to_string())
            .run(rpc_addr.to_string())
            .await
            .expect("both listeners bind");

        let health = request(aptos_addr, "/v1/-/healthy", "").await;
        assert!(health.starts_with("HTTP/1.1 200"), "{health}");
        assert!(health.ends_with("aptos-node:ok"), "{health}");
        let not_json_rpc = request(aptos_addr, "/", "").await;
        assert!(not_json_rpc.starts_with("HTTP/1.1 404"), "{not_json_rpc}");
        assert!(not_json_rpc.contains("No Aptos REST route"));
    }

    /// A second node of one machine meets the first one's compatibility
    /// listeners, which no operator typed: the error says which it is and what
    /// moves it.
    #[tokio::test]
    async fn a_taken_compatibility_listener_is_named() {
        let consensus = Arc::new(PoWEngine::new(0));
        let blockchain = Blockchain::new(consensus, None, 45267, None);
        let (chain_actor, chain) = ChainActor::new(blockchain);
        tokio::spawn(async move {
            chain_actor.run().await;
        });
        let client = Node::new(chain.clone()).unwrap().get_client();
        let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken = (taken.local_addr().unwrap().to_string(), taken);
        for (variable, solana) in [
            ("BUDLUM_APTOS_LISTENER", false),
            ("BUDLUM_SOLANA_LISTENER", true),
        ] {
            let server = RpcServer::with_security_and_mode(
                chain.clone(),
                client.clone(),
                RpcSecurityConfig::operator_default(),
                RpcMode::Public,
            );
            let server = if solana {
                server.with_solana_listener(taken.0.clone())
            } else {
                server.with_aptos_listener(taken.0.clone())
            };
            let error = server
                .run(free_loopback().await.to_string())
                .await
                .expect_err("the address is taken")
                .to_string();
            assert!(error.contains(&taken.0), "{error}");
            assert!(error.contains(variable), "{error}");
        }
    }

    #[tokio::test]
    async fn aptos_shared_listener_uses_rpc_admission() {
        let consensus = Arc::new(PoWEngine::new(0));
        let blockchain = Blockchain::new(consensus, None, 45267, None);
        let (chain_actor, chain) = ChainActor::new(blockchain);
        tokio::spawn(async move {
            chain_actor.run().await;
        });
        let node_struct = Node::new(chain.clone()).unwrap();
        let security = RpcSecurityConfig {
            auth_required: true,
            api_key: Some("aptos-test-key".to_string()),
            ..RpcSecurityConfig::default()
        };
        let server = RpcServer::with_security_and_mode(
            chain,
            node_struct.get_client(),
            security,
            RpcMode::Public,
        );
        let addr = free_loopback().await;
        server
            .run(addr.to_string())
            .await
            .expect("the shared listener binds");

        let refused = request(addr, "/v1/-/healthy", "").await;
        assert!(refused.starts_with("HTTP/1.1 401"), "{refused}");
        let accepted = request(addr, "/v1/-/healthy", "x-api-key: aptos-test-key\r\n").await;
        assert!(accepted.starts_with("HTTP/1.1 200"), "{accepted}");
        assert!(accepted.ends_with("aptos-node:ok"), "{accepted}");
    }

    #[tokio::test]
    async fn solana_handlers_honor_commitment_and_refuse_submission() {
        let (server, _chain) = setup().await;
        let processed = crate::rpc::compat::solana::subscriptions::SlotConfig {
            commitment: Some(crate::rpc::compat::solana::subscriptions::Commitment::Processed),
        };
        let finalized = crate::rpc::compat::solana::subscriptions::SlotConfig {
            commitment: Some(crate::rpc::compat::solana::subscriptions::Commitment::Finalized),
        };
        assert_eq!(
            server
                .solana_get_slot(Some(processed))
                .await
                .expect("processed slot"),
            0,
        );
        let expected_finalized = _chain.get_finalized_height().await;
        assert_eq!(
            server
                .solana_get_block_height(Some(finalized))
                .await
                .expect("finalized height"),
            expected_finalized,
        );
        let refusal = server
            .solana_send_transaction(String::from("AA=="), None)
            .await
            .expect_err("an unwired submission cannot return a signature");
        assert_eq!(refusal.code(), -32004);
        assert!(refusal.message().contains("bud_sendRawTransaction"));
    }

    /// Every client of a TLS proxy reaches the node from the proxy's address.
    /// One that opens requests and never finishes them, and WebSockets it
    /// never uses, reaches its own limit and not the listener's.
    #[tokio::test]
    async fn one_client_behind_a_proxy_does_not_take_the_listener() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const SHARE: usize = 32;
        let (_, chain) = setup().await;
        let node = Node::new(chain.clone()).expect("node");
        let security = RpcSecurityConfig {
            auth_required: false,
            allowed_ips: Vec::new(),
            trusted_proxies: vec!["127.0.0.1".into()],
            rate_limit_per_minute: Some(10_000),
            max_connections: Some(500),
            ..RpcSecurityConfig::default()
        };
        let server =
            RpcServer::with_security_and_mode(chain, node.get_client(), security, RpcMode::Public);
        let addr = free_loopback().await;
        server.run(addr.to_string()).await.expect("the listener");

        let ask = |client: &'static str| async move {
            let forwarded = format!("X-Forwarded-For: {client}\r\n");
            let body = r#"{"jsonrpc":"2.0","id":1,"method":"bud_blockNumber","params":[]}"#;
            let request = format!(
                "POST / HTTP/1.1\r\nHost: {addr}\r\n{forwarded}content-type: application/json\r\n\
                 content-length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
            stream.write_all(request.as_bytes()).await.expect("write");
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.expect("read");
            answer
        };
        let taken = "203.0.113.7";
        let first = ask(taken).await;
        assert!(first.starts_with("HTTP/1.1 200"), "{first}");

        let mut open = Vec::new();
        for n in 0..SHARE {
            let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let rest = if n % 2 == 0 {
                "content-type: application/json\r\ncontent-length: 10\r\n\r\n{"
            } else {
                "Upgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            };
            let method = if n % 2 == 0 { "POST" } else { "GET" };
            let head = format!(
                "{method} / HTTP/1.1\r\nHost: {addr}\r\nX-Forwarded-For: {taken}\r\n{rest}"
            );
            stream.write_all(head.as_bytes()).await.expect("write");
            if n % 2 == 1 {
                let mut seen = [0u8; 12];
                stream.read_exact(&mut seen).await.expect("an answer");
                assert_eq!(&seen, b"HTTP/1.1 101", "WebSocket {n}");
            }
            open.push(stream);
        }
        let settles = |status: &'static str| async move {
            for _ in 0..100 {
                if ask(taken).await.starts_with(status) {
                    return true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            false
        };
        assert!(settles("HTTP/1.1 429").await, "the client holds its share");
        let neighbour = ask("203.0.113.8").await;
        assert!(neighbour.starts_with("HTTP/1.1 200"), "{neighbour}");
        drop(open);
        assert!(
            settles("HTTP/1.1 200").await,
            "a closed connection holds on"
        );
    }

    #[tokio::test]
    async fn solana_dedicated_listener_enforces_admission_and_method_filter() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn rpc(addr: std::net::SocketAddr, method: &str, api_key: Option<&str>) -> String {
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
            let key = api_key
                .map(|key| format!("x-api-key: {key}\r\n"))
                .unwrap_or_default();
            let mut stream = tokio::net::TcpStream::connect(addr)
                .await
                .expect("connect Solana RPC");
            let request = format!(
                "POST / HTTP/1.1\r\nHost: {addr}\r\n{key}content-type: application/json\r\ncontent-length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len(),
            );
            stream
                .write_all(request.as_bytes())
                .await
                .expect("write RPC");
            let mut response = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                stream.read_to_end(&mut response),
            )
            .await
            .expect("RPC response timeout")
            .expect("read RPC");
            String::from_utf8(response).expect("UTF-8 RPC response")
        }

        let consensus = Arc::new(PoWEngine::new(0));
        let blockchain = Blockchain::new(consensus, None, 45268, None);
        let (chain_actor, chain) = ChainActor::new(blockchain);
        tokio::spawn(async move {
            chain_actor.run().await;
        });
        let node = Node::new(chain.clone()).expect("node");
        let security = RpcSecurityConfig {
            auth_required: true,
            api_key: Some(String::from("solana-test-key")),
            ..RpcSecurityConfig::default()
        };
        let server =
            RpcServer::with_security_and_mode(chain, node.get_client(), security, RpcMode::Public);
        let primary = free_loopback().await;
        let solana = free_loopback().await;
        server
            .with_solana_listener(solana.to_string())
            .run(primary.to_string())
            .await
            .expect("primary and Solana listeners bind");

        let refused = rpc(solana, "getHealth", None).await;
        assert!(refused.starts_with("HTTP/1.1 401"), "{refused}");
        let health = rpc(solana, "getHealth", Some("solana-test-key")).await;
        assert!(health.starts_with("HTTP/1.1 200"), "{health}");
        assert!(health.contains(r#""result":"ok""#), "{health}");
        let filtered = rpc(solana, "bud_chainId", Some("solana-test-key")).await;
        assert!(filtered.starts_with("HTTP/1.1 200"), "{filtered}");
        assert!(filtered.contains("-32601"), "{filtered}");
        assert!(!filtered.contains(r#""result":"#), "{filtered}");
    }

    #[tokio::test]
    async fn social_get_profile_paginates_and_validates_inputs() {
        let consensus = Arc::new(PoWEngine::new(0));
        let blockchain = Blockchain::new(consensus, None, 45268, None);
        let (chain_actor, chain) = ChainActor::new(blockchain);
        tokio::spawn(async move {
            chain_actor.run().await;
        });
        let node = Node::new(chain.clone()).expect("node");
        let server = RpcServer::new(chain, node.get_client());

        let page = server
            .social_get_profile(Address([0xAB; 32]).to_hex(), Some(0), Some(5))
            .await
            .unwrap();
        assert!(page.is_array());
        assert!(server
            .social_get_profile("not-hex".to_string(), None, None)
            .await
            .is_err());
        assert!(server
            .social_get_profile(Address([0xAB; 32]).to_hex(), None, Some(0))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn universal_unification_rpc_methods_answer_and_refuse_malformed_inputs() {
        use crate::unification::{
            CanonicalValue, DomainTokenBalance, LiquidityQuote, NormalizedMachineOutput,
            OutputBinding, OutputCompositionPlan, OutputSelector, PaymentRail, StorageNetworkKind,
            StorageReplica, UnifiedContentRecord, UniversalPaymentIntent, VerificationStrength,
        };
        use std::collections::BTreeMap;

        let (server, _) = setup().await;

        // 1. bud_getUniversalDomains (0-arg live chain-state view, never leaks unregistered templates)
        let domains = server.get_universal_domains().await.unwrap();
        assert_eq!(domains["source"], "chain_state");
        assert!(domains["template_count"].as_u64().unwrap_or(0) >= 19);
        assert_eq!(
            domains["count"].as_u64().unwrap_or(u64::MAX) as usize,
            domains["domains"].as_array().map_or(0, Vec::len)
        );
        assert!(domains["catalog_root"].as_str().unwrap().starts_with("0x"));

        // 2. bud_quoteUniversalPayment (refusal + answer)
        assert!(server
            .quote_universal_payment(serde_json::json!({"bad": true}))
            .await
            .is_err());
        let pay_req = serde_json::json!({
            "intent": UniversalPaymentIntent {
                payer_id: [0x11; 32],
                merchant_id: [0x22; 32],
                nonce: 1,
                target_domain: 3,
                target_asset_id: [0xAA; 32],
                target_amount: 100,
                max_slippage_bps: 100,
                deadline_unix_secs: 2_000,
                invoice_hash: [0x33; 32],
                rail: PaymentRail::OnChain,
            },
            "balances": [DomainTokenBalance {
                domain_id: 1,
                asset_id: [0xBB; 32],
                symbol: String::from("BUD"),
                available_amount: 120,
            }],
            "quotes": [LiquidityQuote {
                quote_id: [0x44; 32],
                source_domain: 1,
                source_asset_id: [0xBB; 32],
                target_domain: 3,
                target_asset_id: [0xAA; 32],
                rate_scaled: 1_000_000_000_000_000_000,
                max_target_liquidity: 500,
                fee_bps: 10,
                valid_until_unix_secs: 2_500,
            }],
            "now_unix_secs": 1_500,
        });
        let quote_res = server.quote_universal_payment(pay_req).await.unwrap();
        assert_eq!(quote_res["target_amount_delivered"].as_u64(), Some(100));

        // 3. bud_composeExecutionOutputs (refusal + answer)
        assert!(server
            .compose_execution_outputs(
                serde_json::json!({"plan_id": "", "steps": [], "bindings": []})
            )
            .await
            .is_err());
        let evm = NormalizedMachineOutput::from_evm(
            "evm_step",
            3,
            true,
            50_000,
            vec![1, 2],
            &[],
            [(String::from("amount"), CanonicalValue::U64(42))]
                .into_iter()
                .collect(),
        )
        .unwrap();
        let wasm = NormalizedMachineOutput::from_wasm(
            "wasm_step",
            5,
            true,
            25_000,
            vec![3],
            Vec::new(),
            [(String::from("received"), CanonicalValue::U64(42))]
                .into_iter()
                .collect(),
        )
        .unwrap();
        let plan = OutputCompositionPlan {
            plan_id: String::from("rpc-compose"),
            steps: vec![evm, wasm],
            bindings: vec![OutputBinding {
                from_step: String::from("evm_step"),
                selector: OutputSelector::TypedField {
                    key: String::from("amount"),
                },
                to_step: String::from("wasm_step"),
                target_input: String::from("received"),
                enforce_match: true,
            }],
        };
        let composed = server
            .compose_execution_outputs(serde_json::to_value(plan).unwrap())
            .await
            .unwrap();
        assert_eq!(composed["total_gas_bgu"].as_u64(), Some(75_000));

        // 4. bud_resolveUnifiedStorage (refusal + answer)
        assert!(server
            .resolve_unified_storage(serde_json::json!({"uri": "http://bad", "objects": []}))
            .await
            .is_err());
        let mut obj = UnifiedContentRecord::from_bytes(b"hello web3", "text/plain");
        let digest = obj.sha3_256_digest;
        obj.replicas.push(StorageReplica {
            network: StorageNetworkKind::Ipfs,
            domain_id: StorageNetworkKind::Ipfs.default_domain_id(),
            native_locator: String::from(
                "bafybeihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            ),
            verification: VerificationStrength::CryptographicHash,
            available: true,
            latency_ms: 20,
        });
        let mut bns = BTreeMap::new();
        bns.insert(String::from("site.bud"), digest);
        let storage_res = server
            .resolve_unified_storage(serde_json::json!({
                "uri": "bns://site.bud",
                "objects": [&obj],
                "bns_bindings": &bns,
            }))
            .await
            .unwrap();
        assert_eq!(storage_res["primary"]["network"].as_str(), Some("ipfs"));
        let asset_res = server
            .resolve_unified_storage(serde_json::json!({
                "uri": "bns://site.bud",
                "objects": [&obj],
                "bns_bindings": &bns,
                "asset_path": "/app/main.wasm",
            }))
            .await
            .unwrap();
        assert_eq!(asset_res["mime_type"].as_str(), Some("application/wasm"));
        assert!(server
            .resolve_unified_storage(serde_json::json!({
                "uri": "bns://site.bud",
                "objects": [&obj],
                "bns_bindings": &bns,
                "asset_path": "/../secret",
            }))
            .await
            .is_err());
        // Verified replica attachment via RPC: forged preimage must fail closed; valid preimage upgrades primary replica.
        let verified_replica = StorageReplica {
            network: StorageNetworkKind::Ipfs,
            domain_id: StorageNetworkKind::Ipfs.default_domain_id(),
            native_locator: String::from(
                "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            ),
            verification: VerificationStrength::CryptographicHash,
            available: true,
            latency_ms: 5,
        };
        assert!(server
            .resolve_unified_storage(serde_json::json!({
                "uri": "bns://site.bud",
                "objects": [&obj],
                "bns_bindings": &bns,
                "verified_replicas": [{
                    "digest": digest,
                    "replica": &verified_replica,
                    "proof": crate::unification::storage_fabric::StorageReplicaProof::ContentHashPreimage {
                        payload: b"tampered bytes".to_vec(),
                    },
                }],
            }))
            .await
            .is_err());
        let verified_res = server
            .resolve_unified_storage(serde_json::json!({
                "uri": "bns://site.bud",
                "objects": [&obj],
                "bns_bindings": &bns,
                "verified_replicas": [{
                    "digest": digest,
                    "replica": &verified_replica,
                    "proof": crate::unification::storage_fabric::StorageReplicaProof::ContentHashPreimage {
                        payload: b"hello web3".to_vec(),
                    },
                }],
            }))
            .await
            .expect("valid content hash preimage must attach replica via RPC");
        assert_eq!(
            verified_res["primary"]["native_locator"].as_str(),
            Some("bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi")
        );

        // A custody root the caller made up proves nothing to this node.
        assert!(server
            .resolve_unified_storage(serde_json::json!({
                "uri": "bns://site.bud",
                "objects": [&obj],
                "bns_bindings": &bns,
                "verified_replicas": [{
                    "digest": digest,
                    "replica": StorageReplica {
                        network: StorageNetworkKind::Bud,
                        domain_id: StorageNetworkKind::Bud.default_domain_id(),
                        native_locator: hex::encode(digest),
                        verification: VerificationStrength::ErasureVerified,
                        available: true,
                        latency_ms: 1,
                    },
                    "proof": crate::unification::storage_fabric::StorageReplicaProof::BudCustody {
                        data_shards: 4,
                        parity_shards: 2,
                        custody_merkle_root: [0x99; 32],
                    },
                }],
            }))
            .await
            .is_err());

        // 5. bud_encodeCrossVmCall reads the same live chain-state catalog as
        //    bud_getUniversalDomains: unregistered ecosystem templates (3 =
        //    Ethereum, 7 = Sui in the static preset list) are not registered
        //    domains on this chain, so the encoder refuses them as unknown
        //    instead of answering from the template list.
        let registered_ids: Vec<u64> = domains["domains"]
            .as_array()
            .map(|arr| arr.iter().filter_map(|d| d["domain_id"].as_u64()).collect())
            .unwrap_or_default();
        assert!(
            !registered_ids.contains(&3) && !registered_ids.contains(&7),
            "fixture chain must not have registered the template ids: {registered_ids:?}"
        );
        assert!(server
            .encode_cross_vm_call(serde_json::json!({
                "source_domain": 3,
                "target_domain": 99999,
                "source_language": "solidity",
                "target_language": "move",
                "method": "swap",
                "args": [],
                "nonce": 1,
            }))
            .await
            .is_err());
        let template_pair = server
            .encode_cross_vm_call(serde_json::json!({
                "source_domain": 3,
                "target_domain": 7,
                "source_language": "solidity",
                "target_language": "move",
                "method": "dex::settle",
                "args": [
                    {"name": "amount", "value": {"kind": "u128", "value": 4200}}
                ],
                "nonce": 11,
            }))
            .await
            .expect_err("template-only domains are not registered and must be refused");
        assert_eq!(template_pair.code(), -32602);
        assert!(
            template_pair.message().contains("domain"),
            "refusal must name the unknown domain: {}",
            template_pair.message()
        );

        // 6. bud_verifyUniversalBundle (answer + refusal on tampered root)
        let verified = server
            .verify_universal_bundle(composed.clone())
            .await
            .unwrap();
        assert_eq!(verified["valid"].as_bool(), Some(true));
        assert_eq!(verified["stepCount"].as_u64(), Some(2));
        let mut tampered_bundle = composed;
        tampered_bundle["bundle_root"][0] =
            serde_json::json!(tampered_bundle["bundle_root"][0].as_u64().unwrap() ^ 0xFF);
        assert!(server
            .verify_universal_bundle(tampered_bundle)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn storage_get_content_hydrates_verified_symbols_from_remote_peer_and_survives_replacement(
    ) {
        use crate::bud::bof1::Object;
        use crate::bud::custody::{symbol_leaf, symbol_root};
        use crate::bud::fountain::SegmentEncoder;
        use crate::bud::limits::{BudLimits, Profile};
        use crate::bud::pipeline::{prepare_public_upload, ObjectRecord};
        use crate::bud::replace::sign_replace_attestation;
        use crate::bud::segment::commit_object;
        use crate::bud::symbol_protocol::{
            build_symbol_range_response_with_path, SymbolRangeRequest, MAX_SYMBOLS_PER_REQUEST,
        };
        use crate::bud::view::MIN_PAID_VIEW_FEE_ATOMS;
        use crate::validators::{
            LeaderCommitment, SeatFields, ValidatorClass, ValidatorRegistration,
        };
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let payload = b"p2p hydrated paid fallback content surviving replace ".repeat(4);
        let old_up = prepare_public_upload(
            &payload,
            &profile,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&profile),
        )
        .unwrap();
        let old_key = old_up.record.commitment;

        let holder_a = [0x41u8; 32];
        let holder_b = [0x42u8; 32];
        let holder_c = [0x43u8; 32];
        let holder_d = [0x44u8; 32];
        let owner = [0x15u8; 32];
        let payer = [0x16u8; 32];
        let receipt_id = [0x77u8; 32];

        let remote_seed = [0x61u8; 32];
        let remote_peer_bytes = SigningKey::from_bytes(&remote_seed)
            .verifying_key()
            .to_bytes();
        let remote_kp = libp2p::identity::Keypair::ed25519_from_bytes(remote_seed).unwrap();
        let remote_peer_id = remote_kp.public().to_peer_id();

        let register_vals = |bc: &mut Blockchain| {
            bc.state.epoch_index = 10;
            for (idx, v) in [holder_a, holder_b, holder_c, holder_d]
                .into_iter()
                .enumerate()
            {
                let v_addr = Address::from(v);
                let pk = crate::validators::operator_public_key(&v).unwrap();
                bc.state.add_validator(v_addr, 100_000);
                bc.state.get_validator_mut(&v_addr).unwrap().lane_key = pk.clone();
                let peer_bytes = if v == holder_a {
                    remote_peer_bytes
                } else {
                    [0x70u8 + u8::try_from(idx).unwrap_or(0); 32]
                };
                let reg = ValidatorRegistration {
                    owner: v_addr,
                    class: ValidatorClass::Full,
                    operator_key: pk.clone(),
                    bls_key: vec![v[0]; crate::validators::BLS_KEY_LEN],
                    bls_pop: vec![v[0]; crate::validators::BLS_POP_LEN],
                    seat: Some(SeatFields {
                        lane_key: pk,
                        leader_commitment: LeaderCommitment {
                            commitment: v,
                            length: 16,
                        },
                    }),
                    custody_quota_bytes: 1_000_000,
                    relay_offer: None,
                    gateway_offer: None,
                    peer_id: peer_bytes,
                };
                bc.state
                    .validator_directory
                    .register(&reg, 100_000, 1, 0)
                    .unwrap();
            }
            bc.state.install_bud_directory();
        };

        let raw_obj = Object::raw_public(&payload);
        let raw_bytes = raw_obj.encode().unwrap();
        let new_commit = commit_object(&raw_bytes, &profile).unwrap();
        let enc_raw = SegmentEncoder::new(0, &raw_bytes, &profile).unwrap();
        let k_raw = enc_raw.k();
        let mut syms_new = enc_raw.source_symbols();
        syms_new.extend(
            enc_raw
                .repair_symbols(0, crate::bud::pipeline::test_space(&profile) - k_raw)
                .unwrap(),
        );
        let leaves_new: Vec<(u32, [u8; 32])> = syms_new
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let new_rec = ObjectRecord {
            content_id: old_up.record.content_id,
            object_len: u64::try_from(raw_bytes.len()).unwrap(),
            commitment: new_commit,
            profile,
            codec: 0,
            symbols_per_segment: crate::bud::pipeline::test_space(&profile),
            segments_root: crate::bud::custody::segments_root(&[symbol_root(&leaves_new)]),
            reference: Default::default(),
            class: Default::default(),
            placement_rule: 1,
            tail_symbols: 0,
        };
        let vkeys: BTreeMap<[u8; 32], Vec<u8>> = [holder_a, holder_b, holder_c]
            .into_iter()
            .map(|v| (v, crate::validators::operator_public_key(&v).unwrap()))
            .collect();
        let atts: Vec<_> = [holder_a, holder_b, holder_c]
            .into_iter()
            .map(|v| sign_replace_attestation(v, &v, &old_key, &new_rec).unwrap())
            .collect();

        let setup_chain = |bc: &mut Blockchain| -> [u8; 32] {
            // An attested replacement is of the first placement rule.
            bc.state
                .bud
                .set_params(crate::bud::params::BudParams::TESTNET);
            register_vals(bc);
            bc.state
                .bud
                .register_placed(owner, old_up.record.clone(), 1, 50)
                .unwrap();
            bc.state
                .bud
                .record_paid_view(payer, old_key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 10)
                .unwrap();
            let new_key = bc
                .state
                .bud
                .replace_object(
                    (holder_a, 100_000),
                    &old_key,
                    new_rec.clone(),
                    &atts,
                    (
                        crate::core::transaction::DEFAULT_CHAIN_ID,
                        10,
                        &vkeys,
                        &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                    ),
                )
                .unwrap();
            bc.state.bud.ack_all(&new_key);
            new_key
        };

        let mut local_bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let new_key = setup_chain(&mut local_bc);
        let mut remote_bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        assert_eq!(setup_chain(&mut remote_bc), new_key);

        // Holder A keeps the share the rule drew for it in the new object.
        let share_a = remote_bc
            .state
            .bud
            .holder_shares(&new_key, &holder_a)
            .into_iter()
            .find(|s| s.segment == 0)
            .unwrap()
            .share;
        let first_a = share_a.first_esi;
        let count_a = share_a.symbols.min(MAX_SYMBOLS_PER_REQUEST);
        let path = crate::bud::custody::prove_segment_root(&[symbol_root(&leaves_new)], 0).unwrap();
        let items_a = build_symbol_range_response_with_path(
            &SymbolRangeRequest {
                object: new_key,
                segment: 0,
                first_esi: first_a,
                count: count_a,
            },
            &leaves_new,
            &path,
            &syms_new[first_a as usize..(first_a + count_a) as usize],
        )
        .unwrap()
        .items;
        remote_bc
            .store_verified_bud_symbols(&holder_a, &new_key, 0, &items_a)
            .unwrap();

        let (local_actor, local_chain) = ChainActor::new(local_bc);
        tokio::spawn(async move { local_actor.run().await });
        let (remote_actor, remote_chain) = ChainActor::new(remote_bc);
        tokio::spawn(async move { remote_actor.run().await });

        let port = free_loopback().await.port();
        let mut remote_node = Node::with_key(remote_chain, remote_kp, false, false).unwrap();
        let remote_pm = remote_node.peer_manager.clone();
        remote_node
            .listen_multiaddr(&format!("/ip4/127.0.0.1/tcp/{port}"))
            .unwrap();
        let remote_task = tokio::spawn(async move { remote_node.run().await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let remote_addr = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{remote_peer_id}");
        let mut local_node = Node::new(local_chain.clone()).unwrap();
        let local_peer_id = local_node.peer_id;
        let local_pm = local_node.peer_manager.clone();
        let local_client = local_node.get_client();
        local_node.bootstrap_peers = vec![remote_addr.clone()];
        let _ = local_node.dial(&remote_addr);
        let local_task = tokio::spawn(async move { local_node.run().await });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while !(local_pm.lock().unwrap().is_handshaked(&remote_peer_id)
            && remote_pm.lock().unwrap().is_handshaked(&local_peer_id))
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for peer handshake"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        let server = RpcServer::with_security_and_mode(
            local_chain,
            local_client,
            RpcSecurityConfig::operator_default(),
            RpcMode::Operator,
        );
        let res = server
            .storage_get_content(serde_json::json!({"payer": format!("0x{}", hex::encode(payer)), "object": format!("0x{}", hex::encode(old_key)), "receipt_id": format!("0x{}", hex::encode(receipt_id)), "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS}))
            .await
            .expect("storage_get_content must hydrate verified symbols from remote peer");
        assert_eq!(res["content_hex"], hex::encode(&payload));
        assert_eq!(res["content_len"], payload.len());

        local_task.abort();
        remote_task.abort();
    }

    #[tokio::test]
    async fn bns_resolve_content_hydrates_verified_symbols_from_remote_peer() {
        use crate::bns::bud::{checked_content_ref, BudBnsResolver};
        use crate::bud::content_ref::ContentRef;
        use crate::bud::custody::symbol_leaf;
        use crate::bud::limits::{BudLimits, Profile};
        use crate::bud::pipeline::prepare_public_upload;
        use crate::bud::symbol_protocol::{
            build_symbol_range_response_with_path, SymbolRangeRequest, MAX_SYMBOLS_PER_REQUEST,
        };
        use crate::validators::{
            LeaderCommitment, SeatFields, ValidatorClass, ValidatorRegistration,
        };
        use ed25519_dalek::SigningKey;

        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let payload = b"bns peer hydrated public content payload";
        let up = prepare_public_upload(
            payload,
            &profile,
            &BudLimits::default(),
            open_space(&profile),
        )
        .unwrap();
        let obj_key = up.record.commitment;
        let owner = [0x17u8; 32];
        let holder_a = [0x44u8; 32];
        let holder_b = [0x45u8; 32];
        let holder_c = [0x46u8; 32];
        let holder_d = [0x47u8; 32];

        let remote_seed = [0x65u8; 32];
        let remote_peer_bytes = SigningKey::from_bytes(&remote_seed)
            .verifying_key()
            .to_bytes();
        let remote_kp = libp2p::identity::Keypair::ed25519_from_bytes(remote_seed).unwrap();
        let remote_peer_id = remote_kp.public().to_peer_id();

        let init_bc = |bc: &mut Blockchain| {
            bc.state.epoch_index = 10;
            for (idx, v) in [holder_a, holder_b, holder_c, holder_d]
                .into_iter()
                .enumerate()
            {
                let v_addr = Address::from(v);
                let pk = crate::validators::operator_public_key(&v).unwrap();
                bc.state.add_validator(v_addr, 100_000);
                bc.state.get_validator_mut(&v_addr).unwrap().lane_key = pk.clone();
                let peer_bytes = if v == holder_a {
                    remote_peer_bytes
                } else {
                    [0x78u8 + u8::try_from(idx).unwrap_or(0); 32]
                };
                let reg = ValidatorRegistration {
                    owner: v_addr,
                    class: ValidatorClass::Full,
                    operator_key: pk.clone(),
                    bls_key: vec![v[0]; crate::validators::BLS_KEY_LEN],
                    bls_pop: vec![v[0]; crate::validators::BLS_POP_LEN],
                    seat: Some(SeatFields {
                        lane_key: pk,
                        leader_commitment: LeaderCommitment {
                            commitment: v,
                            length: 16,
                        },
                    }),
                    custody_quota_bytes: 1_000_000,
                    relay_offer: None,
                    gateway_offer: None,
                    peer_id: peer_bytes,
                };
                bc.state
                    .validator_directory
                    .register(&reg, 100_000, 1, 0)
                    .unwrap();
            }
            bc.state.install_bud_directory();
            bc.state
                .bud
                .register_placed(owner, up.record.clone(), 1, 50)
                .unwrap();
            bc.state
                .bns_registry
                .register("hydra.bud".to_string(), Address(owner), 1, 100)
                .unwrap();
            let cref = checked_content_ref(
                &bc.state.bud,
                ContentRef::new(up.record.content_id, obj_key, None).unwrap(),
            )
            .unwrap();
            BudBnsResolver::set_bud_content(
                &mut bc.state.bns_registry,
                &bc.state.bud,
                ("hydra.bud", &Address(owner)),
                Some(cref),
                2,
            )
            .unwrap();
        };

        let local_dir = tempfile::tempdir().unwrap();
        let local_store =
            crate::persistence::db::Storage::new(local_dir.path().to_str().unwrap()).unwrap();
        let mut local_bc = Blockchain::new(
            Arc::new(PoWEngine::new(0)),
            Some(local_store.clone()),
            45262,
            None,
        );
        init_bc(&mut local_bc);
        let mut remote_bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        init_bc(&mut remote_bc);

        let leaves: Vec<(u32, [u8; 32])> = up.segments[0]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        // Holder A keeps the share the rule drew for it.
        let share_a = remote_bc
            .state
            .bud
            .holder_shares(&obj_key, &holder_a)
            .into_iter()
            .find(|s| s.segment == 0)
            .unwrap()
            .share;
        let first_a = share_a.first_esi;
        let count_a = share_a.symbols.min(MAX_SYMBOLS_PER_REQUEST);
        let items_a = build_symbol_range_response_with_path(
            &SymbolRangeRequest {
                object: obj_key,
                segment: 0,
                first_esi: first_a,
                count: count_a,
            },
            &leaves,
            &up.segment_path(0).unwrap(),
            &up.segments[0][first_a as usize..(first_a + count_a) as usize],
        )
        .unwrap()
        .items;
        remote_bc
            .store_verified_bud_symbols(&holder_a, &obj_key, 0, &items_a)
            .unwrap();

        let (local_actor, local_chain) = ChainActor::new(local_bc);
        tokio::spawn(async move { local_actor.run().await });
        let (remote_actor, remote_chain) = ChainActor::new(remote_bc);
        tokio::spawn(async move { remote_actor.run().await });

        let port = free_loopback().await.port();
        let mut remote_node = Node::with_key(remote_chain, remote_kp, false, false).unwrap();
        let remote_pm = remote_node.peer_manager.clone();
        remote_node
            .listen_multiaddr(&format!("/ip4/127.0.0.1/tcp/{port}"))
            .unwrap();
        let remote_task = tokio::spawn(async move { remote_node.run().await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let remote_addr = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{remote_peer_id}");
        let mut local_node = Node::new(local_chain.clone()).unwrap();
        let local_peer_id = local_node.peer_id;
        let local_pm = local_node.peer_manager.clone();
        let local_client = local_node.get_client();
        local_node.bootstrap_peers = vec![remote_addr.clone()];
        let _ = local_node.dial(&remote_addr);
        let local_task = tokio::spawn(async move { local_node.run().await });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while !(local_pm.lock().unwrap().is_handshaked(&remote_peer_id)
            && remote_pm.lock().unwrap().is_handshaked(&local_peer_id))
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for peer handshake"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        let server = RpcServer::with_security_and_mode(
            local_chain.clone(),
            local_client,
            RpcSecurityConfig::operator_default(),
            RpcMode::Operator,
        );
        // A symbol read asks the named holder for the named range and for
        // nothing more: naming a stranger pulls nothing at all.
        let held = |chain: ChainHandle| async move {
            chain
                .bud_get_symbols(holder_a, obj_key, 0, first_a, count_a)
                .await
                .unwrap()
                .map_or(0, |page| page.items.len())
        };
        let ask = |holder: [u8; 32]| {
            serde_json::json!({
                "holder": hex::encode(holder), "object": hex::encode(obj_key),
                "segment": 0, "first_esi": first_a, "count": 2,
            })
        };
        let none = server.storage_get_symbols(ask([0xEE; 32])).await.unwrap();
        assert_eq!(none["symbols"].as_array().map(Vec::len), Some(0));
        assert_eq!(held(local_chain.clone()).await, 0);
        let two = server.storage_get_symbols(ask(holder_a)).await.unwrap();
        let asked = count_a.min(2) as usize;
        assert_eq!(two["symbols"].as_array().map(Vec::len), Some(asked));
        assert_eq!(held(local_chain.clone()).await, asked);

        let res = server
            .bns_resolve_content("hydra.bud".to_string())
            .await
            .expect("bns_resolve_content must succeed");
        assert_eq!(res["bytes"], format!("0x{}", hex::encode(payload)));
        assert_eq!(res["view_error"], serde_json::Value::Null);
        // The shares are other holders': the reader's node keeps them in its
        // bounded cache and never on its disk.
        assert!(local_store.list_bud_symbol_objects().unwrap().is_empty());

        local_task.abort();
        remote_task.abort();
    }

    #[tokio::test]
    async fn finality_certificate_domain_and_route_rpc_verify_and_refuse() {
        use crate::consensus::universal_finality::{
            DomainFinalityInclusionProof, FinalityBucket, GlobalFinalityCertificate,
        };
        use crate::domain::types::{
            ConsensusDomain, ConsensusKind, DomainCommitment, DomainStatus, PoWDomainParameters,
            RootScheme, POW_HEADER_CHAIN_ADAPTER,
        };

        // 1. Empty chain: every finality read endpoint refuses fail-closed.
        let (empty_server, _empty_chain) = setup().await;
        assert!(
            empty_server
                .get_finality_certificate(None)
                .await
                .expect_err("empty registry has no finality certificate")
                .code()
                != 0
        );
        assert!(
            empty_server
                .get_domain_finality(1, None)
                .await
                .expect_err("empty registry has no domain finality")
                .code()
                != 0
        );
        assert!(
            empty_server
                .get_route_finality(1, 2)
                .await
                .expect_err("empty registry has no route finality")
                .code()
                != 0
        );

        // 2. Populated settlement state:
        //    - domain 1 & 2: PoW with 6 confirmations (Established + admits cross-domain value)
        //    - domain 3: Active BFT with no commitment yet (Pending)
        //    - domain 4: Active AiInference committed (Established, non-slashable -> no value transfer)
        let consensus = Arc::new(PoWEngine::new(0));
        let mut blockchain = Blockchain::new(consensus, None, 45262, None);

        // Header-chain depth is read only by the PoW header-chain adapter, so
        // the registry refuses a depth above 1 anywhere else; the PoW domains
        // carry it together with the bounded verifier parameters it needs.
        let make_domain = |id: u32, kind: ConsensusKind, adapter: &str, last_h: u64| {
            let header_chain = adapter == POW_HEADER_CHAIN_ADAPTER;
            ConsensusDomain {
                id,
                kind,
                status: DomainStatus::Active,
                domain_chain_id: 45_000 + u64::from(id),
                operator: Some(Address::from([u8::try_from(id).unwrap_or(1); 32])),
                operator_bond: crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND,
                config_hash: [0xA0; 32],
                validator_set_hash: [0xB0; 32],
                finality_adapter: adapter.to_owned(),
                min_confirmations: if header_chain { 6 } else { 1 },
                bridge_enabled: true,
                block_hash_scheme: RootScheme::Sha256,
                state_root_scheme: RootScheme::Sha256,
                tx_root_scheme: RootScheme::Sha256,
                last_committed_height: last_h,
                last_committed_hash: if last_h > 0 { [0x21; 32] } else { [0u8; 32] },
                pow_parameters: header_chain.then_some(PoWDomainParameters {
                    min_difficulty_bits: 1,
                    max_difficulty_bits: 120,
                    min_cumulative_work: 1,
                    max_headers: 64,
                }),
                zk_program_allowlist: Vec::new(),
                plugin_code_hash: None,
                genesis_state_root: [0u8; 32],
            }
        };

        for (id, kind, adapter, last_h) in [
            (1u32, ConsensusKind::PoW, POW_HEADER_CHAIN_ADAPTER, 12u64),
            (2u32, ConsensusKind::PoW, POW_HEADER_CHAIN_ADAPTER, 14u64),
            (3u32, ConsensusKind::Bft, "tendermint-v1", 0u64),
            (4u32, ConsensusKind::AiInference, "ai-attest-v1", 16u64),
        ] {
            blockchain
                .state
                .settlement
                .domains
                .register(make_domain(id, kind.clone(), adapter, last_h))
                .expect("register consensus domain");
            if last_h > 0 {
                blockchain
                    .state
                    .settlement
                    .commitments
                    .insert(DomainCommitment {
                        domain_id: id,
                        domain_height: last_h,
                        domain_block_hash: [0x21; 32],
                        parent_domain_block_hash: [0x20; 32],
                        state_root: [u8::try_from(0x30 + id).unwrap_or(0x30); 32],
                        tx_root: [0x41; 32],
                        event_root: [0x42; 32],
                        finality_proof_hash: [0x43; 32],
                        consensus_kind: kind,
                        validator_set_hash: [0xB0; 32],
                        timestamp_ms: 1_000,
                        sequence: 1,
                        producer: None,
                        state_updates: std::collections::BTreeMap::new(),
                        hub_echo: None,
                        echo_opening: None,
                        delivered: Vec::new(),
                    })
                    .expect("insert domain commitment");
            }
        }

        let (server, _chain) = setup_with_blockchain(blockchain).await;

        // Future checkpoint refuses fail-closed.
        let future_err = server
            .get_finality_certificate(Some(999_999))
            .await
            .expect_err("future checkpoint must refuse");
        assert_eq!(future_err.code(), -32004);

        // Current tip certificate succeeds and passes full cryptographic integrity verification.
        let cert_json = server
            .get_finality_certificate(None)
            .await
            .expect("bud_getFinalityCertificate succeeds for registered domains");
        assert_eq!(cert_json["establishedCount"], 3);
        assert_eq!(cert_json["pendingCount"], 1);
        assert_eq!(cert_json["refutedCount"], 0);
        let cert: GlobalFinalityCertificate =
            serde_json::from_value(cert_json["certificate"].clone())
                .expect("deserialize GlobalFinalityCertificate");
        assert_eq!(cert.verify_integrity(), Ok(()));
        assert_eq!(
            cert_json["certificateDigest"].as_str(),
            Some(format!("0x{}", hex::encode(cert.certificate_digest)).as_str())
        );

        // Domain finality returns verifiable O(log N) Merkle inclusion proof.
        let dom1_json = server
            .get_domain_finality(1, None)
            .await
            .expect("bud_getDomainFinality succeeds for domain 1");
        let proof1: DomainFinalityInclusionProof =
            serde_json::from_value(dom1_json["proof"].clone())
                .expect("deserialize DomainFinalityInclusionProof");
        assert_eq!(proof1.bucket, FinalityBucket::Established);
        assert!(proof1.verify(&cert.established_root));
        assert_eq!(dom1_json["admitsCrossDomainValue"], true);
        assert!(dom1_json["guaranteeLabel"]
            .as_str()
            .expect("guaranteeLabel")
            .starts_with("probabilistic-work(6)|"));

        // Unknown domain refuses fail-closed.
        let missing_dom = server
            .get_domain_finality(999, None)
            .await
            .expect_err("unknown domain must refuse");
        assert_eq!(missing_dom.code(), -32004);

        // No block end has put this domain under the Sentry's watch yet: the
        // answer says so instead of naming a circuit nobody opened.
        let health = server.get_domain_health(Some(1)).await.expect("in the row");
        assert_eq!(health["watched"], false);
        assert_eq!(health["circuitState"], "UNWATCHED");

        // Route between two established value-admitting domains (1 -> 2) succeeds with positive ceiling.
        let route_ok = server
            .get_route_finality(1, 2)
            .await
            .expect("bud_getRouteFinality succeeds for established pair");
        assert_eq!(route_ok["admitsCrossDomainValue"], true);
        assert_eq!(route_ok["refusalReason"], serde_json::Value::Null);
        let ceiling: u128 = route_ok["safeValueOutflowCeilingAtoms"]
            .as_str()
            .expect("ceiling string")
            .parse()
            .expect("u128 ceiling");
        assert!(ceiling > 0);
        let src_proof: DomainFinalityInclusionProof =
            serde_json::from_value(route_ok["sourceProof"].clone()).expect("sourceProof");
        let dst_proof: DomainFinalityInclusionProof =
            serde_json::from_value(route_ok["targetProof"].clone()).expect("targetProof");
        assert!(src_proof.verify(&cert.established_root));
        assert!(dst_proof.verify(&cert.established_root));

        // Route involving a Pending domain (1 -> 3) must refuse value transfer with zero ceiling.
        let route_pending = server
            .get_route_finality(1, 3)
            .await
            .expect("bud_getRouteFinality reports non-admitted route for pending target");
        assert_eq!(route_pending["admitsCrossDomainValue"], false);
        assert_eq!(route_pending["safeValueOutflowCeilingAtoms"], "0");
        assert!(route_pending["refusalReason"].is_string());

        // Route from non-slashable DeterministicQuorum domain (4 -> 2) must refuse value transfer.
        let route_non_slash = server
            .get_route_finality(4, 2)
            .await
            .expect("bud_getRouteFinality reports non-admitted route for non-slashable source");
        assert_eq!(route_non_slash["admitsCrossDomainValue"], false);
        assert_eq!(route_non_slash["safeValueOutflowCeilingAtoms"], "0");

        // Self-route and unknown domain route refuse fail-closed.
        assert_eq!(
            server
                .get_route_finality(1, 1)
                .await
                .expect_err("self-route must refuse")
                .code(),
            -32602
        );
        assert_eq!(
            server
                .get_route_finality(1, 999)
                .await
                .expect_err("unknown target domain must refuse")
                .code(),
            -32004
        );
    }

    #[tokio::test]
    async fn domain_health_rpc_reports_sentry_circuit_state_and_refuses_reserved_domain() {
        let (server, _chain) = setup().await;

        // Summary query succeeds even before any external domain is registered.
        let summary = server
            .get_domain_health(None)
            .await
            .expect("bud_getDomainHealth summary must succeed");
        assert_eq!(summary["watchedDomainCount"], 0);
        assert_eq!(summary["frozenDomainCount"], 0);
        assert_eq!(summary["crqcAlarmActive"], false);
        assert!(summary["sentryAuditRoot"]
            .as_str()
            .is_some_and(|s| s.starts_with("0x") && s.len() == 66));

        // Reserved domain 0 refuses with -32602; unknown domain refuses with -32004.
        assert_eq!(
            server
                .get_domain_health(Some(0))
                .await
                .expect_err("bud_getDomainHealth must refuse reserved domain 0")
                .code(),
            -32602
        );
        assert_eq!(
            server
                .get_domain_health(Some(999_999))
                .await
                .expect_err("bud_getDomainHealth must refuse unknown domain")
                .code(),
            -32004
        );
    }

    /// The doors a client follows a chain it runs no node of through: the
    /// checkpoint that hands over the next lane sets, and a module root and a
    /// name at a certified checkpoint. A node that no longer holds the sets of
    /// that time says so instead of answering that there is no later change.
    #[tokio::test]
    async fn rotation_module_and_name_doors_answer_at_a_checkpoint_and_refuse() {
        use crate::chain::client_proofs::tests::{chain_over_an_epoch, two_lane_sets};
        let (mut first, mut next) = two_lane_sets();
        let mut blockchain = chain_over_an_epoch(&mut first, &mut next, &[2, 8], &[12]);
        blockchain
            .client_proofs
            .record_view(12, &mut blockchain.state);
        let mut forgetful = blockchain.clone();
        forgetful.client_proofs = crate::chain::client_proofs::ClientProofs::default();

        let (server, _chain) = setup_with_blockchain(blockchain).await;
        let rotation = server.get_ldf_rotation_proof(2).await.unwrap();
        assert_eq!(rotation["certificate"]["subject"]["height"], 8);
        assert!(rotation["rotation"]["headerFields"].is_array());
        let module = server
            .get_module_proof("bns_v1".to_string(), None)
            .await
            .unwrap();
        assert_eq!(module["height"], 12);
        let named = server
            .bns_get_proof("bids.bud".to_string(), Some(12))
            .await
            .unwrap();
        assert_eq!(named["height"], 12);
        assert_eq!(
            named["bns_root"]
                .as_str()
                .and_then(|r| r.strip_prefix("0x")),
            module["moduleRoot"].as_str()
        );
        let refused = server
            .get_module_proof("no_such_module".to_string(), Some(12))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), -32004);

        let (server, _chain) = setup_with_blockchain(forgetful).await;
        let refused = server.get_ldf_rotation_proof(2).await.unwrap_err();
        assert_eq!(refused.code(), -32004);
    }

    /// The doors a client without a node reads the LDF checkpoints through:
    /// the trust it starts from, a checkpoint proof and an export proof for a
    /// certified height, and the refusals of an uncertified height, an unknown
    /// export profile, a malformed fact id and the reserved domain.
    #[tokio::test]
    async fn ldf_fact_and_delivery_doors_answer_and_refuse() {
        use crate::chain::finality::FinalityCert;
        use crate::consensus::ldf::certificate::tests::{certify, lanes, subject};

        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("ldf-doors.db");
        let storage = crate::persistence::db::Storage::new(path.to_str().expect("a utf-8 path"))
            .expect("the store opens");
        let mut blockchain =
            Blockchain::new(Arc::new(PoWEngine::new(0)), Some(storage), 45262, None);
        let mut l = lanes(3);
        blockchain
            .state
            .settlement
            .ldf
            .rotate_lanes(l.a.clone(), l.b.clone(), Vec::new());
        let s = subject(&l, 10, 0x5A);
        let certificate = certify(&mut l, s, 3, 3);
        blockchain.verified_ldf_certificates.insert(10, certificate);
        let epoch = blockchain.state.epoch_index;
        blockchain
            .storage
            .as_ref()
            .expect("the chain holds its store")
            .save_finality_cert(
                10,
                &FinalityCert {
                    epoch,
                    checkpoint_height: 10,
                    checkpoint_hash: hex::encode([0x5A; 32]),
                    chain_id: 45262,
                    agg_sig_bls: Vec::new(),
                    bitmap: Vec::new(),
                    set_hash: String::new(),
                    seat_table_version: 0,
                },
            )
            .expect("the BLS certificate is stored");
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let trust = server
            .get_ldf_trust()
            .await
            .expect("bud_getLdfTrust answers");
        assert_eq!(trust["chainId"], 45262);
        assert_eq!(trust["height"], 0);
        assert_eq!(trust["lane_family_shared"], false);

        let lanes = server
            .get_lane_status()
            .await
            .expect("bud_getLaneStatus answers");
        assert_eq!(lanes["lane_a"], "healthy");
        assert_eq!(lanes["lane_b"], "healthy");
        assert_eq!(lanes["one_lane_mode"], false);
        assert!(server
            .get_heir_anchor()
            .await
            .expect("bud_getHeirAnchor answers")
            .is_null());

        let proof = server
            .get_ldf_checkpoint_proof(Some(10))
            .await
            .expect("bud_getLdfCheckpointProof answers for a certified height");
        assert_eq!(proof["certificate"]["subject"]["height"], 10);
        assert_eq!(proof["laneASet"].as_array().map(Vec::len), Some(3));
        assert_eq!(proof["laneBSet"].as_array().map(Vec::len), Some(3));
        assert_eq!(
            server
                .get_ldf_checkpoint_proof(Some(11))
                .await
                .expect_err("bud_getLdfCheckpointProof refuses an uncertified height")
                .code(),
            -32004
        );

        // No later rotation is certified: the client knows every set there
        // is. The tip is not a certified checkpoint whose state is held.
        assert!(server
            .get_ldf_rotation_proof(10)
            .await
            .expect("bud_getLdfRotationProof answers")
            .is_null());
        assert_eq!(
            server
                .get_module_proof("bns_v1".to_string(), None)
                .await
                .expect_err("bud_getModuleProof refuses before a held checkpoint is certified")
                .code(),
            -32004
        );
        assert_eq!(
            server
                .bns_get_proof("bids.bud".to_string(), Some(11))
                .await
                .expect_err("bud_bnsGetProof refuses a height that is no held checkpoint")
                .code(),
            -32004
        );

        let export = server
            .get_ldf_export_proof(10, "evm-ldf".to_string())
            .await
            .expect("bud_getLdfExportProof answers for a certified height");
        assert_eq!(export["profile"], "evm-ldf");
        assert_eq!(export["subject"]["height"], 10);
        assert_eq!(export["laneA"].as_array().map(Vec::len), Some(3));
        assert_eq!(
            server
                .get_ldf_export_proof(10, "evm-hybrid".to_string())
                .await
                .expect_err("bud_getLdfExportProof refuses an unknown profile")
                .code(),
            -32602
        );
        assert_eq!(
            server
                .get_ldf_export_proof(11, "wasm-ldf".to_string())
                .await
                .expect_err("bud_getLdfExportProof refuses an uncertified height")
                .code(),
            -32004
        );

        let fact = server
            .get_fact(format!("0x{}", "00".repeat(32)))
            .await
            .expect("bud_getFact answers for a well-formed id");
        assert!(record_answered(&fact));
        assert_eq!(
            server
                .get_fact("0x1234".to_string())
                .await
                .expect_err("bud_getFact refuses an id that is not 32 bytes")
                .code(),
            -32602
        );

        let mirrors = server
            .get_content_mirrors(format!("0x{}", "11".repeat(32)))
            .await
            .expect("bud_getContentMirrors answers for a well-formed commitment");
        assert_eq!(mirrors["mirrors"], serde_json::json!([]));
        assert_eq!(
            server
                .get_content_mirrors("0x12".to_string())
                .await
                .expect_err("bud_getContentMirrors refuses a commitment that is not 32 bytes")
                .code(),
            -32602
        );

        let bundle = server
            .get_bundle(format!("0x{}", "22".repeat(32)))
            .await
            .expect("bud_getBundle answers for a well-formed id");
        assert!(bundle["state"].is_null());
        assert_eq!(
            server
                .get_bundle("0x22".to_string())
                .await
                .expect_err("bud_getBundle refuses an id that is not 32 bytes")
                .code(),
            -32602
        );

        let deliveries = server
            .get_pending_deliveries(1)
            .await
            .expect("bud_getPendingDeliveries answers for a domain");
        assert!(record_answered(&deliveries));
        assert_eq!(
            server
                .get_pending_deliveries(0)
                .await
                .expect_err("bud_getPendingDeliveries refuses the reserved domain")
                .code(),
            -32602
        );
        let events = server
            .get_domain_events(1, 5)
            .await
            .expect("bud_getDomainEvents answers for a domain");
        assert_eq!(events, serde_json::json!([]));
        assert_eq!(
            server
                .get_domain_events(0, 5)
                .await
                .expect_err("bud_getDomainEvents refuses the reserved domain")
                .code(),
            -32602
        );
    }

    #[tokio::test]
    async fn swap_outbox_and_interop_doors_answer_and_refuse() {
        use crate::settlement::swap::{execute_swap_tx, swap_id, SwapTx};

        let mut blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let opener = crate::core::address::Address::from([1u8; 32]);
        let counterparty = crate::core::address::Address::from([2u8; 32]);
        blockchain.state.try_add_balance(&opener, 100).unwrap();
        let salt = [5u8; 32];
        execute_swap_tx(
            &mut blockchain.state,
            &crate::settlement::domains::SettlementTxContext {
                sender: opener,
                chain_id: 45262,
                fee: 0,
                bls: crate::cross_domain::external::IntakeState::production_bls,
            },
            &SwapTx::Open {
                salt,
                counterparty,
                amount: 40,
                hash_lock: Some([7u8; 32]),
                payment: None,
                timeout_height: 50,
            },
        )
        .unwrap();
        let id = swap_id(&opener, &salt);
        let (server, _chain) = setup_with_blockchain(blockchain).await;

        let swap = server
            .get_swap(format!("0x{}", hex::encode(id)))
            .await
            .expect("bud_getSwap answers for an open swap");
        assert_eq!(swap["swap"]["amount"], 40);
        assert_eq!(swap["swap"]["refundable"], false);
        assert_eq!(
            server
                .get_swap("0x1234".to_string())
                .await
                .expect_err("bud_getSwap refuses a short id")
                .code(),
            -32602
        );

        let outbox = server
            .get_outbound_messages(1)
            .await
            .expect("bud_getOutboundMessages answers for an external chain");
        assert_eq!(outbox["messages"].as_array().map(Vec::len), Some(0));
        assert_eq!(
            server
                .get_outbound_messages(4242)
                .await
                .expect_err("bud_getOutboundMessages refuses an in-tree domain")
                .code(),
            -32602
        );

        let forms = server
            .interop_address("eip155:1:0xd8da6bf26964af9d7eed9e03e53415d37aa96045".to_string())
            .await
            .expect("bud_interopAddress answers for a CAIP-10 account");
        assert_eq!(
            forms["erc7930"],
            "0x00010000010114d8da6bf26964af9d7eed9e03e53415d37aa96045"
        );
        let back = server
            .interop_address(forms["erc7828"].as_str().unwrap().to_string())
            .await
            .expect("bud_interopAddress reads its own readable form");
        assert_eq!(back["caip10"], forms["caip10"]);
        assert_eq!(
            server
                .interop_address("not an address".to_string())
                .await
                .expect_err("bud_interopAddress refuses what no standard reads")
                .code(),
            -32602
        );
    }
}
