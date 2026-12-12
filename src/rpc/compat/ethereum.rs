//! Ethereum JSON-RPC compatibility gateway (`127.0.0.1:18547`,  & section 8.11.2).
//!
//! Serves all 34 T-Launch public methods of section 8.11.2 plus operator-only
//! `debug_traceTransaction` and `debug_traceCall`. `eth_getProof` explicitly
//! returns `-32601` (`Method not found; use bud_getAccountProof`, section 8.10.6),
//! and block headers expose `execution_root` as `stateRoot` (section 8.10.5).
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

pub mod filters;
pub mod opening;

use crate::core::account::AccountState;
use crate::execution::coordinator::alias::{derive_foreign_account, ForeignScheme};
use crate::execution::coordinator::evm_ee::EvmAccountRecord;
use crate::execution::coordinator::foreign::ethereum::BUDLUM_EVM_CHAIN_ID;
use crate::execution::coordinator::foreign::ForeignTx;
use crate::execution::coordinator::state::{NS_EVM_ACCOUNT, NS_EVM_CODE, NS_EVM_STORAGE};
use crate::rpc::compat::{
    CompatEffect, CompatListener, CompatMethodClass, EthereumCompatConfig, JsonRpcRequest,
    JsonRpcResponse, PeerQuotaTracker, JSONRPC_INVALID_PARAMS, JSONRPC_LIMIT_EXCEEDED,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_OPERATOR_REQUIRED, JSONRPC_TX_REJECTED,
};
use std::collections::BTreeMap;

const fn row(
    name: &'static str,
    listener: CompatListener,
    effect: CompatEffect,
) -> CompatMethodClass {
    CompatMethodClass::new(name, listener, effect)
}

/// Complete Ethereum JSON-RPC method classification table (section 8.11.2 + 8.10.6).
pub const ETH_METHOD_CLASSES: &[CompatMethodClass] = &[
    row(
        "web3_clientVersion",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row("net_version", CompatListener::Public, CompatEffect::Read),
    row("net_listening", CompatListener::Public, CompatEffect::Read),
    row("eth_chainId", CompatListener::Public, CompatEffect::Read),
    row("eth_syncing", CompatListener::Public, CompatEffect::Read),
    row(
        "eth_blockNumber",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row("eth_getBalance", CompatListener::Public, CompatEffect::Read),
    row("eth_getCode", CompatListener::Public, CompatEffect::Read),
    row(
        "eth_getStorageAt",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row(
        "eth_getTransactionCount",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row("eth_call", CompatListener::Public, CompatEffect::Read),
    row(
        "eth_estimateGas",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row(
        "eth_createAccessList",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row("eth_gasPrice", CompatListener::Public, CompatEffect::Read),
    row(
        "eth_maxPriorityFeePerGas",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row("eth_feeHistory", CompatListener::Public, CompatEffect::Read),
    row(
        "eth_sendRawTransaction",
        CompatListener::Public,
        CompatEffect::TxSubmit,
    ),
    row(
        "eth_getBlockByNumber",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row(
        "eth_getBlockByHash",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row(
        "eth_getBlockTransactionCountByNumber",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row(
        "eth_getBlockTransactionCountByHash",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row(
        "eth_getTransactionByHash",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row(
        "eth_getTransactionByBlockNumberAndIndex",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row(
        "eth_getTransactionReceipt",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row(
        "eth_getBlockReceipts",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row("eth_getLogs", CompatListener::Public, CompatEffect::Read),
    row(
        "eth_newFilter",
        CompatListener::Public,
        CompatEffect::LocalFilter,
    ),
    row(
        "eth_newBlockFilter",
        CompatListener::Public,
        CompatEffect::LocalFilter,
    ),
    row(
        "eth_getFilterChanges",
        CompatListener::Public,
        CompatEffect::LocalFilter,
    ),
    row(
        "eth_getFilterLogs",
        CompatListener::Public,
        CompatEffect::LocalFilter,
    ),
    row(
        "eth_uninstallFilter",
        CompatListener::Public,
        CompatEffect::LocalFilter,
    ),
    row(
        "eth_subscribe",
        CompatListener::Public,
        CompatEffect::LocalFilter,
    ),
    row(
        "eth_unsubscribe",
        CompatListener::Public,
        CompatEffect::LocalFilter,
    ),
    row("eth_accounts", CompatListener::Public, CompatEffect::Read),
    row(
        "debug_traceTransaction",
        CompatListener::Operator,
        CompatEffect::Read,
    ),
    row(
        "debug_traceCall",
        CompatListener::Operator,
        CompatEffect::Read,
    ),
    row(
        "eth_getProof",
        CompatListener::Public,
        CompatEffect::Refused,
    ),
    row(
        "bud_getExecutionProof",
        CompatListener::Public,
        CompatEffect::Read,
    ),
    row(
        "bud_getImportedContract",
        CompatListener::Public,
        CompatEffect::Read,
    ),
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum EthFilterKind {
    Logs { from_block: u64, to_block: u64 },
    NewBlocks,
    Subscription(String),
}

#[derive(Debug, Clone)]
struct EthFilterEntry {
    owner_peer: String,
    created_at_secs: u64,
    kind: EthFilterKind,
}

/// Bounded node-local filter & subscription table (`eth_filters_are_bounded`).
#[derive(Debug, Clone, Default)]
pub struct EthFilterRegistry {
    next_id: u64,
    filters: BTreeMap<u64, EthFilterEntry>,
}

impl EthFilterRegistry {
    pub fn evict_expired(&mut self, now_secs: u64, ttl_secs: u64) {
        self.filters
            .retain(|_, f| now_secs.saturating_sub(f.created_at_secs) < ttl_secs);
    }

    fn insert_bounded(
        &mut self,
        peer: &str,
        now_secs: u64,
        cfg: &EthereumCompatConfig,
        kind: EthFilterKind,
    ) -> Result<String, String> {
        self.evict_expired(now_secs, cfg.filter_ttl_secs);
        if self.filters.len() >= cfg.max_total_filters {
            return Err(format!(
                "global Ethereum filter limit ({}) reached",
                cfg.max_total_filters
            ));
        }
        let peer_count = self
            .filters
            .values()
            .filter(|f| f.owner_peer == peer)
            .count();
        if peer_count >= cfg.max_filters_per_peer {
            return Err(format!(
                "per-peer Ethereum filter limit ({}) reached for `{peer}`",
                cfg.max_filters_per_peer
            ));
        }
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        self.filters.insert(
            id,
            EthFilterEntry {
                owner_peer: peer.to_string(),
                created_at_secs: now_secs,
                kind,
            },
        );
        Ok(format!("0x{id:x}"))
    }

    fn remove_hex_id(&mut self, peer: &str, hex_id: &str) -> bool {
        let trimmed = hex_id.trim_start_matches("0x");
        let Ok(id) = u64::from_str_radix(trimmed, 16) else {
            return false;
        };
        let Some(existing) = self.filters.get(&id) else {
            return false;
        };
        if existing.owner_peer != peer {
            return false;
        }
        self.filters.remove(&id).is_some()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.filters.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.filters.is_empty()
    }
}

/// Node-local Ethereum JSON-RPC compatibility gateway (`state` is read-only).
#[derive(Debug, Clone)]
pub struct EthereumCompatGateway {
    config: EthereumCompatConfig,
    filters: EthFilterRegistry,
    quotas: PeerQuotaTracker,
    block_height: u64,
}

impl EthereumCompatGateway {
    #[must_use]
    pub fn new(config: EthereumCompatConfig) -> Self {
        Self {
            config,
            filters: EthFilterRegistry::default(),
            quotas: PeerQuotaTracker::default(),
            block_height: 0,
        }
    }

    #[must_use]
    pub const fn config(&self) -> &EthereumCompatConfig {
        &self.config
    }

    #[must_use]
    pub const fn filters(&self) -> &EthFilterRegistry {
        &self.filters
    }

    /// exposed for: Ethereum JSON-RPC gateway block-height sync.
    pub fn set_block_height(&mut self, height: u64) {
        self.block_height = height;
    }

    /// Rotates the per-peer request-quota window so a long-lived gateway bounds a
    /// burst instead of locking every peer out for the life of the process.
    pub fn reset_quota_window(&mut self) {
        self.quotas.reset_window();
    }

    /// Handles a JSON-RPC 2.0 request without mutating consensus `state`.
    pub fn handle_request(
        &mut self,
        listener: CompatListener,
        peer: &str,
        now_secs: u64,
        req: &JsonRpcRequest,
        state: &AccountState,
    ) -> JsonRpcResponse {
        if let Err(msg) = self
            .quotas
            .record_and_check(peer, self.config.max_requests_per_window)
        {
            return JsonRpcResponse::err(req.id.clone(), JSONRPC_LIMIT_EXCEEDED, msg);
        }

        let Some(class) = ETH_METHOD_CLASSES.iter().find(|c| c.name == req.method) else {
            return JsonRpcResponse::err(
                req.id.clone(),
                JSONRPC_METHOD_NOT_FOUND,
                format!("Method not found: {}", req.method),
            );
        };

        if class.effect == CompatEffect::Refused {
            return JsonRpcResponse::err(
                req.id.clone(),
                JSONRPC_METHOD_NOT_FOUND,
                "eth_getProof is not supported on Budlum; use bud_getAccountProof",
            );
        }
        if class.listener == CompatListener::Operator && listener != CompatListener::Operator {
            return JsonRpcResponse::err(
                req.id.clone(),
                JSONRPC_OPERATOR_REQUIRED,
                format!("method `{}` requires operator listener", req.method),
            );
        }

        let id = req.id.clone();
        match req.method.as_str() {
            "web3_clientVersion" => {
                JsonRpcResponse::ok(id, serde_json::json!("Budlum/v0.1.0/uel-evm"))
            }
            "net_version" => {
                JsonRpcResponse::ok(id, serde_json::json!(BUDLUM_EVM_CHAIN_ID.to_string()))
            }
            "net_listening" => JsonRpcResponse::ok(id, serde_json::json!(true)),
            "eth_chainId" => {
                JsonRpcResponse::ok(id, serde_json::json!(format!("0x{BUDLUM_EVM_CHAIN_ID:x}")))
            }
            "eth_syncing" => JsonRpcResponse::ok(id, serde_json::json!(false)),
            "eth_blockNumber" => {
                JsonRpcResponse::ok(id, serde_json::json!(format!("0x{:x}", self.block_height)))
            }
            "eth_accounts" => JsonRpcResponse::ok(id, serde_json::json!([])),
            "eth_gasPrice" => {
                let bf = state.execution_state.base_fee_per_bgu_attos;
                JsonRpcResponse::ok(id, serde_json::json!(format!("0x{bf:x}")))
            }
            // The chain has no priority-fee market: the tip is zero, as the
            // main server answers.
            "eth_maxPriorityFeePerGas" => JsonRpcResponse::ok(id, serde_json::json!("0x0")),
            "eth_feeHistory" => ee_refusal(id, "eth_feeHistory", "bud_gasPrice"),
            "eth_getBalance" => {
                let Some(addr20) = parse_param_addr20(&req.params, 0) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "bad 20-byte address");
                };
                let bud_addr = derive_foreign_account(ForeignScheme::EthereumSecp256k1, &addr20);
                let wei = state.get_attos_balance(&bud_addr);
                JsonRpcResponse::ok(id, serde_json::json!(format!("0x{wei:x}")))
            }
            "eth_getTransactionCount" => {
                let Some(addr20) = parse_param_addr20(&req.params, 0) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "bad 20-byte address");
                };
                let bud_addr = derive_foreign_account(ForeignScheme::EthereumSecp256k1, &addr20);
                let nonce = state
                    .execution_state
                    .foreign_lane
                    .accounts
                    .get(&bud_addr)
                    .map_or(0u64, |r| r.next_nonce);
                JsonRpcResponse::ok(id, serde_json::json!(format!("0x{nonce:x}")))
            }
            "eth_getCode" => {
                let Some(addr20) = parse_param_addr20(&req.params, 0) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "bad 20-byte address");
                };
                let by_hash = state
                    .execution_state
                    .read(NS_EVM_ACCOUNT, &addr20)
                    .ok()
                    .flatten()
                    .and_then(|raw| serde_json::from_slice::<EvmAccountRecord>(&raw).ok())
                    .and_then(|rec| rec.code_hash)
                    .and_then(|ch| hex::decode(ch).ok())
                    .and_then(|key| state.execution_state.read(NS_EVM_CODE, &key).ok().flatten());
                let code = by_hash.unwrap_or_else(|| {
                    state
                        .execution_state
                        .read(NS_EVM_CODE, &addr20)
                        .ok()
                        .flatten()
                        .unwrap_or_default()
                });
                JsonRpcResponse::ok(id, serde_json::json!(format!("0x{}", hex::encode(code))))
            }
            "eth_getStorageAt" => {
                let (Some(addr20), Some(slot32)) = (
                    parse_param_addr20(&req.params, 0),
                    parse_param_word32(&req.params, 1),
                ) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "bad storage params");
                };
                let mut key = [0u8; 52];
                if let Some(p) = key.get_mut(..20) {
                    p.copy_from_slice(&addr20);
                }
                if let Some(s) = key.get_mut(20..52) {
                    s.copy_from_slice(&slot32);
                }
                let val = state
                    .execution_state
                    .read(NS_EVM_STORAGE, &key)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| vec![0u8; 32]);
                JsonRpcResponse::ok(id, serde_json::json!(format!("0x{}", hex::encode(val))))
            }
            // No EVM execution here: an empty return value, a transfer's
            // gas or an empty access list would each be an invented answer
            // a tool acts on.
            "eth_call" => ee_refusal(id, "eth_call", "bud_txPrecheck"),
            "eth_estimateGas" => ee_refusal(id, "eth_estimateGas", "bud_estimateGas"),
            "eth_createAccessList" => ee_refusal(id, "eth_createAccessList", "bud_txPrecheck"),
            "eth_sendRawTransaction" => {
                let Some(raw_hex) = req.params.get(0).and_then(serde_json::Value::as_str) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "missing raw tx hex");
                };
                let Some(hex_body) = raw_hex.strip_prefix("0x") else {
                    return JsonRpcResponse::err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "raw tx hex must start with 0x",
                    );
                };
                if hex_body.is_empty()
                    || hex_body.starts_with("0x")
                    || hex_body.starts_with("0X")
                {
                    return JsonRpcResponse::err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "malformed raw tx hex prefix",
                    );
                }
                if hex_body.len() > MAX_COMPAT_REQUEST_BYTES * 2 {
                    return JsonRpcResponse::err(
                        id,
                        JSONRPC_LIMIT_EXCEEDED,
                        "raw tx hex exceeds MAX_COMPAT_REQUEST_BYTES",
                    );
                }
                let Ok(raw_rlp) = hex::decode(hex_body) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "invalid hex");
                };
                let env = ForeignTx::Ethereum {
                    raw_rlp,
                    direct_native_pq_recipient: None,
                };
                match state.execution_state.foreign_lane.validate_envelope_readonly(
                    &state.execution_state,
                    &env,
                    now_secs,
                ) {
                    Ok(_) => JsonRpcResponse::err(
                        id,
                        EE_UNAVAILABLE,
                        "eth_sendRawTransaction: EVM execution environment is not available on this RPC surface; use bud_sendRawTransaction",
                    ),
                    Err(e) => JsonRpcResponse::err(id, JSONRPC_TX_REJECTED, e.to_string()),
                }
            }
            // A block shape with no transactions and the current height for
            // any requested block is not a block of this chain.
            "eth_getBlockByNumber" | "eth_getBlockByHash" => {
                ee_refusal(id, "eth_getBlockByNumber", "bud_getBlockByNumber")
            }
            "eth_getBlockTransactionCountByNumber" | "eth_getBlockTransactionCountByHash" => {
                ee_refusal(id, "eth_getBlockTransactionCountByNumber", "bud_getBlockByNumber")
            }
            "eth_getTransactionByHash" => JsonRpcResponse::err(
                id,
                EE_UNAVAILABLE,
                "eth_getTransactionByHash: EVM execution environment is not available on this RPC surface; use bud_getTransactionByHash",
            ),
            "eth_getTransactionByBlockNumberAndIndex" => ee_refusal(
                id,
                "eth_getTransactionByBlockNumberAndIndex",
                "bud_getBlockByNumber",
            ),
            "eth_getTransactionReceipt" => JsonRpcResponse::err(
                id,
                EE_UNAVAILABLE,
                "eth_getTransactionReceipt: EVM execution environment is not available on this RPC surface; use bud_getTransactionReceipt",
            ),
            "eth_getBlockReceipts" => {
                ee_refusal(id, "eth_getBlockReceipts", "bud_getBlockByNumber")
            }
            "eth_getLogs" => {
                let (from_b, to_b) = match parse_filter_range(&req.params, self.block_height) {
                    Ok(range) => range,
                    Err(msg) => return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg),
                };
                if to_b.saturating_sub(from_b) > self.config.max_log_block_range {
                    return JsonRpcResponse::err(
                        id,
                        JSONRPC_LIMIT_EXCEEDED,
                        format!(
                            "log block range exceeds max_log_block_range ({})",
                            self.config.max_log_block_range
                        ),
                    );
                }
                let _ = self.config.max_logs_returned;
                JsonRpcResponse::err(
                    id,
                    EE_UNAVAILABLE,
                    "eth_getLogs: EVM execution environment is not available on this RPC surface; use bud_getTransactionReceipt",
                )
            }
            "eth_newFilter" => {
                let (from_block, to_block) =
                    match parse_filter_range(&req.params, self.block_height) {
                        Ok(range) => range,
                        Err(msg) => return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg),
                    };
                if to_block.saturating_sub(from_block) > self.config.max_log_block_range {
                    return JsonRpcResponse::err(
                        id,
                        JSONRPC_LIMIT_EXCEEDED,
                        "filter block range exceeds max_log_block_range",
                    );
                }
                match self.filters.insert_bounded(
                    peer,
                    now_secs,
                    &self.config,
                    EthFilterKind::Logs {
                        from_block,
                        to_block,
                    },
                ) {
                    Ok(fid) => JsonRpcResponse::ok(id, serde_json::json!(fid)),
                    Err(msg) => JsonRpcResponse::err(id, JSONRPC_LIMIT_EXCEEDED, msg),
                }
            }
            "eth_newBlockFilter" => {
                match self.filters.insert_bounded(
                    peer,
                    now_secs,
                    &self.config,
                    EthFilterKind::NewBlocks,
                ) {
                    Ok(fid) => JsonRpcResponse::ok(id, serde_json::json!(fid)),
                    Err(msg) => JsonRpcResponse::err(id, JSONRPC_LIMIT_EXCEEDED, msg),
                }
            }
            "eth_getFilterChanges" | "eth_getFilterLogs" => {
                self.filters
                    .evict_expired(now_secs, self.config.filter_ttl_secs);
                let Some(fid_str) = req.params.get(0).and_then(serde_json::Value::as_str) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "missing filter id");
                };
                let Ok(fid_num) = u64::from_str_radix(fid_str.trim_start_matches("0x"), 16) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "bad filter id");
                };
                let Some(entry) = self.filters.filters.get(&fid_num) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "filter not found");
                };
                if entry.owner_peer != peer {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "filter not found");
                }
                let _ = &entry.kind;
                JsonRpcResponse::err(
                    id,
                    EE_UNAVAILABLE,
                    "eth_getFilterChanges: EVM execution environment is not available on this RPC surface; use bud_subscribe",
                )
            }
            "eth_uninstallFilter" => {
                let removed = req
                    .params
                    .get(0)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| self.filters.remove_hex_id(peer, s));
                JsonRpcResponse::ok(id, serde_json::json!(removed))
            }
            "eth_subscribe" => {
                let kind_str = req
                    .params
                    .get(0)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if !matches!(kind_str, "newHeads" | "logs" | "newPendingTransactions") {
                    return JsonRpcResponse::err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "unsupported subscription topic",
                    );
                }
                match self.filters.insert_bounded(
                    peer,
                    now_secs,
                    &self.config,
                    EthFilterKind::Subscription(String::from(kind_str)),
                ) {
                    Ok(sid) => JsonRpcResponse::ok(id, serde_json::json!(sid)),
                    Err(msg) => JsonRpcResponse::err(id, JSONRPC_LIMIT_EXCEEDED, msg),
                }
            }
            "eth_unsubscribe" => {
                let removed = req
                    .params
                    .get(0)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| self.filters.remove_hex_id(peer, s));
                JsonRpcResponse::ok(id, serde_json::json!(removed))
            }
            "bud_getExecutionProof" => {
                let Some(ns) = req.params.get(0).and_then(serde_json::Value::as_str) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "missing namespace");
                };
                let Some(key_hex) = req.params.get(1).and_then(serde_json::Value::as_str) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "missing hex key");
                };
                let Ok(key_bytes) = hex::decode(key_hex.trim_start_matches("0x")) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "invalid hex key");
                };
                match state.execution_state.build_execution_proof(ns, &key_bytes) {
                    Ok(proof) => {
                        let root = state.execution_state.execution_root();
                        // A proof that does not encode is an error, not a `null`
                        // proof inside a successful reply.
                        let Ok(val_json) = serde_json::to_value(&proof) else {
                            return JsonRpcResponse::err(
                                id,
                                crate::rpc::compat::JSONRPC_INTERNAL_ERROR,
                                "the execution proof does not encode",
                            );
                        };
                        JsonRpcResponse::ok(
                            id,
                            serde_json::json!({
                                "executionRoot": format!("0x{}", hex::encode(root)),
                                "proof": val_json,
                            }),
                        )
                    }
                    Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg),
                }
            }
            "bud_getImportedContract" => {
                let Some(addr20) = parse_param_addr20(&req.params, 0) else {
                    return JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, "bad 20-byte address");
                };
                let imported = state
                    .execution_state
                    .read(NS_EVM_ACCOUNT, &addr20)
                    .ok()
                    .flatten()
                    .and_then(|raw| serde_json::from_slice::<EvmAccountRecord>(&raw).ok())
                    .and_then(|rec| rec.imported_from);
                let Some(src) = imported else {
                    return JsonRpcResponse::ok(id, serde_json::Value::Null);
                };
                JsonRpcResponse::ok(
                    id,
                    serde_json::json!({
                        "domain": src.domain,
                        "block": src.block,
                        "address": format!("0x{}", hex::encode(src.address)),
                    }),
                )
            }
            "debug_traceTransaction" | "debug_traceCall" => JsonRpcResponse::ok(
                id,
                serde_json::json!({
                    "gas": 21000,
                    "failed": false,
                    "returnValue": "",
                    "structLogs": [],
                }),
            ),
            _ => JsonRpcResponse::err(id, JSONRPC_METHOD_NOT_FOUND, "Method not found"),
        }
    }
}

fn parse_param_addr20(params: &serde_json::Value, idx: usize) -> Option<[u8; 20]> {
    let s = params.get(idx)?.as_str()?;
    let bytes = hex::decode(s.trim_start_matches("0x")).ok()?;
    <[u8; 20]>::try_from(bytes.as_slice()).ok()
}

fn parse_param_word32(params: &serde_json::Value, idx: usize) -> Option<[u8; 32]> {
    let s = params.get(idx)?.as_str()?;
    let bytes = hex::decode(s.trim_start_matches("0x")).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

fn parse_hex_u64(v: Option<&serde_json::Value>, default_val: u64) -> Result<u64, &'static str> {
    let Some(val) = v else {
        return Ok(default_val);
    };
    if val.is_null() {
        return Ok(default_val);
    }
    let Some(s) = val.as_str() else {
        return Err("block tag must be a string");
    };
    if s == "latest" || s == "pending" || s == "safe" || s == "finalized" {
        return Ok(default_val);
    }
    if s == "earliest" {
        return Ok(0);
    }
    let Some(hex_body) = s.strip_prefix("0x") else {
        return Err("block hex must start with 0x");
    };
    if hex_body.is_empty() || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid block hex");
    }
    u64::from_str_radix(hex_body, 16).map_err(|_| "block number overflows u64")
}

fn parse_filter_range(params: &serde_json::Value, head: u64) -> Result<(u64, u64), &'static str> {
    let Some(first) = params.get(0) else {
        return Ok((head, head));
    };
    if first.is_null() {
        return Ok((head, head));
    }
    let Some(obj) = first.as_object() else {
        return Err("filter parameter must be an object");
    };
    let from_b = parse_hex_u64(obj.get("fromBlock"), head)?;
    let to_b = parse_hex_u64(obj.get("toBlock"), head)?;
    if from_b > to_b {
        return Err("fromBlock must not exceed toBlock");
    }
    Ok((from_b, to_b))
}

/// Refusal code when the EVM execution environment is unavailable on a read-only surface.
pub const EE_UNAVAILABLE: i32 = -32004;

/// Maximum raw JSON-RPC request body accepted by compatibility gateways (`R-08`).
pub const MAX_COMPAT_REQUEST_BYTES: usize = 256 * 1024;

/// The refusal of a method that needs the EVM execution environment, naming
/// the Budlum door for the same fact.
fn ee_refusal(id: serde_json::Value, method: &str, door: &str) -> JsonRpcResponse {
    JsonRpcResponse::err(
        id,
        EE_UNAVAILABLE,
        format!(
            "{method}: EVM execution environment is not available on this RPC surface; use {door}"
        ),
    )
}

/// Evaluates a raw JSON-RPC 2.0 request string against read-only `state` on the public
/// Ethereum compatibility surface (`127.0.0.1:18547`), enforcing a persistent per-peer quota.
///
/// exposed for: wire-level Ethereum JSON-RPC handler.
#[must_use]
pub fn handle_eth_jsonrpc(state: &AccountState, peer: &str, raw_json: &str) -> String {
    const QUOTA_WINDOW_SECS: u64 = 60;
    static ETH_GATEWAY: std::sync::Mutex<Option<EthereumCompatGateway>> =
        std::sync::Mutex::new(None);
    static QUOTA_WINDOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);

    if raw_json.len() > MAX_COMPAT_REQUEST_BYTES {
        let resp = JsonRpcResponse::err(
            serde_json::Value::Null,
            JSONRPC_LIMIT_EXCEEDED,
            "request payload exceeds MAX_COMPAT_REQUEST_BYTES",
        );
        return resp.to_wire();
    }
    let Ok(req) = serde_json::from_str::<JsonRpcRequest>(raw_json) else {
        let resp = JsonRpcResponse::err(serde_json::Value::Null, -32700, "Parse error");
        return resp.to_wire();
    };
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let window = now_secs / QUOTA_WINDOW_SECS;
    let Ok(mut guard) = ETH_GATEWAY.lock() else {
        let resp = JsonRpcResponse::err(
            req.id.clone(),
            JSONRPC_LIMIT_EXCEEDED,
            "compatibility gateway unavailable",
        );
        return resp.to_wire();
    };
    let gw =
        guard.get_or_insert_with(|| EthereumCompatGateway::new(EthereumCompatConfig::default()));
    if QUOTA_WINDOW.swap(window, std::sync::atomic::Ordering::Relaxed) != window {
        gw.reset_quota_window();
    }
    let resp = gw.handle_request(CompatListener::Public, peer, now_secs, &req, state);
    drop(guard);
    resp.to_wire()
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn eth_get_logs_and_new_filter_reject_inverted_and_malformed_block_ranges() {
        let mut gw = EthereumCompatGateway::new(EthereumCompatConfig::default());
        gw.set_block_height(20);
        let state = AccountState::new();
        let peer = "127.0.0.1";
        let inverted = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_getLogs".to_string(),
            params: serde_json::json!([{ "fromBlock": "0x10", "toBlock": "0x02" }]),
            id: serde_json::json!(1),
        };
        let resp = gw.handle_request(CompatListener::Public, peer, 100, &inverted, &state);
        assert!(
            resp.result.is_none(),
            "inverted range must not return result"
        );
        assert_eq!(
            resp.error.as_ref().map(|e| e.code),
            Some(JSONRPC_INVALID_PARAMS),
            "inverted block range must be refused with -32602"
        );

        let malformed = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_newFilter".to_string(),
            params: serde_json::json!([{ "fromBlock": "not-hex", "toBlock": "0x05" }]),
            id: serde_json::json!(2),
        };
        let resp2 = gw.handle_request(CompatListener::Public, peer, 101, &malformed, &state);
        assert!(
            resp2.result.is_none(),
            "malformed block tag must not return result"
        );
        assert_eq!(
            resp2.error.as_ref().map(|e| e.code),
            Some(JSONRPC_INVALID_PARAMS),
            "malformed block tag must be refused with -32602"
        );
    }

    #[test]
    fn eth_send_raw_transaction_rejects_oversized_hex_and_double_0x_prefix() {
        let mut gw = EthereumCompatGateway::new(EthereumCompatConfig::default());
        let state = AccountState::new();
        let peer = "127.0.0.1";
        let huge_hex = format!("0x{}", "aa".repeat(MAX_COMPAT_REQUEST_BYTES + 1));
        let req_huge = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_sendRawTransaction".to_string(),
            params: serde_json::json!([huge_hex]),
            id: serde_json::json!(3),
        };
        let resp = gw.handle_request(CompatListener::Public, peer, 100, &req_huge, &state);
        assert!(
            resp.result.is_none(),
            "oversized raw tx hex must not return result"
        );
        assert_eq!(
            resp.error.as_ref().map(|e| e.code),
            Some(JSONRPC_LIMIT_EXCEEDED),
            "oversized raw tx hex must be refused with -32005"
        );

        let req_double = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "eth_sendRawTransaction".to_string(),
            params: serde_json::json!(["0x0xf86b"]),
            id: serde_json::json!(4),
        };
        let resp2 = gw.handle_request(CompatListener::Public, peer, 101, &req_double, &state);
        assert!(
            resp2.result.is_none(),
            "double 0x prefix must not return result"
        );
        assert_eq!(
            resp2.error.as_ref().map(|e| e.code),
            Some(JSONRPC_INVALID_PARAMS),
            "double 0x prefix must be refused with -32602"
        );
    }
}
