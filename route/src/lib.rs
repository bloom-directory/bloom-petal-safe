//! Safe smart-account protocol implementation for Bloom.

use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use alloy_dyn_abi::{DynSolType, DynSolValue};
use alloy_primitives::{Address, B256, Signature, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use petal::{
    DispatchResponse, HostStatus, HttpRequest, PayloadSignRequest, SdkError, SignOutcome,
    SignSelector,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

pub use serde_json;

const MAX_BODY: usize = 256 * 1024;
const ZERO: &str = "0x0000000000000000000000000000000000000000";
const SENTINEL: &str = "0x0000000000000000000000000000000000000001";
const SAFE_TX_TYPE: &str = "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)";
const DOMAIN_TYPE: &str = "EIP712Domain(uint256 chainId,address verifyingContract)";

/// Delegate signatures authenticate a service proposal, never owner quorum.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BindingMode {
    #[default]
    Owner,
    Delegate,
}

/// Which queueing API the bound service speaks.
///
/// Safe's multichain Queue Service (`https://api.safe.global/queue`) replaced
/// the per-chain Transaction Service queue endpoints; the old ones are
/// scheduled to shut down on 2027-01-19. The two differ in paths, in request
/// and response field names, and in which side computes `safeTxHash`, so the
/// binding names the API instead of the Petal guessing it from a URL: a
/// service that could steer which dialect is used could steer which checks
/// apply.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceApi {
    /// Safe Queue Service, `/api/v1` with `chainId` in the payload.
    #[default]
    Queue,
    /// Legacy per-chain Safe Transaction Service queue endpoints.
    TransactionService,
}

sol! {
    function VERSION() external view returns (string);
    function getOwners() external view returns (address[]);
    function getThreshold() external view returns (uint256);
    function nonce() external view returns (uint256);
    function getModulesPaginated(address start, uint256 pageSize) external view returns (address[] array, address next);
    function getStorageAt(uint256 offset, uint256 length) external view returns (bytes);
    function multiSend(bytes transactions);
    function performCreate(uint256 value, bytes deploymentData) returns (address newContract);
    function performCreate2(uint256 value, bytes deploymentData, bytes32 salt) returns (address newContract);
    function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address payable refundReceiver, bytes signatures) returns (bool success);
    function transfer(address to, uint256 value) returns (bool);
    function approvedHashes(address owner, bytes32 hash) external view returns (uint256);
    function addOwnerWithThreshold(address owner, uint256 threshold);
    function removeOwner(address prevOwner, address owner, uint256 threshold);
    function swapOwner(address prevOwner, address oldOwner, address newOwner);
    function changeThreshold(uint256 threshold);
    function setup(address[] owners, uint256 threshold, address to, bytes data, address fallbackHandler, address paymentToken, uint256 payment, address paymentReceiver);
    function createProxyWithNonce(address singleton, bytes initializer, uint256 saltNonce) returns (address proxy);
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BindingRequest {
    pub chain: String,
    pub safe_address: String,
    #[serde(default)]
    pub transaction_service: Option<String>,
    #[serde(default)]
    pub mode: BindingMode,
    #[serde(default)]
    pub api: ServiceApi,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SafeSnapshot {
    pub chain_id: String,
    pub safe_address: String,
    pub safe_version: String,
    pub singleton: String,
    pub singleton_code_hash: String,
    pub owners: Vec<String>,
    pub threshold: String,
    pub nonce: String,
    pub guard: String,
    pub modules: Vec<String>,
    pub fallback_handler: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub schema: String,
    pub wallet: String,
    pub owner: String,
    #[serde(default)]
    pub mode: BindingMode,
    pub chain: String,
    pub safe: SafeSnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_service: Option<String>,
    #[serde(default = "legacy_api")]
    pub api: ServiceApi,
}

/// The API a binding stored without the field was made for.
///
/// A new binding always carries `api`, so this default only ever applies to
/// one written before the field existed -- when the Petal spoke only the
/// per-chain Transaction Service, and the base URL it stored is a
/// `tx-service` one. Those bindings keep that API and the checks that go with
/// it. Reading them as the Queue Service instead would address Queue Service
/// paths under a legacy base and change which side is trusted for
/// `safeTxHash`. A binding is rebound to move it to the Queue Service, which
/// re-reads the Safe from chain state.
fn legacy_api() -> ServiceApi {
    ServiceApi::TransactionService
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub to: String,
    #[serde(default = "zero_string")]
    pub value: String,
    #[serde(default = "empty_hex")]
    pub data: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransactionBuilderFile {
    #[serde(default)]
    pub version: Option<String>,
    pub chain_id: String,
    #[serde(default)]
    pub created_at: Option<u64>,
    #[serde(default)]
    pub meta: Option<Value>,
    pub transactions: Vec<BuilderTransaction>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BuilderTransaction {
    pub to: String,
    pub value: String,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub contract_method: Option<BuilderMethod>,
    #[serde(default)]
    pub contract_inputs_values: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuilderMethod {
    pub inputs: Vec<BuilderInput>,
    pub name: String,
    pub payable: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BuilderInput {
    #[serde(default)]
    pub internal_type: Option<String>,
    pub name: String,
    #[serde(rename = "type")]
    pub sol_type: String,
    #[serde(default)]
    pub components: Vec<BuilderInput>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransactionRequest {
    Call(Call),
    NativeTransfer {
        to: String,
        value: String,
    },
    Erc20Transfer {
        token: String,
        to: String,
        amount: String,
    },
    Batch {
        calls: Vec<Call>,
    },
    TransactionBuilder {
        builder: TransactionBuilderFile,
    },
    Create {
        value: String,
        initcode: String,
    },
    Create2 {
        value: String,
        initcode: String,
        salt: String,
    },
    Rejection,
    AddOwner {
        owner: String,
        threshold: String,
    },
    RemoveOwner {
        owner: String,
        threshold: String,
    },
    SwapOwner {
        old_owner: String,
        new_owner: String,
    },
    ChangeThreshold {
        threshold: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SafeTx {
    pub to: String,
    pub value: String,
    pub data: String,
    pub operation: u8,
    pub safe_tx_gas: String,
    pub base_gas: String,
    pub gas_price: String,
    pub gas_token: String,
    pub refund_receiver: String,
    pub nonce: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewEnvelope {
    pub schema: String,
    pub chain_id: String,
    pub safe_address: String,
    pub safe_version: String,
    pub singleton: String,
    pub singleton_code_hash: String,
    pub owner: String,
    pub owners: Vec<String>,
    pub threshold: String,
    pub guard: String,
    pub modules: Vec<String>,
    pub fallback_handler: String,
    pub safe_tx: SafeTx,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library_code_hash: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionState {
    pub schema: String,
    pub wallet: String,
    pub safe_id: String,
    pub id: String,
    pub request: TransactionRequest,
    pub snapshot: SafeSnapshot,
    pub safe_tx: SafeTx,
    pub safe_tx_hash: String,
    pub phase: String,
    #[serde(default)]
    pub mode: BindingMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegate_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_action_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbox_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library_code_hash: Option<String>,
    /// The chain the outer transaction is staged on, kept here so a staged
    /// execution can be followed after its binding is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_chain: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteRequest {
    #[serde(default)]
    pub signatures: Vec<String>,
    #[serde(default)]
    pub nonce: Option<u64>,
    #[serde(default)]
    pub max_fee_per_gas: Option<String>,
    #[serde(default)]
    pub max_priority_fee_per_gas: Option<String>,
}

#[derive(Clone, Copy)]
struct Library {
    address: &'static str,
    code_hash: &'static str,
}

const MULTISEND_130: &[Library] = &[
    Library {
        address: "0x40a2accbd92bca938b02010e17a5b8929b49130d",
        code_hash: "0xa9865ac2d9c7a1591619b188c4d88167b50df6cc0c5327fcbd1c8c75f7c066ad",
    },
    Library {
        address: "0xa1dabef33b3b82c7814b6d82a79e50f4ac44102b",
        code_hash: "0xa9865ac2d9c7a1591619b188c4d88167b50df6cc0c5327fcbd1c8c75f7c066ad",
    },
];
const CREATE_130: &[Library] = &[
    Library {
        address: "0x7cbb62eaa69f79e6873cd1ecb2392971036cfaa4",
        code_hash: "0x8155d988823a4f6f1bcbc76a64af8e510c4ce68819290d43cf24956bd24dee82",
    },
    Library {
        address: "0xb19d6ffc2182150f8eb585b79d4abcd7c5640a9d",
        code_hash: "0x8155d988823a4f6f1bcbc76a64af8e510c4ce68819290d43cf24956bd24dee82",
    },
];
const MULTISEND_141: &[Library] = &[Library {
    address: "0x9641d764fc13c8b624c04430c7356c1c7c8102e2",
    code_hash: "0xecd5bd14a08c5d2122379900b2f272bdf107a7e92423c10dd5fe3254386c9939",
}];
const CREATE_141: &[Library] = &[Library {
    address: "0x9b35af71d77eaf8d7e40252370304687390a1a52",
    code_hash: "0x2b3060c55fcb8275653e99ad511a71f67ba76934ed66a7d74d6e68b52afff889",
}];
const MULTISEND_150: &[Library] = &[Library {
    address: "0xa83c336b20401af773b6219ba5027174338d1836",
    code_hash: "0xcdbdcec38d2f1c7d961b0029ff8416b7e86e9974d6f0e9c9580c7d17fcfb6663",
}];
const CREATE_150: &[Library] = &[Library {
    address: "0x2ef5ecfbea521449e4de05edb1ce63b75eda90b4",
    code_hash: "0x6b7d8d29bdf7004c4617d95041923774f3f7e74b056bff55c1861c9ec92ce54f",
}];

fn libraries(version: &str) -> Option<(&'static [Library], &'static [Library])> {
    match version {
        "1.3.0" => Some((MULTISEND_130, CREATE_130)),
        "1.4.1" => Some((MULTISEND_141, CREATE_141)),
        "1.5.0" => Some((MULTISEND_150, CREATE_150)),
        _ => None,
    }
}

fn singleton_supported(version: &str, address: &str, hash: &str) -> bool {
    [
        (
            "1.3.0",
            "0xd9db270c1b5e3bd161e8c8503c55ceabee709552",
            "0xbba688fbdb21ad2bb58bc320638b43d94e7d100f6f3ebaab0a4e4de6304b1c2e",
        ),
        (
            "1.3.0",
            "0x69f4d1788e39c87893c980c06edf4b7f686e2938",
            "0xbba688fbdb21ad2bb58bc320638b43d94e7d100f6f3ebaab0a4e4de6304b1c2e",
        ),
        (
            "1.3.0",
            "0x3e5c63644e683549055b9be8653de26e0b4cd36e",
            "0x21842597390c4c6e3c1239e434a682b054bd9548eee5e9b1d6a4482731023c0f",
        ),
        (
            "1.3.0",
            "0xfb1bffc9d739b8d520daf37df666da4c687191ea",
            "0x21842597390c4c6e3c1239e434a682b054bd9548eee5e9b1d6a4482731023c0f",
        ),
        (
            "1.4.1",
            "0x41675c099f32341bf84bfc5382af534df5c7461a",
            "0x1fe2df852ba3299d6534ef416eefa406e56ced995bca886ab7a553e6d0c5e1c4",
        ),
        (
            "1.4.1",
            "0x29fcb43b46531bca003ddc8fcb67ffe91900c762",
            "0xb1f926978a0f44a2c0ec8fe822418ae969bd8c3f18d61e5103100339894f81ff",
        ),
        (
            "1.5.0",
            "0xff51a5898e281db6dfc7855790607438df2ca44b",
            "0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2",
        ),
        (
            "1.5.0",
            "0xedd160febbd92e350d4d398fb636302fccd67c7e",
            "0x180193227186ccb85316c94db1f0d156ed932b14712cfaac78901899178572dc",
        ),
    ]
    .contains(&(version, address, hash))
}

fn zero_string() -> String {
    "0".into()
}
fn empty_hex() -> String {
    "0x".into()
}
fn not_found(message: impl Into<String>) -> DispatchResponse {
    petal::error(-1, message)
}
fn invalid(message: impl Into<String>) -> DispatchResponse {
    petal::error(-3, message)
}
fn denied(message: impl Into<String>) -> DispatchResponse {
    petal::error(-2, message)
}
fn backend(message: impl Into<String>) -> DispatchResponse {
    petal::error(-4, message)
}
fn sdk_error(error: SdkError) -> DispatchResponse {
    match error {
        SdkError::Host(HostStatus::Denied) => denied("operation denied by Bloom"),
        error => backend(error.message()),
    }
}
fn load_error(error: SdkError, label: &str) -> DispatchResponse {
    match error {
        SdkError::Host(HostStatus::NotFound) => not_found(format!("{label} not found")),
        error => sdk_error(error),
    }
}

fn safe_segment(value: &str, field: &str) -> Result<(), DispatchResponse> {
    if value.len() > 128 || !petal::is_safe_segment(value) {
        return Err(invalid(format!("{field} is unsafe")));
    }
    Ok(())
}

fn address(value: &str, field: &str) -> Result<Address, DispatchResponse> {
    Address::from_str(value).map_err(|_| invalid(format!("{field} must be an EVM address")))
}

fn normalized_address(value: &str, field: &str) -> Result<String, DispatchResponse> {
    Ok(format!("{:#x}", address(value, field)?))
}

fn uint(value: &str, field: &str) -> Result<U256, DispatchResponse> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid(format!(
            "{field} must be a canonical decimal integer"
        )));
    }
    U256::from_str(value).map_err(|_| invalid(format!("{field} is too large")))
}

fn hex_bytes(value: &str, field: &str) -> Result<Vec<u8>, DispatchResponse> {
    let raw = value
        .strip_prefix("0x")
        .ok_or_else(|| invalid(format!("{field} must be 0x-prefixed hex")))?;
    if raw.len() % 2 != 0 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(format!("{field} is invalid hex")));
    }
    let bytes = hex::decode(raw).map_err(|_| invalid(format!("{field} is invalid hex")))?;
    if bytes.len() > 128 * 1024 {
        return Err(invalid(format!("{field} is too large")));
    }
    Ok(bytes)
}

fn builder_type(input: &BuilderInput) -> Result<DynSolType, DispatchResponse> {
    let canonical = if let Some(suffix) = input.sol_type.strip_prefix("tuple") {
        let components = input
            .components
            .iter()
            .map(builder_type)
            .collect::<Result<Vec<_>, _>>()?;
        format!(
            "({}){suffix}",
            components
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        )
    } else {
        if !input.components.is_empty() {
            return Err(invalid(
                "Transaction Builder components are allowed only for tuple inputs",
            ));
        }
        input.sol_type.clone()
    };
    DynSolType::parse(&canonical).map_err(|e| {
        invalid(format!(
            "invalid Transaction Builder ABI type {canonical}: {e}"
        ))
    })
}

fn json_coercion(value: &Value, ty: &DynSolType) -> Option<String> {
    match ty {
        DynSolType::Tuple(types) => {
            let values = value.as_array()?;
            if values.len() != types.len() {
                return None;
            }
            Some(format!(
                "({})",
                values
                    .iter()
                    .zip(types)
                    .map(|(value, ty)| json_coercion(value, ty))
                    .collect::<Option<Vec<_>>>()?
                    .join(",")
            ))
        }
        DynSolType::Array(ty) | DynSolType::FixedArray(ty, _) => Some(format!(
            "[{}]",
            value
                .as_array()?
                .iter()
                .map(|value| json_coercion(value, ty))
                .collect::<Option<Vec<_>>>()?
                .join(",")
        )),
        DynSolType::Bool => match value {
            Value::Bool(value) => Some(value.to_string()),
            Value::Number(value) if value.as_u64() == Some(0) => Some("false".into()),
            Value::Number(value) if value.as_u64() == Some(1) => Some("true".into()),
            Value::String(value) if value.eq_ignore_ascii_case("true") || value == "1" => {
                Some("true".into())
            }
            Value::String(value) if value.eq_ignore_ascii_case("false") || value == "0" => {
                Some("false".into())
            }
            _ => None,
        },
        DynSolType::String => value
            .as_str()
            .filter(|value| !value.contains('"') && !value.contains('\\'))
            .map(|value| format!("\"{value}\"")),
        _ => match value {
            Value::String(value) => Some(value.clone()),
            Value::Number(value) => Some(value.to_string()),
            _ => None,
        },
    }
}

fn coerce_builder_value(ty: &DynSolType, raw: &str) -> Result<DynSolValue, String> {
    match ty.coerce_str(raw) {
        Ok(value) => Ok(value),
        Err(original) => {
            let value: Value = serde_json::from_str(raw).map_err(|_| original.to_string())?;
            let normalized = json_coercion(&value, ty).ok_or_else(|| original.to_string())?;
            ty.coerce_str(&normalized)
                .map_err(|error| error.to_string())
        }
    }
}

fn encode_builder_method(
    method: &BuilderMethod,
    fields: Option<&BTreeMap<String, String>>,
) -> Result<Vec<u8>, DispatchResponse> {
    if method.inputs.len() > 64 {
        return Err(invalid("Transaction Builder method has too many inputs"));
    }
    if method.name.is_empty()
        || matches!(method.name.as_str(), "receive" | "fallback")
        || !method
            .name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(invalid("Transaction Builder method name is invalid"));
    }
    let empty = BTreeMap::new();
    let fields = fields.unwrap_or(&empty);
    let mut used = BTreeSet::new();
    let mut types = Vec::with_capacity(method.inputs.len());
    let mut values = Vec::with_capacity(method.inputs.len());
    for (index, input) in method.inputs.iter().enumerate() {
        let key = if input.name.is_empty() {
            index.to_string()
        } else {
            input.name.clone()
        };
        let raw = fields
            .get(&key)
            .ok_or_else(|| invalid(format!("Transaction Builder input {key} is missing")))?;
        let ty = builder_type(input)?;
        let value = coerce_builder_value(&ty, raw).map_err(|e| {
            invalid(format!(
                "Transaction Builder input {key} does not match {ty}: {e}"
            ))
        })?;
        used.insert(key);
        types.push(ty);
        values.push(value);
    }
    if fields.keys().any(|key| !used.contains(key)) {
        return Err(invalid(
            "Transaction Builder contains an input value not declared by contractMethod",
        ));
    }
    let signature = format!(
        "{}({})",
        method.name,
        types
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    let mut data = keccak256(signature).as_slice()[..4].to_vec();
    data.extend_from_slice(&DynSolValue::Tuple(values).abi_encode_params());
    Ok(data)
}

/// The account number Bloom mounted this route under, as it is spelled in the
/// path. Bloom resolves `[index]` against its own wallet projection before the
/// Petal runs; this rejects the spellings that would otherwise reach a store
/// key or an address path by two different names.
fn validate_index(index: &str) -> Result<u32, DispatchResponse> {
    let canonical = !index.is_empty()
        && index.bytes().all(|byte| byte.is_ascii_digit())
        && (index == "0" || !index.starts_with('0'));
    canonical
        .then(|| index.parse::<u32>().ok())
        .flatten()
        .filter(|number| *number < (1_u32 << 31))
        .ok_or_else(|| invalid("index must be the wallet's account number as a canonical decimal"))
}

/// The EVM address of the account this route is mounted under. Bloom derives
/// the signing key from the same account, so reading any other one would check
/// ownership against an address that will not sign.
fn wallet_address(wallet: &str, index: u32) -> Result<String, DispatchResponse> {
    let bytes =
        petal::sdk::vfs_read(&wallet_address_path(wallet, index), 128).map_err(sdk_error)?;
    let value = std::str::from_utf8(&bytes)
        .map_err(|_| backend("wallet address is not UTF-8"))?
        .trim();
    normalized_address(value, "wallet address")
}

fn wallet_address_path(wallet: &str, index: u32) -> String {
    format!("wallets/{wallet}/{index}/address.evm")
}

fn binding_key(wallet: &str, safe_id: &str) -> String {
    format!("{BINDING_PREFIX}{wallet}/{safe_id}.json")
}
fn tx_key(wallet: &str, id: &str) -> String {
    format!("{TRANSACTION_PREFIX}{wallet}/{id}.json")
}
fn api_key_key(wallet: &str, safe_id: &str) -> String {
    // The SDK reads `creds/` keys from the secret namespace; any other prefix
    // reads state, so a key stored as a secret could never be read back.
    format!("{SERVICE_KEY_PREFIX}{wallet}/{safe_id}.txt")
}

const BINDING_PREFIX: &str = "state/safes/";
const TRANSACTION_PREFIX: &str = "state/transactions/";
const SERVICE_KEY_PREFIX: &str = "creds/services/";
const DEPLOYMENT_PREFIX: &str = "state/deployments/";
/// Listings project stored key names only, so this bounds the key bytes the
/// host returns rather than any record body.
const MAX_LIST_BYTES: usize = 256 * 1024;
const MAX_LISTED: usize = 1024;

/// The segment of a stored key at `index`, counting from just after `prefix`.
///
/// Every key this Petal writes is `<prefix><wallet>/<leaf>`, so index 0 is the
/// wallet and index 1 the record. Names alone are projected; no value is read,
/// which is what keeps the service-key listing free of the key itself.
fn key_segment<'a>(key: &'a str, prefix: &str, index: usize) -> Option<&'a str> {
    key.strip_prefix(prefix)?.split('/').nth(index)
}

/// `is_safe_segment` allows a `/`, which is a valid character inside a store
/// key but never inside a directory entry name, so a listing rejects it too.
fn listed(names: BTreeSet<String>) -> Vec<String> {
    names
        .into_iter()
        .filter(|name| petal::is_safe_segment(name) && !name.contains('/'))
        .take(MAX_LISTED)
        .collect()
}

/// Wallets holding at least one record under `prefix`.
pub fn list_wallets(prefix: &str) -> Result<Vec<String>, DispatchResponse> {
    let keys = petal::sdk::store_list(prefix, MAX_LIST_BYTES).map_err(sdk_error)?;
    Ok(listed(
        keys.iter()
            .filter_map(|key| key_segment(key, prefix, 0))
            .map(str::to_string)
            .collect(),
    ))
}

/// Record names one wallet holds under `prefix`, with `suffix` trimmed.
pub fn list_records(
    prefix: &str,
    wallet: &str,
    suffix: &str,
) -> Result<Vec<String>, DispatchResponse> {
    safe_segment(wallet, "wallet")?;
    let prefix = format!("{prefix}{wallet}/");
    let keys = petal::sdk::store_list(&prefix, MAX_LIST_BYTES).map_err(sdk_error)?;
    Ok(listed(
        keys.iter()
            .filter_map(|key| key_segment(key, &prefix, 0))
            .filter_map(|name| name.strip_suffix(suffix))
            .map(str::to_string)
            .collect(),
    ))
}

pub fn bound_wallets() -> Result<Vec<String>, DispatchResponse> {
    list_wallets(BINDING_PREFIX)
}
pub fn bound_safes(wallet: &str, index: &str) -> Result<Vec<String>, DispatchResponse> {
    validate_index(index)?;
    list_records(BINDING_PREFIX, wallet, ".json")
}
pub fn transaction_wallets() -> Result<Vec<String>, DispatchResponse> {
    list_wallets(TRANSACTION_PREFIX)
}
pub fn transaction_ids(wallet: &str, index: &str) -> Result<Vec<String>, DispatchResponse> {
    validate_index(index)?;
    list_records(TRANSACTION_PREFIX, wallet, ".json")
}
pub fn deployment_wallets() -> Result<Vec<String>, DispatchResponse> {
    list_wallets(DEPLOYMENT_PREFIX)
}
pub fn deployments(wallet: &str, index: &str) -> Result<Vec<String>, DispatchResponse> {
    validate_index(index)?;
    list_records(DEPLOYMENT_PREFIX, wallet, ".json")
}
pub fn service_key_wallets() -> Result<Vec<String>, DispatchResponse> {
    list_wallets(SERVICE_KEY_PREFIX)
}
/// Safes this wallet has configured a service key for. The key itself is never
/// read; only the name of the record it is stored under.
pub fn service_key_safes(wallet: &str, index: &str) -> Result<Vec<String>, DispatchResponse> {
    validate_index(index)?;
    list_records(SERVICE_KEY_PREFIX, wallet, ".txt")
}

fn load<T: for<'de> Deserialize<'de>>(key: &str, label: &str) -> Result<T, DispatchResponse> {
    let bytes = petal::sdk::store_get(key, MAX_BODY).map_err(|e| load_error(e, label))?;
    serde_json::from_slice(&bytes).map_err(|e| backend(format!("stored {label} is invalid: {e}")))
}
fn save<T: Serialize>(key: &str, value: &T) -> Result<(), DispatchResponse> {
    let bytes = serde_json::to_vec(value).map_err(|e| backend(e.to_string()))?;
    petal::sdk::store_put(key, &bytes, false).map_err(sdk_error)
}
fn save_new<T: Serialize>(key: &str, value: &T) -> Result<(), DispatchResponse> {
    let bytes = serde_json::to_vec(value).map_err(|e| backend(e.to_string()))?;
    petal::sdk::store_put_new(key, &bytes, false).map_err(sdk_error)
}

fn chain_result(chain: &str, method: &str, params: Value) -> Result<Value, DispatchResponse> {
    let raw = petal::sdk::chain_read(chain, method, &serde_json::to_string(&params).unwrap())
        .map_err(sdk_error)?;
    serde_json::from_str(&raw).map_err(|e| backend(format!("{method} returned invalid JSON: {e}")))
}

fn rpc_hex(chain: &str, method: &str, params: Value) -> Result<Vec<u8>, DispatchResponse> {
    let value = chain_result(chain, method, params)?;
    let value = value
        .as_str()
        .ok_or_else(|| backend(format!("{method} did not return hex")))?;
    hex_bytes(value, method)
}

fn call(chain: &str, to: &str, data: Vec<u8>) -> Result<Vec<u8>, DispatchResponse> {
    rpc_hex(
        chain,
        "eth_call",
        json!([{"to":to,"data":format!("0x{}",hex::encode(data))},"latest"]),
    )
}

/// `Safe.getStorageAt(offset, length)` measures `length` in 32-byte words, not
/// bytes, and allocates `length * 32` bytes of return data. One word is one
/// storage slot.
fn storage_word(chain: &str, safe: &str, slot: U256) -> Result<Vec<u8>, DispatchResponse> {
    let result = call(
        chain,
        safe,
        getStorageAtCall {
            offset: slot,
            length: U256::from(1),
        }
        .abi_encode(),
    )?;
    Ok(getStorageAtCall::abi_decode_returns(&result)
        .map_err(|e| backend(format!("decode Safe storage: {e}")))?
        .to_vec())
}

fn storage_address(
    chain: &str,
    safe: &str,
    slot: U256,
    label: &str,
) -> Result<Address, DispatchResponse> {
    let word = storage_word(chain, safe, slot)?;
    if word.len() != 32 {
        return Err(backend(format!(
            "Safe {label} storage word has wrong length"
        )));
    }
    Ok(Address::from_slice(&word[12..]))
}

/// Safe stores the guard and fallback handler at the unmodified
/// `keccak256` of their namespace strings. This is not the ERC-1967
/// `keccak256(...) - 1` convention.
fn guard_slot() -> U256 {
    U256::from_be_bytes(keccak256("guard_manager.guard.address").0)
}

fn fallback_slot() -> U256 {
    U256::from_be_bytes(keccak256("fallback_manager.handler.address").0)
}

fn inspect(chain: &str, safe: &str) -> Result<SafeSnapshot, DispatchResponse> {
    let safe = normalized_address(safe, "safe_address")?;
    let code = rpc_hex(chain, "eth_getCode", json!([safe, "latest"]))?;
    if code.is_empty() {
        return Err(invalid("Safe address has no code"));
    }
    // An EIP-7702 delegated EOA carries `0xef0100 || implementation`. Its key
    // holder can re-delegate at any time, so the recorded snapshot cannot bind
    // the account's behaviour the way a Safe proxy does.
    if code.starts_with(&[0xef, 0x01]) {
        return Err(denied(
            "EIP-7702 delegated accounts are not supported as Safes",
        ));
    }
    let chain_id_value = chain_result(chain, "eth_chainId", json!([]))?;
    let chain_hex = chain_id_value
        .as_str()
        .ok_or_else(|| backend("eth_chainId did not return hex"))?;
    let chain_id = u64::from_str_radix(chain_hex.trim_start_matches("0x"), 16)
        .map_err(|_| backend("invalid chain ID"))?;
    if chain_id == 0 {
        return Err(invalid("chain ID must be nonzero"));
    }
    let version_result = call(chain, &safe, VERSIONCall {}.abi_encode())?;
    let version = VERSIONCall::abi_decode_returns(&version_result)
        .map_err(|e| invalid(format!("address is not a supported Safe: {e}")))?;
    if libraries(&version).is_none() {
        return Err(invalid(format!("Safe version {version} is unsupported")));
    }
    let owners_result = call(chain, &safe, getOwnersCall {}.abi_encode())?;
    let owners = getOwnersCall::abi_decode_returns(&owners_result)
        .map_err(|e| backend(format!("decode owners: {e}")))?
        .into_iter()
        .map(|a| format!("{a:#x}"))
        .collect::<Vec<_>>();
    if owners.is_empty() || owners.len() > 64 {
        return Err(invalid("Safe owner count is unsupported"));
    }
    let threshold_result = call(chain, &safe, getThresholdCall {}.abi_encode())?;
    let threshold = getThresholdCall::abi_decode_returns(&threshold_result)
        .map_err(|e| backend(format!("decode threshold: {e}")))?;
    if threshold == U256::ZERO || threshold > U256::from(owners.len()) {
        return Err(invalid("Safe threshold is invalid"));
    }
    let nonce_result = call(chain, &safe, nonceCall {}.abi_encode())?;
    let nonce = nonceCall::abi_decode_returns(&nonce_result)
        .map_err(|e| backend(format!("decode nonce: {e}")))?;
    // `getGuard()` is `internal` on Safe 1.3.0/1.4.1 and has no selector on
    // the deployed contract; the guard is only reachable through storage.
    let guard = storage_address(chain, &safe, guard_slot(), "guard")?;
    let modules_result = call(
        chain,
        &safe,
        getModulesPaginatedCall {
            start: address(SENTINEL, "sentinel")?,
            pageSize: U256::from(64),
        }
        .abi_encode(),
    )?;
    let modules_return = getModulesPaginatedCall::abi_decode_returns(&modules_result)
        .map_err(|e| backend(format!("decode modules: {e}")))?;
    if modules_return.next != address(SENTINEL, "sentinel")? {
        return Err(invalid("Safe has more than 64 enabled modules"));
    }
    let modules = modules_return
        .array
        .into_iter()
        .map(|a| format!("{a:#x}"))
        .collect();
    let singleton = storage_address(chain, &safe, U256::ZERO, "singleton")?;
    let singleton_address = format!("{singleton:#x}");
    let singleton_code = rpc_hex(chain, "eth_getCode", json!([singleton_address, "latest"]))?;
    let singleton_code_hash = format!("{:#x}", keccak256(singleton_code));
    if !singleton_supported(&version, &singleton_address, &singleton_code_hash) {
        return Err(denied(
            "Safe singleton address or runtime code is not a supported official deployment",
        ));
    }
    let fallback_handler = storage_address(chain, &safe, fallback_slot(), "fallback handler")?;
    Ok(SafeSnapshot {
        chain_id: chain_id.to_string(),
        safe_address: safe,
        safe_version: version,
        singleton: singleton_address,
        singleton_code_hash,
        owners,
        threshold: threshold.to_string(),
        nonce: nonce.to_string(),
        guard: format!("{guard:#x}"),
        modules,
        fallback_handler: format!("{fallback_handler:#x}"),
    })
}

/// A queueing service base URL: an HTTPS origin, optionally followed by a
/// fixed path prefix such as Safe's hosted `/queue` or the legacy
/// `/tx-service/eth`. No userinfo, query, fragment or dot segments, so the
/// base cannot smuggle a request elsewhere; the host is still bounded by the
/// manifest's `net.allow`.
fn validate_service(value: Option<String>) -> Result<Option<String>, DispatchResponse> {
    value
        .map(|mut value| {
            while value.ends_with('/') {
                value.pop();
            }
            let rest = value.strip_prefix("https://").unwrap_or_default();
            let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
            let path_valid = path.is_empty()
                || path.split('/').count() <= 8
                    && path.split('/').all(|segment| {
                        !segment.is_empty()
                            && segment.bytes().any(|byte| byte.is_ascii_alphanumeric())
                            && segment.bytes().all(|byte| {
                                byte.is_ascii_lowercase()
                                    || byte.is_ascii_digit()
                                    || matches!(byte, b'-' | b'_')
                            })
                    });
            if authority.is_empty()
                || value.len() > 255
                || !path_valid
                || !authority.bytes().any(|byte| byte.is_ascii_alphanumeric())
                || !authority.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
                })
            {
                return Err(invalid(
                    "transaction_service must be an HTTPS origin with an optional path prefix",
                ));
            }
            Ok(value)
        })
        .transpose()
}

pub fn bind(wallet: &str, index: &str, safe_id: &str, body: &[u8]) -> DispatchResponse {
    if let Err(e) = safe_segment(wallet, "wallet").and_then(|_| safe_segment(safe_id, "safe id")) {
        return e;
    }
    let index = match validate_index(index) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if body.len() > 16 * 1024 {
        return invalid("binding request is too large");
    }
    if serde_json::from_slice::<Value>(body).ok() == Some(json!({"remove": true})) {
        return unbind(wallet, safe_id);
    }
    let request: BindingRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return invalid(format!("invalid binding JSON: {e}")),
    };
    // Chains are addressed by their configured Bloom name (`base`,
    // `ethereum`, `anvil`, ...); no prefix layer exists between the Petal and
    // the daemon's chain registry.
    if request.chain.is_empty()
        || request.chain.len() > 64
        || !petal::is_safe_segment(&request.chain)
    {
        return invalid("chain must be a configured Bloom chain name");
    }
    let transaction_service = match validate_service(request.transaction_service) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if request.mode == BindingMode::Delegate && transaction_service.is_none() {
        return invalid("delegate mode requires a queueing service");
    }
    let api = request.api;
    let owner = match wallet_address(wallet, index) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let safe = match inspect(&request.chain, &request.safe_address) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let binding = Binding {
        schema: "bloom.safe.binding.v1".into(),
        mode: request.mode,
        wallet: wallet.into(),
        owner,
        chain: request.chain,
        safe,
        transaction_service,
        api,
    };
    if let Err(e) = verify_authority(&binding, safe_id, &binding.safe) {
        return e;
    }
    match save(&binding_key(wallet, safe_id), &binding) {
        Ok(()) => DispatchResponse::Write,
        Err(e) => e,
    }
}

/// Forget a binding. Transactions drafted against it stay stored but can no
/// longer be signed or executed until the Safe is bound again under this id.
fn unbind(wallet: &str, safe_id: &str) -> DispatchResponse {
    match petal::sdk::store_del(&binding_key(wallet, safe_id)) {
        Ok(()) => DispatchResponse::Write,
        Err(e) => sdk_error(e),
    }
}

/// Forget a transaction and any signature held for it. This does not revoke
/// a signature that was already published or shared: only executing another
/// transaction at the same nonce does that.
pub fn discard(wallet: &str, index: &str, id: &str) -> DispatchResponse {
    if let Err(e) = validate_index(index) {
        return e;
    }
    if let Err(e) = safe_segment(wallet, "wallet").and_then(|_| safe_segment(id, "transaction id"))
    {
        return e;
    }
    let mut state: TransactionState = match load(&tx_key(wallet, id), "Safe transaction") {
        Ok(v) => v,
        Err(e) => return e,
    };
    // A staged outbox entry carries every signature and executes if it is
    // approved, whether or not this record still exists. Forgetting the
    // record would hide a transaction that can still happen.
    if state.outbox_id.is_some() {
        let current = reconcile_execution(&mut state).unwrap_or(false);
        if !current || !(state.phase == "executed" || attempt_ended(&state.phase)) {
            return denied(
                "an execution is staged in this account's outbox and can still happen; it can be discarded once it has executed, failed or been cancelled",
            );
        }
    }
    match petal::sdk::store_del(&tx_key(wallet, id)) {
        Ok(()) => DispatchResponse::Write,
        Err(e) => sdk_error(e),
    }
}

pub fn read_binding(wallet: &str, index: &str, safe_id: &str) -> DispatchResponse {
    if let Err(e) = validate_index(index) {
        return e;
    }
    if let Err(e) = safe_segment(wallet, "wallet").and_then(|_| safe_segment(safe_id, "safe id")) {
        return e;
    }
    let binding: Binding = match load(&binding_key(wallet, safe_id), "Safe binding") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let current = match inspect(&binding.chain, &binding.safe.safe_address) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // The binding stays readable when the transaction listing is not: the
    // projection then reports itself incomplete instead of failing the read.
    let projection = queue_and_history(wallet, safe_id).unwrap_or(QueueProjection {
        queue: Vec::new(),
        history: Vec::new(),
        complete: false,
        unreadable: Vec::new(),
    });
    // `null` when the listing failed: unknown, not absent.
    let service_key_configured = list_records(SERVICE_KEY_PREFIX, wallet, ".txt")
        .ok()
        .map(|safes| safes.iter().any(|v| v == safe_id));
    petal::read_json_value(&json!({
        "binding": binding,
        "current": current,
        "configuration_changed": configuration(&binding.safe) != configuration(&current),
        "service_key_configured": service_key_configured,
        "queue": projection.queue,
        "history": projection.history,
        "history_complete": projection.complete,
        "unreadable_transactions": projection.unreadable,
    }))
}

fn configuration(
    snapshot: &SafeSnapshot,
) -> (&str, &str, &str, &[String], &str, &str, &[String], &str) {
    (
        &snapshot.safe_version,
        &snapshot.singleton,
        &snapshot.singleton_code_hash,
        &snapshot.owners,
        &snapshot.threshold,
        &snapshot.guard,
        &snapshot.modules,
        &snapshot.fallback_handler,
    )
}

fn transaction_context_matches(
    binding: &Binding,
    state: &TransactionState,
    current: &SafeSnapshot,
) -> bool {
    state.wallet == binding.wallet
        && state.mode == binding.mode
        && state.snapshot.safe_address == binding.safe.safe_address
        && state.snapshot.safe_address == current.safe_address
        && state.snapshot.chain_id == binding.safe.chain_id
        && state.snapshot.chain_id == current.chain_id
        && configuration(&state.snapshot) == configuration(&binding.safe)
        && configuration(&state.snapshot) == configuration(current)
}

fn encode_batch(calls: &[Call], safe: &str) -> Result<Vec<u8>, DispatchResponse> {
    if calls.is_empty() || calls.len() > 32 {
        return Err(invalid("batch must contain 1 to 32 calls"));
    }
    let safe = address(safe, "Safe")?;
    let mut packed = Vec::new();
    for call in calls {
        let to = address(&call.to, "call.to")?;
        if to == safe || to == Address::ZERO {
            return Err(denied("Safe self-calls are not supported"));
        }
        let value = uint(&call.value, "call.value")?;
        let data = hex_bytes(&call.data, "call.data")?;
        packed.push(0);
        packed.extend_from_slice(to.as_slice());
        packed.extend_from_slice(&value.to_be_bytes::<32>());
        packed.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
        packed.extend_from_slice(&data);
    }
    Ok(multiSendCall {
        transactions: packed.into(),
    }
    .abi_encode())
}

/// The calls a Transaction Builder file describes, in order.
fn builder_calls(builder: &TransactionBuilderFile) -> Result<Vec<Call>, DispatchResponse> {
    builder
        .transactions
        .iter()
        .map(|transaction| {
            let data = match (&transaction.data, &transaction.contract_method) {
                // The method and its inputs are what a reader of the
                // file sees, so raw data may not say something else.
                (Some(data), Some(method)) => {
                    let encoded =
                        encode_builder_method(method, transaction.contract_inputs_values.as_ref())?;
                    if hex_bytes(data, "transaction.data")? != encoded {
                        return Err(denied(
                            "Transaction Builder data differs from its contractMethod and inputs",
                        ));
                    }
                    data.clone()
                }
                (Some(data), _) => data.clone(),
                (None, None) => empty_hex(),
                (None, Some(method)) => format!(
                    "0x{}",
                    hex::encode(encode_builder_method(
                        method,
                        transaction.contract_inputs_values.as_ref()
                    )?)
                ),
            };
            if transaction
                .contract_method
                .as_ref()
                .is_some_and(|method| !method.payable)
                && uint(&transaction.value, "transaction.value")? != U256::ZERO
            {
                return Err(invalid(
                    "Transaction Builder sends value to a nonpayable method",
                ));
            }
            Ok(Call {
                to: transaction.to.clone(),
                value: transaction.value.clone(),
                data,
            })
        })
        .collect::<Result<Vec<_>, _>>()
}

fn verified_library(
    chain: &str,
    candidates: &'static [Library],
) -> Result<(Library, String), DispatchResponse> {
    let chain_id = chain_result(chain, "eth_chainId", json!([]))?;
    let chain_id = chain_id
        .as_str()
        .ok_or_else(|| backend("eth_chainId did not return hex"))?;
    let chain_id = u64::from_str_radix(chain_id.trim_start_matches("0x"), 16)
        .map_err(|_| backend("eth_chainId did not return a supported chain ID"))?;
    require_verified_library_chain(chain_id)?;
    for library in candidates {
        let code = rpc_hex(chain, "eth_getCode", json!([library.address, "latest"]))?;
        let observed = format!("{:#x}", keccak256(code));
        if observed.eq_ignore_ascii_case(library.code_hash) {
            return Ok((*library, observed));
        }
    }
    Err(denied(
        "no supported canonical Safe library deployment has the expected runtime code",
    ))
}

fn require_verified_library_chain(chain_id: u64) -> Result<(), DispatchResponse> {
    if [1, 10, 100, 137, 8453, 42161].contains(&chain_id) {
        Ok(())
    } else {
        Err(denied("no verified Safe library deployment on this chain"))
    }
}

/// Calldata for one of the four Safe self-calls that change who may sign and
/// how many must, checked against the owners the Safe has now. Nothing else
/// about a Safe can be changed from here: modules, guards and the fallback
/// handler hand the Safe to other code.
fn owner_change(
    request: &TransactionRequest,
    safe: Address,
    current: &SafeSnapshot,
) -> Result<Option<Vec<u8>>, DispatchResponse> {
    let owners = current
        .owners
        .iter()
        .map(|v| address(v, "owner"))
        .collect::<Result<Vec<_>, _>>()?;
    let sentinel = address(SENTINEL, "sentinel")?;
    let position = |owner: Address| {
        owners
            .iter()
            .position(|v| *v == owner)
            .ok_or_else(|| denied(format!("{owner:#x} is not an owner of this Safe")))
    };
    // Safe keeps owners in a linked list and needs the entry before the one
    // being removed; `getOwners` returns them in list order.
    let previous = |index: usize| {
        if index == 0 {
            sentinel
        } else {
            owners[index - 1]
        }
    };
    let new_owner = |value: &str| {
        let owner = address(value, "owner")?;
        if owner == Address::ZERO || owner == sentinel || owner == safe {
            return Err(invalid("owner is not a usable address"));
        }
        if owners.contains(&owner) {
            return Err(denied(format!(
                "{owner:#x} is already an owner of this Safe"
            )));
        }
        Ok(owner)
    };
    let threshold = |value: &str, owner_count: usize| {
        let threshold = uint(value, "threshold")?;
        if threshold == U256::ZERO || threshold > U256::from(owner_count) {
            return Err(invalid(format!(
                "threshold must be between 1 and {owner_count}"
            )));
        }
        Ok(threshold)
    };
    Ok(Some(match request {
        TransactionRequest::AddOwner {
            owner,
            threshold: value,
        } => {
            if owners.len() >= 64 {
                return Err(denied("this Safe already has 64 owners"));
            }
            addOwnerWithThresholdCall {
                owner: new_owner(owner)?,
                threshold: threshold(value, owners.len() + 1)?,
            }
            .abi_encode()
        }
        TransactionRequest::RemoveOwner {
            owner,
            threshold: value,
        } => {
            let index = position(address(owner, "owner")?)?;
            if owners.len() == 1 {
                return Err(denied("a Safe cannot lose its last owner"));
            }
            removeOwnerCall {
                prevOwner: previous(index),
                owner: owners[index],
                threshold: threshold(value, owners.len() - 1)?,
            }
            .abi_encode()
        }
        TransactionRequest::SwapOwner {
            old_owner,
            new_owner: replacement,
        } => {
            let index = position(address(old_owner, "old_owner")?)?;
            swapOwnerCall {
                prevOwner: previous(index),
                oldOwner: owners[index],
                newOwner: new_owner(replacement)?,
            }
            .abi_encode()
        }
        TransactionRequest::ChangeThreshold { threshold: value } => changeThresholdCall {
            threshold: threshold(value, owners.len())?,
        }
        .abi_encode(),
        _ => return Ok(None),
    }))
}

/// How far past the Safe's current nonce a transaction may be drafted.
const MAX_QUEUE_AHEAD: u64 = 64;

/// The Safe nonce a draft is for: the current one unless the draft names a
/// later one to queue behind transactions that have not executed yet.
fn draft_nonce(current: &str, requested: Option<&str>) -> Result<String, DispatchResponse> {
    let Some(requested) = requested else {
        return Ok(current.into());
    };
    let current = uint(current, "current nonce")?;
    let nonce = uint(requested, "nonce")?;
    if nonce < current {
        return Err(denied(format!(
            "nonce {nonce} is already spent; the Safe is at nonce {current}"
        )));
    }
    if nonce - current > U256::from(MAX_QUEUE_AHEAD) {
        return Err(denied(format!(
            "nonce may be at most {MAX_QUEUE_AHEAD} past the Safe's current nonce {current}"
        )));
    }
    Ok(nonce.to_string())
}

fn build_tx(
    binding: &Binding,
    safe_id: &str,
    request: &TransactionRequest,
    nonce: Option<&str>,
) -> Result<(SafeTx, Option<String>, SafeSnapshot), DispatchResponse> {
    let current = inspect(&binding.chain, &binding.safe.safe_address)?;
    verify_authority(binding, safe_id, &current)?;
    if binding.safe.chain_id != current.chain_id
        || configuration(&binding.safe) != configuration(&current)
    {
        return Err(denied(
            "Safe configuration changed; bind it again before drafting",
        ));
    }
    let safe = address(&binding.safe.safe_address, "Safe")?;
    let (to, value, data, operation, library_hash) = match request {
        TransactionRequest::Call(call) => {
            let to = address(&call.to, "call.to")?;
            if to == safe {
                return Err(denied("Safe self-calls are not supported"));
            }
            (
                to,
                uint(&call.value, "call.value")?,
                hex_bytes(&call.data, "call.data")?,
                0,
                None,
            )
        }
        TransactionRequest::NativeTransfer { to, value } => {
            let to = address(to, "to")?;
            if to == safe {
                return Err(denied("Safe self-calls are not supported"));
            }
            (to, uint(value, "value")?, vec![], 0, None)
        }
        TransactionRequest::Erc20Transfer { token, to, amount } => {
            let token = address(token, "token")?;
            if token == safe {
                return Err(denied("Safe self-calls are not supported"));
            }
            let data = transferCall {
                to: address(to, "to")?,
                value: uint(amount, "amount")?,
            }
            .abi_encode();
            (token, U256::ZERO, data, 0, None)
        }
        TransactionRequest::Batch { calls } => {
            let (library, library_hash) = verified_library(
                &binding.chain,
                libraries(&binding.safe.safe_version).unwrap().0,
            )?;
            (
                address(library.address, "MultiSendCallOnly")?,
                U256::ZERO,
                encode_batch(calls, &binding.safe.safe_address)?,
                1,
                Some(library_hash),
            )
        }
        TransactionRequest::TransactionBuilder { builder } => {
            if builder.chain_id != binding.safe.chain_id {
                return Err(denied(
                    "Transaction Builder chainId does not match this Safe",
                ));
            }
            if let Some(meta) = &builder.meta
                && let Some(created_from_safe) =
                    meta.get("createdFromSafeAddress").and_then(Value::as_str)
                && !created_from_safe.eq_ignore_ascii_case(&binding.safe.safe_address)
            {
                return Err(denied(
                    "Transaction Builder Safe address does not match this Safe",
                ));
            }
            let calls = builder_calls(builder)?;
            if calls.len() == 1 {
                let call = &calls[0];
                let to = address(&call.to, "transaction.to")?;
                if to == safe {
                    return Err(denied("Safe self-calls are not supported"));
                }
                (
                    to,
                    uint(&call.value, "transaction.value")?,
                    hex_bytes(&call.data, "transaction.data")?,
                    0,
                    None,
                )
            } else {
                let (library, library_hash) = verified_library(
                    &binding.chain,
                    libraries(&binding.safe.safe_version).unwrap().0,
                )?;
                (
                    address(library.address, "MultiSendCallOnly")?,
                    U256::ZERO,
                    encode_batch(&calls, &binding.safe.safe_address)?,
                    1,
                    Some(library_hash),
                )
            }
        }
        TransactionRequest::Create { value, initcode } => {
            let (library, library_hash) = verified_library(
                &binding.chain,
                libraries(&binding.safe.safe_version).unwrap().1,
            )?;
            let data = performCreateCall {
                value: uint(value, "value")?,
                deploymentData: hex_bytes(initcode, "initcode")?.into(),
            }
            .abi_encode();
            (
                address(library.address, "CreateCall")?,
                U256::ZERO,
                data,
                1,
                Some(library_hash),
            )
        }
        TransactionRequest::Create2 {
            value,
            initcode,
            salt,
        } => {
            let (library, library_hash) = verified_library(
                &binding.chain,
                libraries(&binding.safe.safe_version).unwrap().1,
            )?;
            let salt = hex_bytes(salt, "salt")?;
            if salt.len() != 32 {
                return Err(invalid("salt must be 32 bytes"));
            }
            let data = performCreate2Call {
                value: uint(value, "value")?,
                deploymentData: hex_bytes(initcode, "initcode")?.into(),
                salt: B256::from_slice(&salt),
            }
            .abi_encode();
            (
                address(library.address, "CreateCall")?,
                U256::ZERO,
                data,
                1,
                Some(library_hash),
            )
        }
        TransactionRequest::Rejection => (safe, U256::ZERO, vec![], 0, None),
        TransactionRequest::AddOwner { .. }
        | TransactionRequest::RemoveOwner { .. }
        | TransactionRequest::SwapOwner { .. }
        | TransactionRequest::ChangeThreshold { .. } => (
            safe,
            U256::ZERO,
            owner_change(request, safe, &current)?.unwrap_or_default(),
            0,
            None,
        ),
    };
    let tx = SafeTx {
        to: format!("{to:#x}"),
        value: value.to_string(),
        data: format!("0x{}", hex::encode(data)),
        operation,
        safe_tx_gas: "0".into(),
        base_gas: "0".into(),
        gas_price: "0".into(),
        gas_token: ZERO.into(),
        refund_receiver: ZERO.into(),
        nonce: draft_nonce(&current.nonce, nonce)?,
    };
    Ok((tx, library_hash, current))
}

fn word_address(address: Address) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address.as_slice());
    word
}

pub fn signing_preimage(
    chain_id: &str,
    safe_address: &str,
    tx: &SafeTx,
) -> Result<Vec<u8>, DispatchResponse> {
    let mut domain = Vec::new();
    domain.extend_from_slice(keccak256(DOMAIN_TYPE).as_slice());
    domain.extend_from_slice(&uint(chain_id, "chain_id")?.to_be_bytes::<32>());
    domain.extend_from_slice(&word_address(address(safe_address, "safe_address")?));
    let mut body = Vec::new();
    body.extend_from_slice(keccak256(SAFE_TX_TYPE).as_slice());
    body.extend_from_slice(&word_address(address(&tx.to, "safe_tx.to")?));
    body.extend_from_slice(&uint(&tx.value, "safe_tx.value")?.to_be_bytes::<32>());
    body.extend_from_slice(keccak256(hex_bytes(&tx.data, "safe_tx.data")?).as_slice());
    body.extend_from_slice(&U256::from(tx.operation).to_be_bytes::<32>());
    for (value, field) in [
        (&tx.safe_tx_gas, "safe_tx_gas"),
        (&tx.base_gas, "base_gas"),
        (&tx.gas_price, "gas_price"),
    ] {
        body.extend_from_slice(&uint(value, field)?.to_be_bytes::<32>());
    }
    body.extend_from_slice(&word_address(address(&tx.gas_token, "gas_token")?));
    body.extend_from_slice(&word_address(address(
        &tx.refund_receiver,
        "refund_receiver",
    )?));
    body.extend_from_slice(&uint(&tx.nonce, "nonce")?.to_be_bytes::<32>());
    let mut preimage = vec![0x19, 0x01];
    preimage.extend_from_slice(keccak256(domain).as_slice());
    preimage.extend_from_slice(keccak256(body).as_slice());
    Ok(preimage)
}

pub fn create_transaction(
    wallet: &str,
    index: &str,
    safe_id: &str,
    id: &str,
    nonce: Option<&str>,
    body: &[u8],
) -> DispatchResponse {
    if let Err(e) = safe_segment(wallet, "wallet")
        .and_then(|_| safe_segment(safe_id, "safe id"))
        .and_then(|_| safe_segment(id, "transaction id"))
        .and_then(|_| validate_index(index).map(|_| ()))
    {
        return e;
    }
    if body.len() > MAX_BODY {
        return invalid("transaction request is too large");
    }
    let request: TransactionRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return invalid(format!("invalid transaction JSON: {e}")),
    };
    let binding: Binding = match load(&binding_key(wallet, safe_id), "Safe binding") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (safe_tx, library_code_hash, snapshot) = match build_tx(&binding, safe_id, &request, nonce)
    {
        Ok(v) => v,
        Err(e) => return e,
    };
    let preimage =
        match signing_preimage(&binding.safe.chain_id, &binding.safe.safe_address, &safe_tx) {
            Ok(v) => v,
            Err(e) => return e,
        };
    let state = TransactionState {
        schema: "bloom.safe.transaction.v1".into(),
        mode: binding.mode,
        delegate_signature: None,
        wallet: wallet.into(),
        safe_id: safe_id.into(),
        id: id.into(),
        request,
        snapshot,
        safe_tx,
        safe_tx_hash: format!("{:#x}", keccak256(preimage)),
        phase: "draft".into(),
        owner_signature: None,
        approval_action_id: None,
        service_status: None,
        outbox_id: None,
        execution_tx_hash: None,
        execution_status: None,
        library_code_hash,
        execution_chain: None,
    };
    match save_new(&tx_key(wallet, id), &state) {
        Ok(()) => DispatchResponse::Write,
        Err(e) => e,
    }
}

fn envelope(binding: &Binding, state: &TransactionState) -> ReviewEnvelope {
    ReviewEnvelope {
        schema: "bloom.safe.review.v1".into(),
        chain_id: binding.safe.chain_id.clone(),
        safe_address: binding.safe.safe_address.clone(),
        safe_version: binding.safe.safe_version.clone(),
        singleton: binding.safe.singleton.clone(),
        singleton_code_hash: binding.safe.singleton_code_hash.clone(),
        owner: binding.owner.clone(),
        owners: binding.safe.owners.clone(),
        threshold: binding.safe.threshold.clone(),
        guard: binding.safe.guard.clone(),
        modules: binding.safe.modules.clone(),
        fallback_handler: binding.safe.fallback_handler.clone(),
        safe_tx: state.safe_tx.clone(),
        library_code_hash: state.library_code_hash.clone(),
    }
}

fn route_id(ctx: &petal::Ctx) -> Result<&str, DispatchResponse> {
    ctx.params
        .iter()
        .find_map(|(k, v)| (k == "bloom.route_id").then_some(v.as_str()))
        .ok_or_else(|| backend("trusted route id is unavailable"))
}

fn claim(ctx: &petal::Ctx, preimage: &[u8], hash: B256) -> Result<Vec<u8>, DispatchResponse> {
    let route = route_id(ctx)?;
    let payload_digest = petal::payload_batch_digest(&[petal::PayloadSignItem {
        preimage: preimage.to_vec(),
        claimed_hash: hash.0,
    }])
    .map_err(sdk_error)?;
    let nonce = Sha256::digest(
        [
            ctx.package_hash.as_bytes(),
            route.as_bytes(),
            b"safe.transaction.confirm",
            hash.as_slice(),
        ]
        .concat(),
    );
    serde_jcs::to_vec(&json!({
        "package_hash":ctx.package_hash, "route":route, "operation_class":"safe.transaction.confirm",
        "crypto_suite":"secp256k1-keccak256-recoverable", "payload_digest":hex::encode(payload_digest),
        "ordered_hashes":[hex::encode(hash)], "declared_debits":[], "declared_destinations":[],
        "declared_fee":{"kind":"none"}, "nonce":hex::encode(&nonce[..16]), "claim_assurance":{"kind":"machine_asserted"}
    })).map_err(|e| backend(e.to_string()))
}

/// `checkNSignatures` recovers `v > 30` signatures against the `eth_sign`
/// prefixed digest with `v - 4`, so a Safe UI co-signer using `eth_sign`
/// produces a signature that only verifies against this preimage.
fn eth_sign_digest(hash: B256) -> B256 {
    let mut prefixed = Vec::with_capacity(28 + 32);
    prefixed.extend_from_slice(b"\x19Ethereum Signed Message:\n32");
    prefixed.extend_from_slice(hash.as_slice());
    keccak256(prefixed)
}

fn signature_address(value: &[u8], hash: B256) -> Result<Address, DispatchResponse> {
    if value.len() != 65 {
        return Err(invalid("Safe owner signature must be 65 bytes"));
    }
    let mut normalized = value.to_vec();
    let digest = if normalized[64] > 30 {
        normalized[64] -= 4;
        eth_sign_digest(hash)
    } else {
        hash
    };
    if normalized[64] >= 27 {
        normalized[64] -= 27;
    }
    if normalized[64] > 1 {
        return Err(invalid("Safe owner signature has invalid recovery id"));
    }
    Signature::from_raw(&normalized)
        .map_err(|e| invalid(format!("invalid owner signature: {e}")))?
        .recover_address_from_prehash(&digest)
        .map_err(|e| invalid(format!("cannot recover owner signature: {e}")))
}

fn normalize_signature(mut value: Vec<u8>) -> Result<String, DispatchResponse> {
    if value.len() != 65 {
        return Err(backend("Bloom returned a non-65-byte Safe signature"));
    }
    if value[64] < 27 {
        value[64] += 27;
    }
    if !matches!(value[64], 27 | 28) {
        return Err(backend("Bloom returned an invalid Safe recovery id"));
    }
    Ok(format!("0x{}", hex::encode(value)))
}

pub fn confirm(ctx: &petal::Ctx, wallet: &str, index: &str, id: &str) -> DispatchResponse {
    authorize(ctx, wallet, index, id, BindingMode::Owner)
}

pub fn propose(ctx: &petal::Ctx, wallet: &str, index: &str, id: &str) -> DispatchResponse {
    authorize(ctx, wallet, index, id, BindingMode::Delegate)
}

fn require_mode(
    binding: &Binding,
    state: &TransactionState,
    mode: BindingMode,
) -> Result<(), DispatchResponse> {
    if binding.mode != mode || state.mode != mode {
        return Err(denied(match mode {
            BindingMode::Owner => {
                "delegate-only transactions cannot confirm or execute; use propose.json"
            }
            BindingMode::Delegate => {
                "propose.json requires a delegate binding and draft; owners use confirm.json"
            }
        }));
    }
    Ok(())
}

fn held_signature(state: &TransactionState) -> Option<&String> {
    match state.mode {
        BindingMode::Owner => state.owner_signature.as_ref(),
        BindingMode::Delegate => state.delegate_signature.as_ref(),
    }
}

fn authorize(
    ctx: &petal::Ctx,
    wallet: &str,
    index: &str,
    id: &str,
    mode: BindingMode,
) -> DispatchResponse {
    if let Err(e) = safe_segment(wallet, "wallet")
        .and_then(|_| safe_segment(id, "transaction id"))
        .and_then(|_| validate_index(index).map(|_| ()))
    {
        return e;
    }
    let mut state: TransactionState = match load(&tx_key(wallet, id), "Safe transaction") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let binding: Binding = match load(&binding_key(wallet, &state.safe_id), "Safe binding") {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Err(e) = require_mode(&binding, &state, mode) {
        return e;
    }
    let current = match inspect(&binding.chain, &binding.safe.safe_address) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // A nonce at or past the current one can still execute, so it can be
    // signed; a spent one cannot.
    if !transaction_context_matches(&binding, &state, &current)
        || uint(&current.nonce, "current nonce").ok() > uint(&state.safe_tx.nonce, "nonce").ok()
    {
        return denied("Safe configuration or nonce changed; create a new transaction");
    }
    if let Err(e) = verify_authority(&binding, &state.safe_id, &current) {
        return e;
    }
    let preimage = match signing_preimage(
        &binding.safe.chain_id,
        &binding.safe.safe_address,
        &state.safe_tx,
    ) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let hash = keccak256(&preimage);
    if format!("{hash:#x}") != state.safe_tx_hash {
        return backend("stored Safe transaction hash is inconsistent");
    }
    if held_signature(&state).is_some() {
        // Once an execution is staged its phase belongs to the outbox.
        if binding.transaction_service.is_some()
            && state.service_status.is_none()
            && state.outbox_id.is_none()
        {
            match publish(&binding, &state) {
                Ok(status) => {
                    state.service_status = Some(status);
                    state.phase = "proposed".into();
                    return match save(&tx_key(wallet, id), &state) {
                        Ok(()) => DispatchResponse::Write,
                        Err(e) => e,
                    };
                }
                Err(e) => return e,
            }
        }
        return DispatchResponse::Write;
    }
    let action = match serde_jcs::to_vec(&envelope(&binding, &state)) {
        Ok(v) => v,
        Err(e) => return backend(e.to_string()),
    };
    let claim = match claim(ctx, &preimage, hash) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match petal::sdk::sign_payload(&PayloadSignRequest {
        wallet: wallet.into(),
        preimage,
        claimed_hash: hash.0,
        signature_algorithm: "secp256k1-keccak256-recoverable".into(),
        operation_class: "safe.transaction.confirm".into(),
        petal_use_claim_jcs: claim,
        claim_assurance_evidence: None,
        approval_hint: state.approval_action_id.clone(),
        action: Some(action),
        advisory: None,
        selector: SignSelector::Exact,
        key_ref_jcs: None,
    }) {
        Ok(SignOutcome::ApprovalPending { action_id, .. }) => {
            state.phase = "approval_required".into();
            state.approval_action_id = Some(action_id);
            if let Err(e) = save(&tx_key(wallet, id), &state) {
                return e;
            }
            DispatchResponse::Write
        }
        Ok(SignOutcome::Signature(bytes)) => {
            if signature_address(&bytes, hash).map(|a| format!("{a:#x}"))
                != Ok(binding.owner.clone())
            {
                return backend("Bloom signature does not recover the bound Safe signer");
            }
            let signature = match normalize_signature(bytes) {
                Ok(v) => v,
                Err(e) => return e,
            };
            match mode {
                BindingMode::Owner => state.owner_signature = Some(signature),
                BindingMode::Delegate => state.delegate_signature = Some(signature),
            }
            state.approval_action_id = None;
            state.phase = match mode {
                BindingMode::Owner => "signed",
                BindingMode::Delegate => "proposal_signed",
            }
            .into();
            if let Err(e) = save(&tx_key(wallet, id), &state) {
                return e;
            }
            if binding.transaction_service.is_some() {
                match publish(&binding, &state) {
                    Ok(status) => {
                        state.service_status = Some(status);
                        state.phase = "proposed".into();
                    }
                    Err(e) => return e,
                }
            }
            match save(&tx_key(wallet, id), &state) {
                Ok(()) => DispatchResponse::Write,
                Err(e) => e,
            }
        }
        Err(e) => sdk_error(e),
    }
}

fn api_key(binding: &Binding, safe_id: &str) -> Option<String> {
    petal::sdk::store_get(&api_key_key(&binding.wallet, safe_id), 8192)
        .ok()
        .and_then(|v| String::from_utf8(v).ok())
}

fn service(
    binding: &Binding,
    safe_id: &str,
    method: &str,
    path: &str,
    body: Vec<u8>,
) -> Result<(u16, Value), DispatchResponse> {
    let origin = binding
        .transaction_service
        .as_deref()
        .ok_or_else(|| invalid("this Safe has no queueing service"))?;
    let mut headers = vec![("content-type".into(), "application/json".into())];
    let key = api_key(binding, safe_id);
    if let Some(key) = &key {
        headers.push(("authorization".into(), format!("Bearer {}", key.trim())));
    }
    let response = petal::sdk::http_fetch(
        &HttpRequest {
            method: method.into(),
            url: format!("{origin}{path}"),
            headers,
            body,
        },
        MAX_BODY,
    )
    .map_err(sdk_error)?;
    // A service may echo the request; its credential must not reach a message.
    let body = match &key {
        Some(key) if !key.trim().is_empty() => String::from_utf8_lossy(&response.body)
            .replace(key.trim(), "[redacted]")
            .into_bytes(),
        _ => response.body,
    };
    let value = service_body(response.status, &body)?;
    Ok((response.status, value))
}

/// A created proposal comes back as `201` with no body, and a refusal may
/// not be JSON at all; only a successful body has to parse.
fn service_body(status: u16, body: &[u8]) -> Result<Value, DispatchResponse> {
    if body.is_empty() {
        return Ok(Value::Null);
    }
    match serde_json::from_slice(body) {
        Ok(value) => Ok(value),
        Err(_) if !(200..300).contains(&status) => {
            Ok(Value::String(String::from_utf8_lossy(body).into_owned()))
        }
        Err(e) => Err(backend(format!(
            "queueing service returned invalid JSON: {e}"
        ))),
    }
}

fn role_constraints(binding: &Binding, current: &SafeSnapshot) -> Result<(), DispatchResponse> {
    let is_owner = current.owners.iter().any(|owner| owner == &binding.owner);
    match binding.mode {
        BindingMode::Owner if !is_owner => {
            Err(denied("this Bloom account is not a current Safe owner"))
        }
        BindingMode::Delegate if is_owner => Err(denied(
            "delegate mode requires a non-owner account; this account is a current Safe owner",
        )),
        _ => Ok(()),
    }
}

/// Grants are service authority only. The delegator must still own the Safe
/// on chain; labels, service owner lists and pagination URLs convey no trust.
///
/// The Queue Service answers for every chain at one base URL, so a grant now
/// carries the chain it was made for: `chainId` is `null` for an all-chain
/// delegation and otherwise names one chain. A grant that names another chain
/// is not authority here, and a grant that names no chain at all is refused
/// the same way a grant missing its `safe` scope is, rather than being read as
/// unscoped. The legacy Transaction Service is reached per chain through its
/// own base URL and sends no `chainId`.
fn delegate_grant_matches(
    value: &Value,
    delegate: &str,
    current: &SafeSnapshot,
    now_ms: u64,
    api: ServiceApi,
) -> bool {
    let same_address = |value: Option<&Value>, expected: &str| {
        value.and_then(Value::as_str).is_some_and(|value| {
            address(value, "grant address").is_ok_and(|value| {
                address(expected, "address").is_ok_and(|expected| value == expected)
            })
        })
    };
    let chain_scope = match (api, value.get("chainId")) {
        (ServiceApi::TransactionService, None) => true,
        (_, Some(Value::Null)) => true,
        (_, Some(Value::String(chain))) => chain == &current.chain_id,
        (_, Some(Value::Number(chain))) => chain.to_string() == current.chain_id,
        _ => false,
    };
    chain_scope
        && same_address(value.get("delegate"), delegate)
        && current
            .owners
            .iter()
            .any(|owner| same_address(value.get("delegator"), owner))
        && (value.get("safe") == Some(&Value::Null)
            || same_address(value.get("safe"), &current.safe_address))
        && match value.get("expiryDate") {
            None | Some(Value::Null) => true,
            Some(Value::String(expiry)) => {
                time::OffsetDateTime::parse(expiry, &time::format_description::well_known::Rfc3339)
                    .is_ok_and(|expiry| {
                        expiry.unix_timestamp_nanos() / 1_000_000 > i128::from(now_ms)
                    })
            }
            _ => false,
        }
}

fn verify_delegate_with(
    binding: &Binding,
    current: &SafeSnapshot,
    now_ms: u64,
    mut get: impl FnMut(&str) -> Result<(u16, Value), DispatchResponse>,
) -> Result<(), DispatchResponse> {
    let delegate = address(&binding.owner, "delegate")?.to_checksum(None);
    // No `chainId` filter: a chain-scoped query would be answered without the
    // all-chain grants that also authorize this Safe, and the filter is not a
    // trust boundary anyway -- every returned grant is matched against this
    // Safe, its current owners and this chain below.
    let path = match binding.api {
        ServiceApi::Queue => format!("/api/v1/delegates?delegate={delegate}&limit=100"),
        ServiceApi::TransactionService => {
            format!("/api/v2/delegates/?delegate={delegate}&limit=100")
        }
    };
    let (status, value) = get(&path)?;
    if status != 200 {
        return Err(service_failure("delegate lookup", status, &value));
    }
    if value.get("next") != Some(&Value::Null) {
        return Err(denied("delegate lookup must fit in one page of 100 grants"));
    }
    let results = value
        .get("results")
        .and_then(Value::as_array)
        .filter(|results| results.len() <= 100)
        .ok_or_else(|| backend("queueing service returned invalid delegates"))?;
    if results
        .iter()
        .any(|grant| delegate_grant_matches(grant, &binding.owner, current, now_ms, binding.api))
    {
        Ok(())
    } else {
        Err(denied(
            "this account has no current owner delegation for this Safe",
        ))
    }
}

fn verify_authority(
    binding: &Binding,
    safe_id: &str,
    current: &SafeSnapshot,
) -> Result<(), DispatchResponse> {
    role_constraints(binding, current)?;
    if binding.mode == BindingMode::Delegate {
        let now_ms = petal::sdk::try_now_ms().map_err(sdk_error)?;
        verify_delegate_with(binding, current, now_ms, |path| {
            service(binding, safe_id, "GET", path, vec![])
        })?;
    }
    Ok(())
}

/// Name the service's own reason, bounded and printable: it is untrusted
/// text, but without it a refused proposal cannot be diagnosed.
/// A refusal may echo what was sent. Addresses (40 hex digits) and hashes
/// (64) name what went wrong; anything longer, such as a 65-byte owner
/// signature, stays out of messages and logs.
fn redact_long_hex(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() > 64 {
            out.push_str("[redacted]");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

fn service_failure(action: &str, status: u16, value: &Value) -> DispatchResponse {
    let text = match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        value => value.to_string(),
    };
    let reason: String = redact_long_hex(&text)
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(240)
        .collect();
    if reason.is_empty() {
        backend(format!(
            "queueing service {action} failed with status {status}"
        ))
    } else {
        backend(format!(
            "queueing service {action} failed with status {status}: {reason}"
        ))
    }
}

fn service_tx_matches(value: &Value, state: &TransactionState, api: ServiceApi) -> bool {
    let field = |name: &str| value.get(name).and_then(|v| v.as_str());
    let number = |name: &str, expected: &str| {
        value.get(name).is_some_and(|v| {
            v.as_str() == Some(expected)
                || v.as_u64()
                    .is_some_and(|number| number.to_string() == expected)
        })
    };
    // The Queue Service answers `null` for an address it holds as zero, where
    // the Transaction Service echoed the zero address itself. A `null` is
    // therefore the zero address and nothing else: it never stands in for the
    // address this Petal expects.
    let same_address = |name: &str, expected: &str| match value.get(name) {
        Some(Value::Null) => expected.eq_ignore_ascii_case(ZERO),
        Some(Value::String(held)) => held.eq_ignore_ascii_case(expected),
        _ => false,
    };
    // `data` is the calldata the Safe will run, and the field a record is
    // least able to be vague about. A missing or non-string `data` proves
    // nothing about what the service stored, so it is refused rather than read
    // as empty calldata. Both services answer `null` where they hold no
    // calldata, so a `null` is empty calldata and nothing else: it never
    // stands in for the calldata this Petal signed.
    let data_matches = match value.get("data") {
        Some(Value::Null) => state.safe_tx.data.eq_ignore_ascii_case("0x"),
        Some(Value::String(held)) => held.eq_ignore_ascii_case(&state.safe_tx.data),
        _ => false,
    };
    // One service now answers for every chain, so the chain is part of the
    // record and is required with it. `safeTxHash` already commits to the
    // chain through the EIP-712 domain, and this refuses a mismatch outright
    // rather than resting on that.
    let chain_matches = match api {
        ServiceApi::Queue => number("chainId", &state.snapshot.chain_id),
        ServiceApi::TransactionService => value
            .get("chainId")
            .is_none_or(|_| number("chainId", &state.snapshot.chain_id)),
    };
    chain_matches
        && same_address("safe", &state.snapshot.safe_address)
        && same_address("to", &state.safe_tx.to)
        && number("value", &state.safe_tx.value)
        && data_matches
        && number("operation", &state.safe_tx.operation.to_string())
        && number("safeTxGas", &state.safe_tx.safe_tx_gas)
        && number("baseGas", &state.safe_tx.base_gas)
        && number("gasPrice", &state.safe_tx.gas_price)
        && same_address("gasToken", &state.safe_tx.gas_token)
        && same_address("refundReceiver", &state.safe_tx.refund_receiver)
        && number("nonce", &state.safe_tx.nonce)
        && field("safeTxHash").is_some_and(|v| v.eq_ignore_ascii_case(&state.safe_tx_hash))
}

/// Where one Safe transaction is read by its hash.
fn transaction_path(api: ServiceApi, hash: &str) -> String {
    match api {
        ServiceApi::Queue => format!("/api/v1/multisig-transactions/{hash}"),
        ServiceApi::TransactionService => format!("/api/v1/multisig-transactions/{hash}/"),
    }
}

/// Where an owner signature is added to a transaction the service already
/// holds, and the body that carries it. The Queue Service takes a list of up
/// to 50; this Petal holds exactly one signature per transaction and sends
/// only that one.
fn confirmation(api: ServiceApi, hash: &str, signature: &str) -> (String, Value) {
    match api {
        ServiceApi::Queue => (
            format!("/api/v1/multisig-transactions/{hash}/signatures"),
            json!({"signatures":[signature]}),
        ),
        ServiceApi::TransactionService => (
            format!("/api/v1/multisig-transactions/{hash}/confirmations/"),
            json!({"signature":signature}),
        ),
    }
}

/// The hosted Transaction Service refuses any address that is not EIP-55
/// checksummed, in the path and in the body alike. The Queue Service accepts
/// any case, so one checksummed form satisfies both.
///
/// The two proposals differ in more than their path. The Queue Service takes
/// `chainId` and `safe` in the body rather than the chain in the base URL and
/// the Safe in the path, takes a `signatures` list where the Transaction
/// Service took a single `signature`, splits `origin` into `originName` and
/// `originUrl`, and drops `sender` and `contractTransactionHash`: it derives
/// the proposer from the first signature and computes `safeTxHash` itself.
/// Unknown body fields are dropped silently there, so sending the retired
/// `contractTransactionHash` would look like a hash pin while pinning nothing.
/// `publish_with` reads the proposal back under the locally computed hash
/// instead.
fn proposal(
    binding: &Binding,
    state: &TransactionState,
) -> Result<(String, Value), DispatchResponse> {
    let checksum = |value: &str, field: &str| Ok(address(value, field)?.to_checksum(None));
    let safe = checksum(&binding.safe.safe_address, "safe")?;
    // Never offer an unsigned proposal: the signature is what authenticates
    // this one as an owner confirmation or a delegate proposal.
    let signature = held_signature(state)
        .ok_or_else(|| backend("no held signature for this Safe transaction"))?;
    let to = checksum(&state.safe_tx.to, "to")?;
    let gas_token = checksum(&state.safe_tx.gas_token, "gasToken")?;
    let refund_receiver = checksum(&state.safe_tx.refund_receiver, "refundReceiver")?;
    Ok(match binding.api {
        ServiceApi::Queue => (
            "/api/v1/multisig-transactions".into(),
            json!({
                "chainId":binding.safe.chain_id,"safe":safe,"to":to,"value":state.safe_tx.value,
                "data":state.safe_tx.data,"operation":state.safe_tx.operation,"gasToken":gas_token,
                "safeTxGas":state.safe_tx.safe_tx_gas,"baseGas":state.safe_tx.base_gas,
                "gasPrice":state.safe_tx.gas_price,"refundReceiver":refund_receiver,
                "nonce":state.safe_tx.nonce,"signatures":[signature],
                "originName":"Bloom Safe Petal"
            }),
        ),
        ServiceApi::TransactionService => (
            format!("/api/v1/safes/{safe}/multisig-transactions/"),
            json!({
                "safe":safe,"to":to,"value":state.safe_tx.value,"data":state.safe_tx.data,
                "operation":state.safe_tx.operation,"gasToken":gas_token,
                "safeTxGas":state.safe_tx.safe_tx_gas,"baseGas":state.safe_tx.base_gas,
                "gasPrice":state.safe_tx.gas_price,"refundReceiver":refund_receiver,
                "nonce":state.safe_tx.nonce,"contractTransactionHash":state.safe_tx_hash,
                "sender":checksum(&binding.owner, "sender")?,
                "signature":signature,"origin":"Bloom Safe Petal"
            }),
        ),
    })
}

fn publish(binding: &Binding, state: &TransactionState) -> Result<String, DispatchResponse> {
    publish_with(binding, state, |method, path, body| {
        service(binding, &state.safe_id, method, path, body)
    })
}

fn publish_with(
    binding: &Binding,
    state: &TransactionState,
    mut fetch: impl FnMut(&str, &str, Vec<u8>) -> Result<(u16, Value), DispatchResponse>,
) -> Result<String, DispatchResponse> {
    let api = binding.api;
    let lookup = transaction_path(api, &state.safe_tx_hash);
    let (status, value) = fetch("GET", &lookup, vec![])?;
    if status == 200 {
        if let Some(outcome) = held_outcome(binding, state, &value, &mut fetch)? {
            return Ok(outcome);
        }
    } else if status != 404 {
        return Err(service_failure("lookup", status, &value));
    }
    let (path, body) = proposal(binding, state)?;
    let (status, value) = fetch("POST", &path, serde_json::to_vec(&body).unwrap())?;
    // The Queue Service answers 409 for a hash it already holds: a proposal
    // that landed between the lookup and this write, or this one after a lost
    // response. Either way what it holds must still be exactly this
    // transaction, it must be a proposal owners can see, and in owner mode it
    // still needs this confirmation.
    if status == 409 {
        let (status, held) = fetch("GET", &lookup, vec![])?;
        if status != 200 {
            return Err(service_failure("proposal", status, &held));
        }
        return held_outcome(binding, state, &held, &mut fetch)?
            .ok_or_else(|| denied(UNPUBLISHED_PROPOSAL));
    }
    if !(200..300).contains(&status) {
        return Err(service_failure("proposal", status, &value));
    }
    // The Transaction Service was sent `contractTransactionHash`, so it
    // refuses fields that do not hash to it and a non-null echo can be checked
    // where it stands. That is one more refusal and never a substitute for the
    // read-back: the echo says nothing about whether the service kept the
    // proposal as one owners can see, nor whether it kept the owner signature
    // the creation carried, and an empty body says nothing at all.
    if api == ServiceApi::TransactionService
        && !value.is_null()
        && !service_tx_matches(&value, state, api)
    {
        return Err(denied(
            "queueing service returned different Safe transaction fields after proposal",
        ));
    }
    // Nothing in the write proves what the service stored: the Queue Service
    // computes `safeTxHash` itself and answers a creation with the new
    // confirmations rather than the transaction, and the Transaction Service
    // may answer an accepted creation with nothing. Reading the record back
    // under the hash this Petal computed does prove it: that hash commits to
    // the chain, the Safe and every signed field, and the fields are checked
    // again against it.
    let (status, held) = fetch("GET", &lookup, vec![])?;
    if status != 200 {
        return Err(service_failure("proposal read-back", status, &held));
    }
    if !service_tx_matches(&held, state, api) {
        return Err(denied(
            "queueing service returned different Safe transaction fields after proposal",
        ));
    }
    match state.mode {
        // In owner mode the proposal carried this account's owner signature as
        // the creation's authentication, so success here claims the service
        // holds that confirmation. Matching fields do not show it: either
        // service keeps the signatures separately from the signed fields, so a
        // record reads the same with none of them -- including a creation that
        // stored the transaction and silently dropped the signature, which the
        // Transaction Service's hash pin does nothing to prevent. Only a
        // signature in the record that recovers to this account proves it.
        BindingMode::Owner if !record_holds_owner_confirmation(binding, state, &held)? => {
            Err(denied(UNSTORED_CONFIRMATION))
        }
        // A delegate contributes no confirmation, so what is checked instead is
        // that the service holds the proposal where owners are shown it.
        BindingMode::Delegate if !proposal_is_published(&held, api) => {
            Err(denied(UNPUBLISHED_PROPOSAL))
        }
        _ => Ok("proposed".into()),
    }
}

const UNPUBLISHED_PROPOSAL: &str = "queueing service holds this Safe transaction as an untrusted proposal that owners are not shown";

const UNSTORED_CONFIRMATION: &str =
    "queueing service does not hold this account's owner confirmation of this Safe transaction";

/// What a record the service already holds means for this draft, or `None` if
/// it is not an outcome and the proposal should be sent.
fn held_outcome(
    binding: &Binding,
    state: &TransactionState,
    held: &Value,
    fetch: &mut impl FnMut(&str, &str, Vec<u8>) -> Result<(u16, Value), DispatchResponse>,
) -> Result<Option<String>, DispatchResponse> {
    if !service_tx_matches(held, state, binding.api) {
        return Err(denied(
            "queueing service returned different Safe transaction fields",
        ));
    }
    // The delegate's signature only authenticates creation, so an existing
    // exact proposal is the outcome itself rather than something to confirm,
    // including recovery after a lost POST response. It is never sent to the
    // owner confirmations endpoint. It is only success once the service holds
    // it as a proposal owners are shown; where it does not, `None` sends the
    // delegate proposal, which is what can publish such a record, instead of
    // reporting a proposal nobody will see as published.
    if state.mode == BindingMode::Delegate {
        return Ok(proposal_is_published(held, binding.api).then(|| "proposed".to_owned()));
    }
    confirm_held(binding, state, fetch).map(Some)
}

/// Whether a record the service holds is a proposal owners are shown.
///
/// The Queue Service derives a proposal's proposer from a signature it
/// requires with the creation, so every record it holds was authenticated when
/// it was made.
///
/// The Transaction Service also stores proposals it did not authenticate,
/// marked `trusted: false` and left out of the listings owners read; anyone who
/// can reach the service can leave one under any hash, including this one.
/// Such a record is not this account's proposal and is not published, so only
/// an explicit `trusted: true` counts here. Absent, `false`, a string, or
/// anything else is not proof.
fn proposal_is_published(held: &Value, api: ServiceApi) -> bool {
    match api {
        ServiceApi::Queue => true,
        ServiceApi::TransactionService => held.get("trusted") == Some(&Value::Bool(true)),
    }
}

/// Add this account's owner confirmation to a transaction the service already
/// holds. The caller has checked that it is exactly the one drafted here.
fn confirm_held(
    binding: &Binding,
    state: &TransactionState,
    fetch: &mut impl FnMut(&str, &str, Vec<u8>) -> Result<(u16, Value), DispatchResponse>,
) -> Result<String, DispatchResponse> {
    let api = binding.api;
    let signature = state
        .owner_signature
        .as_deref()
        .ok_or_else(|| backend("no held owner signature for this Safe transaction"))?;
    let (path, body) = confirmation(api, &state.safe_tx_hash, signature);
    let (status, value) = fetch("POST", &path, serde_json::to_vec(&body).unwrap())?;
    // A 2xx says the write was accepted, not that the confirmation was kept:
    // the Queue Service answers a confirmation with the signatures it now
    // holds rather than the transaction, and an empty body says nothing at
    // all. 409 is its answer for an owner it already holds a signature from,
    // which is also what a retry gets after a lost response. Either status is
    // therefore ambiguous on its own, and both are resolved the same way --
    // by reading the record back under the locally computed hash, which proves
    // it is this transaction, and recovering a signature it holds to this
    // account. A read-back that cannot be had, or that holds no such
    // signature, is a failure rather than a confirmation reported on a status.
    if !(200..300).contains(&status) && status != 409 {
        return Err(service_failure("confirmation", status, &value));
    }
    if holds_owner_confirmation(binding, state, fetch)? {
        return Ok("confirmed".into());
    }
    Err(denied(UNSTORED_CONFIRMATION))
}

/// Whether the service holds a signature for this transaction that recovers to
/// this Bloom account as a current Safe owner. The record is read back under
/// the hash computed here, and a read-back that is not available is an error.
fn holds_owner_confirmation(
    binding: &Binding,
    state: &TransactionState,
    fetch: &mut impl FnMut(&str, &str, Vec<u8>) -> Result<(u16, Value), DispatchResponse>,
) -> Result<bool, DispatchResponse> {
    let lookup = transaction_path(binding.api, &state.safe_tx_hash);
    let (status, value) = fetch("GET", &lookup, vec![])?;
    if status != 200 {
        return Err(service_failure("confirmation read-back", status, &value));
    }
    record_holds_owner_confirmation(binding, state, &value)
}

/// Whether a record the service returned for this exact transaction holds a
/// signature that recovers to this Bloom account. A record whose signed fields
/// differ, or that carries no confirmations at all, is refused by
/// `service_confirmations` rather than read as holding none.
fn record_holds_owner_confirmation(
    binding: &Binding,
    state: &TransactionState,
    value: &Value,
) -> Result<bool, DispatchResponse> {
    let hash = keccak256(signing_preimage(
        &binding.safe.chain_id,
        &binding.safe.safe_address,
        &state.safe_tx,
    )?);
    let owner = address(&binding.owner, "owner")?;
    Ok(service_confirmations(value, state, binding.api)?
        .iter()
        .any(|signature| {
            parse_signature(signature)
                .and_then(|bytes| signature_address(&bytes, hash))
                .is_ok_and(|recovered| recovered == owner)
        }))
}

/// Signatures the service holds for this exact transaction. A record whose
/// fields differ is refused outright rather than skipped.
fn service_confirmations(
    value: &Value,
    state: &TransactionState,
    api: ServiceApi,
) -> Result<Vec<String>, DispatchResponse> {
    if !service_tx_matches(value, state, api) {
        return Err(denied(
            "queueing service returned different Safe transaction fields",
        ));
    }
    let confirmations = value
        .get("confirmations")
        .and_then(Value::as_array)
        .ok_or_else(|| backend("queueing service omitted confirmations"))?;
    if confirmations.len() > 64 {
        return Err(denied("queueing service returned too many confirmations"));
    }
    confirmations
        .iter()
        .map(|confirmation| {
            confirmation
                .get("signature")
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| {
                    denied("queueing service returned a confirmation without a signature")
                })
        })
        .collect()
}

fn parse_signature(value: &str) -> Result<Vec<u8>, DispatchResponse> {
    hex_bytes(value, "signature")
}

/// `approved` reports whether an owner has approved this hash on chain with
/// `approveHash`. It is asked only while the recoverable signatures fall short
/// of the threshold, and is how an owner that is itself a contract takes part.
fn ordered_signatures(
    binding: &Binding,
    state: &TransactionState,
    additional: &[String],
    approved: &dyn Fn(Address, B256) -> Result<bool, DispatchResponse>,
) -> Result<Vec<u8>, DispatchResponse> {
    let hash = keccak256(signing_preimage(
        &binding.safe.chain_id,
        &binding.safe.safe_address,
        &state.safe_tx,
    )?);
    let owners = binding
        .safe
        .owners
        .iter()
        .map(|v| address(v, "owner"))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut signatures = BTreeMap::new();
    let mut record = |owner: Address, mut bytes: Vec<u8>| {
        if bytes[64] < 27 {
            bytes[64] += 27;
        }
        signatures.entry(owner).or_insert(bytes);
    };
    // Bloom's own signature is authoritative and must be well formed.
    if let Some(value) = state.owner_signature.as_ref() {
        let bytes = parse_signature(value)?;
        let owner = signature_address(&bytes, hash)?;
        if !owners.contains(&owner) {
            return Err(denied("signature does not belong to a current Safe owner"));
        }
        record(owner, bytes);
    }
    // Transaction Service confirmations are third-party data and include
    // signature types this Petal does not take from a third party: contract
    // signatures (v=0) carry a dynamic tail whose offsets would have to be
    // rewritten on sort, and an approved-hash entry (v=1) proves nothing by
    // itself. Both are skipped; on-chain approvals are read from the Safe
    // below instead.
    for value in additional {
        let Ok(bytes) = parse_signature(value) else {
            continue;
        };
        let Ok(owner) = signature_address(&bytes, hash) else {
            continue;
        };
        if !owners.contains(&owner) {
            continue;
        }
        record(owner, bytes);
    }
    let threshold: usize = binding
        .safe
        .threshold
        .parse()
        .map_err(|_| backend("invalid stored threshold"))?;
    for owner in &owners {
        if signatures.len() >= threshold {
            break;
        }
        if !signatures.contains_key(owner) && approved(*owner, hash)? {
            // `{r: owner, s: 0, v: 1}` is how Safe encodes an approved hash.
            let mut bytes = vec![0u8; 65];
            bytes[12..32].copy_from_slice(owner.as_slice());
            bytes[64] = 1;
            signatures.insert(*owner, bytes);
        }
    }
    if signatures.len() < threshold {
        return Err(denied(format!(
            "Safe threshold requires {threshold} owner signatures or on-chain approvals; {} found",
            signatures.len()
        )));
    }
    Ok(signatures.into_values().take(threshold).flatten().collect())
}

pub fn execute(wallet: &str, index: &str, id: &str, body: &[u8]) -> DispatchResponse {
    if let Err(e) = safe_segment(wallet, "wallet")
        .and_then(|_| safe_segment(id, "transaction id"))
        .and_then(|_| validate_index(index).map(|_| ()))
    {
        return e;
    }
    if body.len() > MAX_BODY {
        return invalid("execution request is too large");
    }
    let mut request: ExecuteRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return invalid(format!("invalid execution JSON: {e}")),
    };
    let mut state: TransactionState = match load(&tx_key(wallet, id), "Safe transaction") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let binding: Binding = match load(&binding_key(wallet, &state.safe_id), "Safe binding") {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Err(e) = require_mode(&binding, &state, BindingMode::Owner) {
        return e;
    }
    // A staged attempt is final unless it ended without executing: a
    // reverted, failed or cancelled outer transaction did not execute the Safe
    // transaction, and the nonce check below refuses a new attempt once
    // anything else has spent the nonce.
    let _ = reconcile_execution(&mut state);
    if state.outbox_id.is_some() && !attempt_ended(&state.phase) {
        return DispatchResponse::Write;
    }
    let current = match inspect(&binding.chain, &binding.safe.safe_address) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !transaction_context_matches(&binding, &state, &current) {
        return denied("Safe configuration changed before execution");
    }
    if current.nonce != state.safe_tx.nonce {
        return denied(format!(
            "the Safe is at nonce {}; this transaction is for nonce {} and can execute only then",
            current.nonce, state.safe_tx.nonce
        ));
    }
    let preimage = match signing_preimage(
        &binding.safe.chain_id,
        &binding.safe.safe_address,
        &state.safe_tx,
    ) {
        Ok(value) => value,
        Err(e) => return e,
    };
    if format!("{:#x}", keccak256(preimage)) != state.safe_tx_hash {
        return backend("stored Safe transaction hash is inconsistent");
    }
    // The service only supplies co-owner signatures. When it is unreachable
    // or does not hold this transaction, the signatures already in hand may
    // still meet the threshold; its failure is reported only if they do not.
    let mut service_unavailable = None;
    if binding.transaction_service.is_some() {
        let path = transaction_path(binding.api, &state.safe_tx_hash);
        match service(&binding, &state.safe_id, "GET", &path, vec![]) {
            Ok((200, value)) => match service_confirmations(&value, &state, binding.api) {
                Ok(confirmations) => request.signatures.extend(confirmations),
                Err(e) => return e,
            },
            Ok((status, value)) => {
                service_unavailable = Some(service_failure("lookup", status, &value));
            }
            Err(e) => service_unavailable = Some(e),
        }
    }
    let approved = |owner: Address, hash: B256| {
        let result = call(
            &binding.chain,
            &binding.safe.safe_address,
            approvedHashesCall { owner, hash }.abi_encode(),
        )?;
        approvedHashesCall::abi_decode_returns(&result)
            .map(|value| value != U256::ZERO)
            .map_err(|e| backend(format!("decode approved hash: {e}")))
    };
    let signatures = match ordered_signatures(&binding, &state, &request.signatures, &approved) {
        Ok(v) => v,
        Err(e) => return service_unavailable.unwrap_or(e),
    };
    let data = execTransactionCall {
        to: match address(&state.safe_tx.to, "to") {
            Ok(v) => v,
            Err(e) => return e,
        },
        value: match uint(&state.safe_tx.value, "value") {
            Ok(v) => v,
            Err(e) => return e,
        },
        data: match hex_bytes(&state.safe_tx.data, "data") {
            Ok(v) => v.into(),
            Err(e) => return e,
        },
        operation: state.safe_tx.operation,
        safeTxGas: U256::ZERO,
        baseGas: U256::ZERO,
        gasPrice: U256::ZERO,
        gasToken: Address::ZERO,
        refundReceiver: Address::ZERO,
        signatures: signatures.into(),
    }
    .abi_encode();
    let staged = match petal::sdk::tx_stage(&petal::EvmTransaction {
        wallet: wallet.into(),
        chain: binding.chain.clone(),
        to: binding.safe.safe_address.clone(),
        value_wei: "0".into(),
        data_hex: format!("0x{}", hex::encode(data)),
        nonce: request.nonce,
        max_fee_per_gas: request.max_fee_per_gas,
        max_priority_fee_per_gas: request.max_priority_fee_per_gas,
    }) {
        Ok(v) => v,
        Err(e) => return sdk_error(e),
    };
    state.outbox_id = Some(staged.outbox_id);
    state.phase = "execution_staged".into();
    state.execution_status = Some("staged".into());
    state.execution_tx_hash = None;
    state.execution_chain = Some(binding.chain.clone());
    match save(&tx_key(wallet, id), &state) {
        Ok(()) => DispatchResponse::Write,
        Err(e) => e,
    }
}

/// Bloom's EVM outbox reports `pending`, `sent`, `success`, `reverted`,
/// `failed`, or `cancelled`; a receipt's outcome is `success` or `reverted`.
/// `success` is the only state that proves the Safe transaction executed.
/// Bloom cancels only an entry it never broadcast, so a cancelled attempt can
/// no longer reach the chain.
fn execution_phase(outbox_state: &str) -> Option<&'static str> {
    match outbox_state {
        "success" => Some("executed"),
        "reverted" | "failed" => Some("execution_failed"),
        "cancelled" => Some("execution_cancelled"),
        _ => None,
    }
}

/// An attempt that ended without executing the Safe transaction. A new one
/// may be staged; the Safe nonce keeps any two attempts from both executing.
fn attempt_ended(phase: &str) -> bool {
    matches!(phase, "execution_failed" | "execution_cancelled")
}

/// Bring a staged execution up to date with Bloom's outbox. `Ok(false)` means
/// the outbox could not be read, so the stored state may be behind.
fn reconcile_execution(state: &mut TransactionState) -> Result<bool, DispatchResponse> {
    let Some(outbox) = state.outbox_id.clone() else {
        return Ok(true);
    };
    let chain = match state.execution_chain.clone() {
        Some(chain) => chain,
        None => load::<Binding>(&binding_key(&state.wallet, &state.safe_id), "Safe binding")?.chain,
    };
    let Ok(inspection) = petal::sdk::tx_inspect(&state.wallet, &chain, &outbox) else {
        return Ok(false);
    };
    state.execution_status = Some(inspection.state.clone());
    state.execution_tx_hash = inspection.tx_hash;
    if let Some(phase) = execution_phase(&inspection.state) {
        state.phase = phase.into();
    } else if state.phase == "proposed" || state.phase == "signed" {
        state.phase = "execution_staged".into();
    }
    let _ = save(&tx_key(&state.wallet, &state.id), state);
    Ok(true)
}

pub fn read_transaction(wallet: &str, index: &str, id: &str) -> DispatchResponse {
    if let Err(e) = validate_index(index) {
        return e;
    }
    if let Err(e) = safe_segment(wallet, "wallet").and_then(|_| safe_segment(id, "transaction id"))
    {
        return e;
    }
    let mut state: TransactionState = match load(&tx_key(wallet, id), "Safe transaction") {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Err(e) = reconcile_execution(&mut state) {
        return e;
    }
    let current_nonce = load::<Binding>(&binding_key(wallet, &state.safe_id), "Safe binding")
        .ok()
        .and_then(|binding| inspect(&binding.chain, &binding.safe.safe_address).ok())
        .map(|snapshot| snapshot.nonce);
    // While our own execution is in flight the nonce advancing is the expected
    // outcome, not a conflict; only an ended or never-staged execution makes
    // an advanced nonce mean someone else spent it.
    let execution_in_flight =
        state.outbox_id.is_some() && state.phase != "executed" && !attempt_ended(&state.phase);
    let nonce_conflict = current_nonce.as_deref().is_some_and(|current| {
        uint(current, "current nonce").ok() > uint(&state.safe_tx.nonce, "transaction nonce").ok()
            && state.phase != "executed"
            && !execution_in_flight
    });
    if nonce_conflict {
        state.phase = "nonce_conflict".into();
        let _ = save(&tx_key(wallet, id), &state);
    }
    petal::read_json_value(&transaction_view(&state, current_nonce, nonce_conflict))
}

/// Public projection: neither kind of held signature belongs on a route read.
fn transaction_view(
    state: &TransactionState,
    current_nonce: Option<String>,
    nonce_conflict: bool,
) -> Value {
    json!({
        "schema":state.schema,"wallet":state.wallet,"safe_id":state.safe_id,"id":state.id,"request":state.request,
        "safe_tx":state.safe_tx,"safe_tx_hash":state.safe_tx_hash,"phase":state.phase,"mode":state.mode,
        "approval_action_id":state.approval_action_id,"service_status":state.service_status,"outbox_id":state.outbox_id,
        "execution_tx_hash":state.execution_tx_hash,"execution_status":state.execution_status,
        "current_safe_nonce":current_nonce,"nonce_conflict":nonce_conflict
    })
}

/// One line of a per-Safe queue or history projection.
#[derive(Clone, Debug, Serialize)]
struct QueueEntry {
    id: String,
    nonce: String,
    phase: String,
    safe_tx_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_tx_hash: Option<String>,
}

/// Transactions this wallet holds for one bound Safe, split into those still
/// competing for a nonce and those that reached a terminal outcome.
///
/// Both lists are ordered by Safe nonce and then transaction id so a caller
/// can see which drafts collide on the same nonce. Only one of them can ever
/// execute; the Safe contract, not this projection, decides which.
///
/// It is not complete when the wallet holds more transactions than a listing
/// returns, or when a stored record cannot be read; `unreadable` names the
/// records that were skipped so neither case passes for full history.
fn queue_and_history(wallet: &str, safe_id: &str) -> Result<QueueProjection, DispatchResponse> {
    let mut pending = Vec::new();
    let mut history = Vec::new();
    let mut unreadable = Vec::new();
    let ids = list_records(TRANSACTION_PREFIX, wallet, ".json")?;
    let truncated = ids.len() >= MAX_LISTED;
    for id in ids {
        let Ok(state) = load::<TransactionState>(&tx_key(wallet, &id), "Safe transaction") else {
            unreadable.push(id);
            continue;
        };
        if state.safe_id != safe_id {
            continue;
        }
        let entry = QueueEntry {
            id,
            nonce: state.safe_tx.nonce.clone(),
            phase: state.phase.clone(),
            safe_tx_hash: state.safe_tx_hash.clone(),
            execution_tx_hash: state.execution_tx_hash.clone(),
        };
        match state.phase.as_str() {
            "executed" | "execution_failed" | "execution_cancelled" | "nonce_conflict" => {
                history.push(entry)
            }
            _ => pending.push(entry),
        }
    }
    let order = |entry: &QueueEntry| {
        (
            uint(&entry.nonce, "nonce").ok().unwrap_or(U256::MAX),
            entry.id.clone(),
        )
    };
    pending.sort_by_key(order);
    history.sort_by_key(order);
    Ok(QueueProjection {
        complete: !truncated && unreadable.is_empty(),
        queue: pending,
        history,
        unreadable,
    })
}

/// The queue and history for one Safe, and whether they are the whole of it.
struct QueueProjection {
    queue: Vec<QueueEntry>,
    history: Vec<QueueEntry>,
    complete: bool,
    unreadable: Vec<String>,
}

/// A Markdown reading aid for one drafted Safe transaction.
///
/// Deterministic and store-only: it never reads the chain, so it renders the
/// configuration recorded when the transaction was drafted rather than a live
/// observation, and says so. `status.json` is the live view. Reading it starts
/// no ceremony and signs nothing; Broker's own review, not this file, is what
/// authorizes a signature.
const REBIND: &str = "Once this executes the Safe no longer matches its binding. Bind it again before drafting anything else; transactions already queued against the old owners must be drafted again.\n";

fn plan_markdown(binding: &Binding, state: &TransactionState) -> String {
    let safe = &state.snapshot;
    let mut out = String::new();
    out.push_str(&format!("# Safe transaction {}\n\n", state.id));
    out.push_str(&format!(
        "Drafted by Bloom wallet `{}` for Safe `{}` (`{}`) on chain `{}` (id {}).\n\n",
        state.wallet, state.safe_id, safe.safe_address, binding.chain, safe.chain_id
    ));

    out.push_str("## Action\n\n");
    out.push_str(&match &state.request {
        TransactionRequest::NativeTransfer { to, value } => {
            format!("Send {value} wei of the chain's native asset to `{to}`.\n")
        }
        TransactionRequest::Erc20Transfer { token, to, amount } => format!(
            "Call `transfer` on token `{token}`, moving {amount} of its smallest unit to `{to}`.\nThe Petal does not read token metadata, so this is the raw on-chain amount, not a decimal-adjusted one.\n"
        ),
        TransactionRequest::Call(call) => format!(
            "Call `{}` with {} wei attached and {} bytes of calldata.\n",
            call.to,
            call.value,
            call.data.len().saturating_sub(2) / 2
        ),
        TransactionRequest::Batch { calls } => format!(
            "Run {} calls in one `MultiSendCallOnly` delegatecall:\n\n{}",
            calls.len(),
            calls
                .iter()
                .map(|call| format!(
                    "- `{}`, {} wei, {} bytes of calldata\n",
                    call.to,
                    call.value,
                    call.data.len().saturating_sub(2) / 2
                ))
                .collect::<String>()
        ),
        TransactionRequest::TransactionBuilder { builder } => format!(
            "Run a Safe Transaction Builder file of {} transactions for chain id {}.\n",
            builder.transactions.len(),
            builder.chain_id
        ),
        TransactionRequest::Create { value, .. } => {
            format!("Deploy a contract through `CreateCall` with {value} wei of endowment.\n")
        }
        TransactionRequest::Create2 { value, salt, .. } => format!(
            "Deploy a contract through `CreateCall` at a CREATE2 address with salt `{salt}` and {value} wei of endowment.\n"
        ),
        TransactionRequest::Rejection => {
            "Consume this Safe nonce without doing anything, so that no other transaction at this nonce can execute.\n".into()
        }
        TransactionRequest::AddOwner { owner, threshold } => format!(
            "Add `{owner}` as an owner of this Safe and set the threshold to {threshold}.\n{REBIND}"
        ),
        TransactionRequest::RemoveOwner { owner, threshold } => format!(
            "Remove `{owner}` from this Safe's owners and set the threshold to {threshold}.\n{REBIND}"
        ),
        TransactionRequest::SwapOwner {
            old_owner,
            new_owner,
        } => format!(
            "Replace owner `{old_owner}` with `{new_owner}`. The threshold does not change.\n{REBIND}"
        ),
        TransactionRequest::ChangeThreshold { threshold } => {
            format!("Set this Safe's threshold to {threshold}.\n{REBIND}")
        }
    });

    out.push_str("\n## Exact transaction\n\n");
    for (field, value) in [
        ("Safe transaction hash", state.safe_tx_hash.as_str()),
        ("Safe nonce", state.safe_tx.nonce.as_str()),
        ("To", state.safe_tx.to.as_str()),
        ("Value (wei)", state.safe_tx.value.as_str()),
    ] {
        out.push_str(&format!("- {field}: `{value}`\n"));
    }
    out.push_str(&format!(
        "- Operation: {}\n",
        match state.safe_tx.operation {
            0 => "0 (call)",
            _ => "1 (delegatecall to a verified Safe library)",
        }
    ));
    out.push_str(&format!(
        "- Calldata: {} bytes\n",
        state.safe_tx.data.len().saturating_sub(2) / 2
    ));
    out.push_str(
        "- Gas reimbursement: disabled (`safeTxGas`, `baseGas`, `gasPrice` zero, no gas token, no refund receiver)\n",
    );
    if let Some(hash) = &state.library_code_hash {
        out.push_str(&format!("- Verified library runtime code hash: `{hash}`\n"));
    }

    out.push_str("\n## Authorization\n\n");
    let threshold = safe.threshold.parse::<usize>().unwrap_or(usize::MAX);
    let held = usize::from(state.mode == BindingMode::Owner && state.owner_signature.is_some());
    if state.mode == BindingMode::Delegate {
        out.push_str(&format!(
            "- Mode: delegate-only proposer (`{}`)\n- Proposal authentication signed: {}\n- A delegate signature authenticates service publication and contributes zero owner signatures. Owner confirmation and execution are disabled for this draft.\n",
            binding.owner, state.delegate_signature.is_some()
        ));
    }
    out.push_str(&format!(
        "- Threshold: {} of {} owners\n- Signatures Bloom holds: {held}\n",
        safe.threshold,
        safe.owners.len()
    ));
    if held >= threshold {
        out.push_str("- Quorum is met by the signatures Bloom holds.\n");
    } else {
        let missing = threshold.saturating_sub(held);
        let eligible: Vec<&String> = safe
            .owners
            .iter()
            .filter(|owner| *owner != &binding.owner || held == 0)
            .collect();
        let every = missing >= eligible.len();
        out.push_str(&if every {
            format!("- Still needs {missing} more signature(s), from each of these owners:\n")
        } else {
            format!(
                "- Still needs {missing} more signature(s), from any {missing} of these owners:\n"
            )
        });
        for owner in &eligible {
            let mine = if *owner == &binding.owner {
                " (this Bloom wallet)"
            } else {
                ""
            };
            out.push_str(&format!("  - `{owner}`{mine}\n"));
        }
        out.push_str(if every {
            "  Every listed owner must sign: the threshold equals the owners still missing.\n"
        } else {
            "  No single owner is required: any subset that reaches the threshold executes.\n"
        });
    }

    out.push_str("\n## Next step\n\n");
    out.push_str(match state.phase.as_str() {
        "draft" if state.mode == BindingMode::Delegate => "Write `propose.json` to request proposal authentication. Broker independently reviews the exact Safe transaction before Bloom signs. This does not approve the transaction as an owner.\n",
        "approval_required" if state.mode == BindingMode::Delegate => "Complete the proposal authentication approval ceremony, then write `propose.json` again.\n",
        "proposal_signed" if state.mode == BindingMode::Delegate => "Write `propose.json` again to retry service publication using the held delegate signature.\n",
        "proposed" if state.mode == BindingMode::Delegate => "The exact proposal is published. Safe owners must review, confirm and execute through their own account or Safe Wallet. Read `status.json` to follow the live Safe nonce; this account cannot execute.\n",
        "draft" => "Write `confirm.json` to ask Bloom for this wallet's owner signature. That opens an approval ceremony showing Broker's own reconstruction of the transaction.\n",
        "approval_required" => "An approval ceremony is open. Complete it, then write `confirm.json` again to collect the signature.\n",
        "signed" => "Write `execute.json` to stage the outer transaction. This account pays gas and is a separate approval from the owner signature. A transaction queued at a later nonce executes only once the Safe reaches that nonce.\n",
        "proposed" => "The transaction is published to the queueing service. Collect the remaining confirmations, then write `execute.json`.\n",
        "execution_staged" => "The outer transaction is staged in Bloom's EVM outbox. Approve it as this account, then read `status.json` until it reaches `executed`, `execution_failed` or `execution_cancelled`.\n",
        "executed" => "Done. `status.json` carries both the Safe transaction hash and the outer transaction hash.\n",
        "execution_failed" => "The outer transaction did not execute. If the Safe nonce is unchanged, write `execute.json` again to stage a new attempt; Bloom refuses it once anything else has spent the nonce.\n",
        "execution_cancelled" => "The outer transaction was cancelled before it was broadcast. If the Safe nonce is unchanged, write `execute.json` again to stage a new attempt.\n",
        "nonce_conflict" => "This Safe nonce was consumed outside this Bloom execution, by another transaction or by someone else executing this one. This draft can no longer execute here; if it did not happen, draft a replacement at the current nonce.\n",
        _ => "Read `status.json` for the current phase.\n",
    });

    out.push_str(
        "\n## What this file is not\n\nEvery value above is what the Petal recorded when the transaction was drafted, including the owner set and threshold. Broker rebuilds the signing preimage itself and shows its own reconstruction during the approval ceremony; that display, not this file, is the authority for what gets signed.\n",
    );
    out
}

pub fn read_plan(wallet: &str, index: &str, id: &str) -> DispatchResponse {
    if let Err(e) = validate_index(index) {
        return e;
    }
    if let Err(e) = safe_segment(wallet, "wallet").and_then(|_| safe_segment(id, "transaction id"))
    {
        return e;
    }
    let state: TransactionState = match load(&tx_key(wallet, id), "Safe transaction") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let binding: Binding = match load(&binding_key(wallet, &state.safe_id), "Safe binding") {
        Ok(v) => v,
        Err(e) => return e,
    };
    DispatchResponse::Read(plan_markdown(&binding, &state).into_bytes())
}

/// The official contracts a new Safe is created from. New Safes are 1.4.1 or
/// 1.5.0; 1.3.0 is supported for existing Safes only.
#[derive(Clone, Copy)]
struct Factory {
    version: &'static str,
    factory: Library,
    singleton: &'static str,
    singleton_l2: &'static str,
    fallback_handler: Library,
}

const FACTORIES: &[Factory] = &[
    Factory {
        version: "1.4.1",
        factory: Library {
            address: "0x4e1dcf7ad4e460cfd30791ccc4f9c8a4f820ec67",
            code_hash: "0x50c3cdc4074750a7a974204a716c999edd37482f907608d960b2b025ee0b3317",
        },
        singleton: "0x41675c099f32341bf84bfc5382af534df5c7461a",
        singleton_l2: "0x29fcb43b46531bca003ddc8fcb67ffe91900c762",
        fallback_handler: Library {
            address: "0xfd0732dc9e303f09fcef3a7388ad10a83459ec99",
            code_hash: "0x7c6007a5d711cea8dfd5d91f5940ec29c7f200fe511eb1fc1397b367af3c42f9",
        },
    },
    Factory {
        version: "1.5.0",
        factory: Library {
            address: "0x14f2982d601c9458f93bd70b218933a6f8165e7b",
            code_hash: "0x967dae4cda22b0c9ef7f31b010bdc1ceb0af9904b0c3dc060b5302e4c18a4529",
        },
        singleton: "0xff51a5898e281db6dfc7855790607438df2ca44b",
        singleton_l2: "0xedd160febbd92e350d4d398fb636302fccd67c7e",
        fallback_handler: Library {
            address: "0x3efcbb83a4a7afcb4f68d501e2c2203a38be77f4",
            code_hash: "0x3c6a85bcf7b563daa624b884b4e9a1b9fa5371edde7be945d998071a48f28bbc",
        },
    },
];

fn default_version() -> String {
    "1.4.1".into()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentRequest {
    pub chain: String,
    #[serde(default = "default_version")]
    pub version: String,
    pub owners: Vec<String>,
    pub threshold: String,
    #[serde(default = "zero_string")]
    pub salt_nonce: String,
    #[serde(default)]
    pub nonce: Option<u64>,
    #[serde(default)]
    pub max_fee_per_gas: Option<String>,
    #[serde(default)]
    pub max_priority_fee_per_gas: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentState {
    pub schema: String,
    pub wallet: String,
    pub safe_id: String,
    pub chain: String,
    pub chain_id: String,
    pub safe_version: String,
    pub owners: Vec<String>,
    pub threshold: String,
    pub salt_nonce: String,
    pub factory: String,
    pub singleton: String,
    pub fallback_handler: String,
    pub safe_address: String,
    pub outbox_id: String,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_tx_hash: Option<String>,
}

fn deployment_key(wallet: &str, safe_id: &str) -> String {
    format!("{DEPLOYMENT_PREFIX}{wallet}/{safe_id}.json")
}

/// Owners in the order given, normalized: 1 to 64 distinct addresses, none of
/// them the zero address or Safe's list sentinel, and a threshold they can meet.
fn deployment_owners(
    owners: &[String],
    threshold: &str,
) -> Result<(Vec<Address>, U256), DispatchResponse> {
    if owners.is_empty() || owners.len() > 64 {
        return Err(invalid("a Safe needs 1 to 64 owners"));
    }
    let mut seen = BTreeSet::new();
    let mut parsed = Vec::with_capacity(owners.len());
    for owner in owners {
        let owner = address(owner, "owner")?;
        if owner == Address::ZERO || owner == address(SENTINEL, "sentinel")? {
            return Err(invalid("owner is not a usable address"));
        }
        if !seen.insert(owner) {
            return Err(invalid("owners must be distinct"));
        }
        parsed.push(owner);
    }
    let threshold = uint(threshold, "threshold")?;
    if threshold == U256::ZERO || threshold > U256::from(parsed.len()) {
        return Err(invalid("threshold must be between 1 and the owner count"));
    }
    Ok((parsed, threshold))
}

/// `createProxyWithNonce` calldata for a plain Safe: the given owners and
/// threshold, the official fallback handler, and nothing else. No setup
/// delegatecall, no module, no payment.
fn deployment_calldata(
    singleton: Address,
    fallback_handler: Address,
    owners: Vec<Address>,
    threshold: U256,
    salt_nonce: U256,
) -> Vec<u8> {
    let initializer = setupCall {
        owners,
        threshold,
        to: Address::ZERO,
        data: Vec::new().into(),
        fallbackHandler: fallback_handler,
        paymentToken: Address::ZERO,
        payment: U256::ZERO,
        paymentReceiver: Address::ZERO,
    }
    .abi_encode();
    createProxyWithNonceCall {
        singleton,
        initializer: initializer.into(),
        saltNonce: salt_nonce,
    }
    .abi_encode()
}

fn verified_code(chain: &str, contract: &Library, label: &str) -> Result<(), DispatchResponse> {
    let code = rpc_hex(chain, "eth_getCode", json!([contract.address, "latest"]))?;
    if format!("{:#x}", keccak256(code)) != contract.code_hash {
        return Err(denied(format!(
            "the official Safe {label} is not deployed on this chain"
        )));
    }
    Ok(())
}

/// Stage the creation of a new Safe. The mounted account pays for it and
/// approves it like any other transaction from Bloom's outbox; once it is
/// mined, bind the Safe at the address this recorded.
pub fn deploy(wallet: &str, index: &str, safe_id: &str, body: &[u8]) -> DispatchResponse {
    match stage_deployment(wallet, index, safe_id, body) {
        Ok(()) => DispatchResponse::Write,
        Err(e) => e,
    }
}

fn stage_deployment(
    wallet: &str,
    index: &str,
    safe_id: &str,
    body: &[u8],
) -> Result<(), DispatchResponse> {
    safe_segment(wallet, "wallet")?;
    safe_segment(safe_id, "safe id")?;
    let index = validate_index(index)?;
    if body.len() > 16 * 1024 {
        return Err(invalid("deployment request is too large"));
    }
    let request: DeploymentRequest = serde_json::from_slice(body)
        .map_err(|e| invalid(format!("invalid deployment JSON: {e}")))?;
    if request.chain.is_empty()
        || request.chain.len() > 64
        || !petal::is_safe_segment(&request.chain)
    {
        return Err(invalid("chain must be a configured Bloom chain name"));
    }
    match load::<DeploymentState>(&deployment_key(wallet, safe_id), "deployment") {
        Ok(previous) if !attempt_ended(&deployment_phase(&previous)) => {
            return Err(denied(
                "a deployment is already recorded under this id; use another id",
            ));
        }
        Ok(_) | Err(DispatchResponse::Error { code: -1, .. }) => {}
        Err(err) => return Err(err),
    }
    let contracts = FACTORIES
        .iter()
        .find(|entry| entry.version == request.version)
        .ok_or_else(|| invalid("new Safes can be created as version 1.4.1 or 1.5.0"))?;
    let (owners, threshold) = deployment_owners(&request.owners, &request.threshold)?;
    let owner = wallet_address(wallet, index)?;
    if !owners.iter().any(|v| format!("{v:#x}") == owner) {
        return Err(denied(format!(
            "account {index} of this wallet ({owner}) must be one of the owners"
        )));
    }
    let salt_nonce = uint(&request.salt_nonce, "salt_nonce")?;
    let chain_id = chain_result(&request.chain, "eth_chainId", json!([]))?;
    let chain_id = chain_id
        .as_str()
        .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
        .filter(|v| *v != 0)
        .ok_or_else(|| backend("invalid chain ID"))?;
    // Safe's L2 singleton emits the events indexers rely on away from mainnet.
    let singleton = if chain_id == 1 {
        contracts.singleton
    } else {
        contracts.singleton_l2
    };
    verified_code(&request.chain, &contracts.factory, "proxy factory")?;
    verified_code(
        &request.chain,
        &contracts.fallback_handler,
        "fallback handler",
    )?;
    let singleton_code = rpc_hex(&request.chain, "eth_getCode", json!([singleton, "latest"]))?;
    if !singleton_supported(
        contracts.version,
        singleton,
        &format!("{:#x}", keccak256(singleton_code)),
    ) {
        return Err(denied(
            "the official Safe singleton is not deployed on this chain",
        ));
    }
    let data = deployment_calldata(
        address(singleton, "singleton")?,
        address(contracts.fallback_handler.address, "fallback handler")?,
        owners.clone(),
        threshold,
        salt_nonce,
    );
    // The factory itself says where the proxy will land; a revert here means
    // this exact Safe already exists.
    let predicted = call(&request.chain, contracts.factory.address, data.clone())
        .map_err(|_| denied("the factory refused this deployment; the Safe may already exist, so try another salt_nonce"))?;
    let predicted = createProxyWithNonceCall::abi_decode_returns(&predicted)
        .map_err(|e| backend(format!("decode predicted Safe address: {e}")))?;
    let staged = petal::sdk::tx_stage(&petal::EvmTransaction {
        wallet: wallet.into(),
        chain: request.chain.clone(),
        to: contracts.factory.address.into(),
        value_wei: "0".into(),
        data_hex: format!("0x{}", hex::encode(data)),
        nonce: request.nonce,
        max_fee_per_gas: request.max_fee_per_gas,
        max_priority_fee_per_gas: request.max_priority_fee_per_gas,
    })
    .map_err(sdk_error)?;
    save(
        &deployment_key(wallet, safe_id),
        &DeploymentState {
            schema: "bloom.safe.deployment.v1".into(),
            wallet: wallet.into(),
            safe_id: safe_id.into(),
            chain: request.chain,
            chain_id: chain_id.to_string(),
            safe_version: contracts.version.into(),
            owners: owners.iter().map(|v| format!("{v:#x}")).collect(),
            threshold: threshold.to_string(),
            salt_nonce: salt_nonce.to_string(),
            factory: contracts.factory.address.into(),
            singleton: singleton.into(),
            fallback_handler: contracts.fallback_handler.address.into(),
            safe_address: format!("{predicted:#x}"),
            outbox_id: staged.outbox_id,
            phase: "deployment_staged".into(),
            deployment_status: Some("staged".into()),
            deployment_tx_hash: None,
        },
    )
}

/// The phase a deployment is in given what the outbox last reported.
fn deployment_phase(state: &DeploymentState) -> String {
    match state.deployment_status.as_deref().and_then(execution_phase) {
        Some("executed") => "deployed".into(),
        Some(phase) => phase.into(),
        None => state.phase.clone(),
    }
}

pub fn read_deployment(wallet: &str, index: &str, safe_id: &str) -> DispatchResponse {
    let index = match validate_index(index) {
        Ok(index) => index,
        Err(e) => return e,
    };
    if let Err(e) = safe_segment(wallet, "wallet").and_then(|_| safe_segment(safe_id, "safe id")) {
        return e;
    }
    let mut state: DeploymentState = match load(&deployment_key(wallet, safe_id), "deployment") {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Ok(inspection) = petal::sdk::tx_inspect(&state.wallet, &state.chain, &state.outbox_id) {
        state.deployment_status = Some(inspection.state);
        state.deployment_tx_hash = inspection.tx_hash;
        state.phase = deployment_phase(&state);
        let _ = save(&deployment_key(wallet, safe_id), &state);
    }
    // Code at the address is what proves the Safe exists; binding it then
    // verifies the singleton, owners and threshold from the chain.
    let deployed = rpc_hex(
        &state.chain,
        "eth_getCode",
        json!([state.safe_address, "latest"]),
    )
    .map(|code| !code.is_empty())
    .ok();
    if deployed == Some(true) && state.phase != "deployed" {
        state.phase = "deployed".into();
        let _ = save(&deployment_key(wallet, safe_id), &state);
    }
    let next = deployment_next(&state, index, deployed);
    petal::read_json_value(&json!({"deployment": state, "deployed": deployed, "next": next}))
}

fn deployment_next(state: &DeploymentState, index: u32, deployed: Option<bool>) -> String {
    match (deployed, state.phase.as_str()) {
        (Some(true), _) => format!(
            "The Safe exists. Bind it by writing {{\"chain\":\"{}\",\"safe_address\":\"{}\"}} to safes/{}/{index}/{}.json.",
            state.chain, state.safe_address, state.wallet, state.safe_id
        ),
        (_, "deployed") => {
            "The deployment was mined. Read this file again to confirm the Safe's code is on chain."
                .into()
        }
        (_, "deployment_staged") => format!(
            "Approve outbox entry {} by writing confirm to wallets/{}/{index}/chains/{}/outbox/pending/{}/confirm, then read this file again.",
            state.outbox_id, state.wallet, state.chain, state.outbox_id
        ),
        _ => "The deployment did not happen. Write this file again to stage a new attempt.".into(),
    }
}

pub fn set_service_key(wallet: &str, index: &str, safe_id: &str, body: &[u8]) -> DispatchResponse {
    if let Err(e) = validate_index(index) {
        return e;
    }
    if let Err(e) = safe_segment(wallet, "wallet").and_then(|_| safe_segment(safe_id, "safe id")) {
        return e;
    }
    // An empty write removes the key.
    if body.iter().all(u8::is_ascii_whitespace) {
        return match petal::sdk::store_del(&api_key_key(wallet, safe_id)) {
            Ok(()) => DispatchResponse::Write,
            Err(e) => sdk_error(e),
        };
    }
    if body.len() > 8192 {
        return invalid("service key must contain at most 8192 bytes");
    }
    let key = match std::str::from_utf8(body) {
        Ok(value) => value.trim(),
        Err(_) => return invalid("service key must be UTF-8"),
    };
    if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return invalid("service key must contain only visible ASCII without spaces");
    }
    match petal::sdk::store_put(&api_key_key(wallet, safe_id), key.as_bytes(), true) {
        Ok(()) => DispatchResponse::Write,
        Err(e) => sdk_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE_APPROVED: fn(Address, B256) -> Result<bool, DispatchResponse> = |_, _| Ok(false);

    /// Owners 0xf39f… and 0x7099… signing the Safe transaction hash of `tx()`
    /// for the Safe at 0x1000… on chain 31337.
    const OWNER_FIRST: &str = "0x9698aafeaf421f324a45e56046b6d6a2efcbdd85f8e7ce4134a827052b2e0c5a6086fd542c8757c8e614086c8da010913b0b8d578523ea728a724e636c52ee9b1c";
    const OWNER_SECOND: &str = "0x21d5a6bbeded469398a83760c4f3b5c42779188f5c6449655d675ad387ae548f63d024139aaf2fc95b0db58d5b8d24bfc441d185b58adafab24c7a903e6079491b";

    fn tx() -> SafeTx {
        SafeTx {
            to: "0x4000000000000000000000000000000000000000".into(),
            value: "7".into(),
            data: "0x".into(),
            operation: 0,
            safe_tx_gas: "0".into(),
            base_gas: "0".into(),
            gas_price: "0".into(),
            gas_token: ZERO.into(),
            refund_receiver: ZERO.into(),
            nonce: "4".into(),
        }
    }

    fn snapshot() -> SafeSnapshot {
        SafeSnapshot {
            chain_id: "1".into(),
            safe_address: "0x1000000000000000000000000000000000000000".into(),
            safe_version: "1.4.1".into(),
            singleton: "0x41675c099f32341bf84bfc5382af534df5c7461a".into(),
            singleton_code_hash:
                "0x1fe2df852ba3299d6534ef416eefa406e56ced995bca886ab7a553e6d0c5e1c4".into(),
            owners: vec![
                "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266".into(),
                "0x70997970c51812dc3a010c7d01b50e0d17dc79c8".into(),
                "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc".into(),
            ],
            threshold: "2".into(),
            nonce: "4".into(),
            guard: ZERO.into(),
            modules: vec![],
            fallback_handler: ZERO.into(),
        }
    }

    fn binding() -> Binding {
        let safe = snapshot();
        Binding {
            schema: "bloom.safe.binding.v1".into(),
            mode: BindingMode::Owner,
            wallet: "owner".into(),
            owner: safe.owners[0].clone(),
            chain: "ethereum".into(),
            safe,
            transaction_service: None,
            api: ServiceApi::Queue,
        }
    }

    fn state(phase: &str, request: TransactionRequest) -> TransactionState {
        TransactionState {
            schema: "bloom.safe.transaction.v1".into(),
            mode: BindingMode::Owner,
            delegate_signature: None,
            wallet: "owner".into(),
            safe_id: "treasury".into(),
            id: "payment".into(),
            request,
            snapshot: snapshot(),
            safe_tx: tx(),
            safe_tx_hash: "0xa6119a03d6d492a10575b05da6c5eb47b9aae120c346935ef329c9a9a559a509"
                .into(),
            phase: phase.into(),
            owner_signature: None,
            approval_action_id: None,
            service_status: None,
            outbox_id: None,
            execution_tx_hash: None,
            execution_status: None,
            library_code_hash: None,
            execution_chain: None,
        }
    }

    #[test]
    fn ownership_reads_the_mounted_account_address() {
        assert_eq!(
            wallet_address_path("owner", 0),
            "wallets/owner/0/address.evm"
        );
        assert_eq!(
            wallet_address_path("owner", 3),
            "wallets/owner/3/address.evm"
        );
    }

    #[test]
    fn deployment_next_names_the_account_routes() {
        let mut state = DeploymentState {
            schema: "bloom.safe.deployment.v1".into(),
            wallet: "owner".into(),
            safe_id: "treasury".into(),
            chain: "ethereum".into(),
            chain_id: "1".into(),
            safe_version: "1.4.1".into(),
            owners: vec![],
            threshold: "1".into(),
            salt_nonce: "0".into(),
            factory: ZERO.into(),
            singleton: ZERO.into(),
            fallback_handler: ZERO.into(),
            safe_address: "0x1000000000000000000000000000000000000000".into(),
            outbox_id: "0001-abc".into(),
            phase: "deployment_staged".into(),
            deployment_status: None,
            deployment_tx_hash: None,
        };
        assert!(
            deployment_next(&state, 2, Some(false))
                .contains("wallets/owner/2/chains/ethereum/outbox/pending/0001-abc/confirm")
        );
        state.phase = "deployed".into();
        assert!(deployment_next(&state, 2, Some(true)).contains("to safes/owner/2/treasury.json."));
    }

    #[test]
    fn service_key_is_stored_where_the_sdk_reads_secrets() {
        // `store_get` only consults the secret namespace for `creds/` keys.
        assert!(api_key_key("owner", "treasury").starts_with("creds/"));
    }

    #[test]
    fn listings_project_the_wallet_and_record_of_a_stored_key() {
        let key = binding_key("owner", "treasury");
        assert_eq!(key_segment(&key, BINDING_PREFIX, 0), Some("owner"));
        assert_eq!(key_segment(&key, BINDING_PREFIX, 1), Some("treasury.json"));
        // A key from another subtree must not be projected into this listing.
        assert_eq!(
            key_segment(&tx_key("owner", "payment"), BINDING_PREFIX, 0),
            None
        );
        // A deeper key than this Petal writes yields no third segment.
        assert_eq!(key_segment(&key, BINDING_PREFIX, 2), None);
    }

    #[test]
    fn an_index_is_an_account_number_in_exactly_one_spelling() {
        assert_eq!(validate_index("0").ok(), Some(0));
        assert_eq!(validate_index("7").ok(), Some(7));
        assert_eq!(validate_index("2147483647").ok(), Some(2_147_483_647));
        // Each of these would otherwise reach account 1's address path and
        // store records under a second name for the same account.
        for spelling in ["01", "+1", " 1", "1 ", "1.0", "0x1", ""] {
            assert!(validate_index(spelling).is_err(), "accepted {spelling:?}");
        }
        // Bloom's account numbers stop below the hardened-derivation bit, so a
        // u32 that parses is still not an account.
        assert!(validate_index("2147483648").is_err());
        assert!(validate_index("4294967296").is_err());
    }

    #[test]
    fn listings_are_deduplicated_sorted_and_reject_unsafe_names() {
        let names = BTreeSet::from([
            "beta".to_string(),
            "alpha".to_string(),
            "beta".to_string(),
            "../escape".to_string(),
            "".to_string(),
        ]);
        assert_eq!(listed(names), vec!["alpha".to_string(), "beta".to_string()]);
    }

    /// A plan is a reading aid. It must never imply that Bloom alone can
    /// execute a transaction whose threshold it cannot meet, and it must not
    /// name one particular owner as the missing one when any two of three
    /// qualify.
    #[test]
    fn a_plan_states_the_quorum_honestly() {
        let binding = binding();
        let plan = plan_markdown(
            &binding,
            &state(
                "draft",
                TransactionRequest::NativeTransfer {
                    to: "0x4000000000000000000000000000000000000000".into(),
                    value: "7".into(),
                },
            ),
        );
        assert!(plan.contains("Threshold: 2 of 3 owners"));
        assert!(plan.contains("Signatures Bloom holds: 0"));
        assert!(plan.contains("Still needs 2 more signature(s)"));
        for owner in &binding.safe.owners {
            assert!(plan.contains(owner.as_str()), "plan omits owner {owner}");
        }
        assert!(plan.contains("No single owner is required"));
        assert!(!plan.contains("Quorum is met"));

        let mut signed = state("signed", TransactionRequest::Rejection);
        signed.owner_signature = Some("0x00".into());
        let plan = plan_markdown(&binding, &signed);
        assert!(plan.contains("Signatures Bloom holds: 1"));
        assert!(plan.contains("Still needs 1 more signature(s)"));
        // Bloom's own owner has already signed, so it is not offered again.
        assert!(!plan.contains(&format!("`{}` (this Bloom wallet)", binding.owner)));
        assert!(plan.contains("No single owner is required"));

        // N of N: every owner is required, and the plan must not say otherwise.
        let mut all = state("draft", TransactionRequest::Rejection);
        all.snapshot.threshold = all.snapshot.owners.len().to_string();
        let plan = plan_markdown(&binding, &all);
        assert!(plan.contains("from each of these owners"));
        assert!(plan.contains("Every listed owner must sign"));
        assert!(!plan.contains("No single owner is required"));
    }

    #[test]
    fn a_plan_never_claims_verified_state_or_a_decimal_amount() {
        let plan = plan_markdown(
            &binding(),
            &state(
                "draft",
                TransactionRequest::Erc20Transfer {
                    token: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48".into(),
                    to: "0x4000000000000000000000000000000000000000".into(),
                    amount: "1000000".into(),
                },
            ),
        );
        assert!(plan.contains("raw on-chain amount, not a decimal-adjusted one"));
        assert!(plan.contains("what the Petal recorded when the transaction was drafted"));
        assert!(plan.contains("Broker rebuilds the signing preimage itself"));
        // Gas reimbursement being disabled is what keeps an approval bounded.
        assert!(plan.contains("Gas reimbursement: disabled"));
    }

    #[test]
    fn a_plan_names_the_next_step_for_every_phase_it_can_reach() {
        let binding = binding();
        for phase in [
            "draft",
            "approval_required",
            "signed",
            "proposed",
            "execution_staged",
            "executed",
            "execution_failed",
            "execution_cancelled",
            "nonce_conflict",
        ] {
            let plan = plan_markdown(&binding, &state(phase, TransactionRequest::Rejection));
            let next = plan.split("## Next step").nth(1).unwrap_or_default();
            assert!(
                !next
                    .trim_start()
                    .starts_with("Read `status.json` for the current phase."),
                "phase {phase} falls through to the generic next step"
            );
        }
    }

    #[test]
    fn safe_hash_matches_known_vector() {
        let preimage =
            signing_preimage("31337", "0x1000000000000000000000000000000000000000", &tx()).unwrap();
        assert_eq!(preimage.len(), 66);
        assert_eq!(
            format!("0x{}", hex::encode(&preimage)),
            "0x19012fa662b1cd388662ad0139a7648d932107600c53cbfe554866bafcf8f79876c04df4ec4f257d9031c81f0d3da4cb271b36b22127419c8261f3aed7606264f38b"
        );
        assert_eq!(
            format!("{:#x}", keccak256(preimage)),
            "0xa6119a03d6d492a10575b05da6c5eb47b9aae120c346935ef329c9a9a559a509"
        );
    }

    #[test]
    fn batch_encoding_is_call_only_and_bounded() {
        for chain_id in [1, 10, 100, 137, 8453, 42161] {
            assert!(require_verified_library_chain(chain_id).is_ok());
        }
        for chain_id in [0, 56, 31337, u64::MAX] {
            assert!(require_verified_library_chain(chain_id).is_err());
        }
        let (multisend, create) = libraries("1.3.0").unwrap();
        assert_eq!(multisend.len(), 2);
        assert_eq!(create.len(), 2);
        assert_eq!(libraries("1.4.1").unwrap().0.len(), 1);
        assert!(libraries("1.2.0").is_none());

        let calls = vec![Call {
            to: "0x4000000000000000000000000000000000000000".into(),
            value: "2".into(),
            data: "0x1234".into(),
        }];
        let encoded = encode_batch(&calls, "0x1000000000000000000000000000000000000000").unwrap();
        assert_eq!(&encoded[..4], multiSendCall::SELECTOR);
        assert!(encode_batch(&[], ZERO).is_err());
        let self_call = vec![Call {
            to: "0x1000000000000000000000000000000000000000".into(),
            value: "0".into(),
            data: "0x".into(),
        }];
        assert!(encode_batch(&self_call, "0x1000000000000000000000000000000000000000").is_err());
        let zero_self_call = vec![Call {
            to: ZERO.into(),
            value: "0".into(),
            data: "0x610b5925".into(),
        }];
        assert!(
            encode_batch(
                &zero_self_call,
                "0x1000000000000000000000000000000000000000"
            )
            .is_err()
        );
    }

    #[test]
    fn create2_address_uses_safe_as_deployer() {
        let safe = address("0x1000000000000000000000000000000000000000", "safe").unwrap();
        let salt = B256::ZERO;
        let code = vec![0x60, 0, 0x60, 0, 0xf3];
        assert_eq!(
            safe.create2(salt, keccak256(&code)),
            safe.create2_from_code(salt, &code)
        );
    }

    #[test]
    fn canonical_decimal_and_refund_defaults_are_strict() {
        assert!(uint("01", "value").is_err());
        assert!(uint("-1", "value").is_err());
        let preimage =
            signing_preimage("1", "0x1000000000000000000000000000000000000000", &tx()).unwrap();
        let mut changed = tx();
        changed.gas_price = "1".into();
        assert_ne!(
            preimage,
            signing_preimage("1", "0x1000000000000000000000000000000000000000", &changed).unwrap()
        );
        assert_eq!(
            validate_service(Some("https://safe.example/".into())).unwrap(),
            Some("https://safe.example".into())
        );
        assert_eq!(
            validate_service(Some("https://api.safe.global/tx-service/eth/".into())).unwrap(),
            Some("https://api.safe.global/tx-service/eth".into())
        );
        for invalid in [
            "http://safe.example",
            "https://user@safe.example",
            "https://safe.example?token=value",
            "https://safe.example/api?token=value",
            "https://safe.example/api#fragment",
            "https://safe.example/../other",
            "https://safe.example/tx-service//eth",
            "https://safe.example/tx-service/ETH",
            "https:///tx-service/eth",
        ] {
            assert!(validate_service(Some(invalid.into())).is_err());
        }
    }

    #[test]
    fn service_response_must_match_refund_and_gas_fields() {
        let state = TransactionState {
            schema: "bloom.safe.transaction.v1".into(),
            mode: BindingMode::Owner,
            delegate_signature: None,
            wallet: "owner".into(),
            safe_id: "treasury".into(),
            id: "payment".into(),
            request: TransactionRequest::Rejection,
            snapshot: SafeSnapshot {
                chain_id: "31337".into(),
                safe_address: "0x1000000000000000000000000000000000000000".into(),
                safe_version: "1.4.1".into(),
                singleton: "0x2000000000000000000000000000000000000000".into(),
                singleton_code_hash: format!("{:#x}", B256::ZERO),
                owners: vec!["0x3000000000000000000000000000000000000000".into()],
                threshold: "1".into(),
                nonce: "4".into(),
                guard: ZERO.into(),
                modules: vec![],
                fallback_handler: ZERO.into(),
            },
            safe_tx: tx(),
            safe_tx_hash: "0xa6119a03d6d492a10575b05da6c5eb47b9aae120c346935ef329c9a9a559a509"
                .into(),
            phase: "confirmed".into(),
            owner_signature: Some(format!("0x{}", "cd".repeat(65))),
            approval_action_id: None,
            service_status: None,
            outbox_id: None,
            execution_tx_hash: None,
            execution_status: None,
            library_code_hash: None,
            execution_chain: None,
        };
        let legacy = ServiceApi::TransactionService;
        let mut response = json!({
            "safe":state.snapshot.safe_address,"to":state.safe_tx.to,"value":"7","data":null,
            "operation":0,"safeTxGas":0,"baseGas":"0","gasPrice":0,"gasToken":ZERO,
            "refundReceiver":ZERO,"nonce":4,"safeTxHash":state.safe_tx_hash
        });
        assert!(service_tx_matches(&response, &state, legacy));
        response["gasPrice"] = json!("1");
        assert!(!service_tx_matches(&response, &state, legacy));
        response["gasPrice"] = json!(0);
        response["refundReceiver"] = json!("0x4000000000000000000000000000000000000000");
        assert!(!service_tx_matches(&response, &state, legacy));

        // Stored addresses are lowercase; the legacy hosted service answers
        // 422 to anything that is not EIP-55, in the path and in the body, and
        // the Queue Service accepts the same checksummed form.
        let mut state = state;
        state.safe_tx.to = "0x9f5bc439b96c8fd003b640525fea3fa0b26501c2".into();
        let binding = Binding {
            schema: "bloom.safe.binding.v1".into(),
            mode: BindingMode::Owner,
            wallet: "owner".into(),
            owner: "0x977667f2d703138d8c8419531bcbe177c2d78c7d".into(),
            chain: "ethereum".into(),
            safe: SafeSnapshot {
                safe_address: "0x220866b1a2219f40e72f5c628b65d54268ca3a9d".into(),
                ..state.snapshot.clone()
            },
            transaction_service: Some("https://api.safe.global/tx-service/eth".into()),
            api: legacy,
        };
        let (path, body) = proposal(&binding, &state).unwrap();
        assert_eq!(
            path,
            "/api/v1/safes/0x220866B1A2219f40e72f5c628B65D54268cA3A9D/multisig-transactions/"
        );
        assert_eq!(body["safe"], "0x220866B1A2219f40e72f5c628B65D54268cA3A9D");
        assert_eq!(body["to"], "0x9F5bc439B96c8Fd003b640525fEA3FA0B26501c2");
        assert_eq!(body["sender"], "0x977667F2D703138D8C8419531BCBE177c2D78c7d");
        assert_eq!(body["gasToken"], ZERO);
        assert_eq!(body["refundReceiver"], ZERO);

        let queue = Binding {
            api: ServiceApi::Queue,
            transaction_service: Some("https://api.safe.global/queue".into()),
            ..binding
        };
        let (path, body) = proposal(&queue, &state).unwrap();
        assert_eq!(path, "/api/v1/multisig-transactions");
        assert_eq!(body["chainId"], queue.safe.chain_id);
        assert_eq!(body["safe"], "0x220866B1A2219f40e72f5c628B65D54268cA3A9D");
        assert_eq!(body["to"], "0x9F5bc439B96c8Fd003b640525fEA3FA0B26501c2");
        assert_eq!(body["gasToken"], ZERO);
        assert_eq!(body["refundReceiver"], ZERO);
    }

    /// The Queue Service computes `safeTxHash` itself, derives the proposer
    /// from the first signature, and silently drops body fields it does not
    /// know. A retired field left in the proposal would read as a hash pin or
    /// a declared sender while binding neither.
    #[test]
    fn a_queue_proposal_carries_the_chain_and_no_retired_pin_or_sender() {
        let mut state = state("signed", TransactionRequest::Rejection);
        state.owner_signature = Some(format!("0x{}", "ab".repeat(65)));
        let binding = Binding {
            transaction_service: Some("https://api.safe.global/queue".into()),
            ..binding()
        };
        let (path, body) = proposal(&binding, &state).unwrap();
        assert_eq!(path, "/api/v1/multisig-transactions");
        assert_eq!(body["chainId"], "1");
        assert_eq!(body["signatures"], json!([state.owner_signature]));
        assert_eq!(body["originName"], "Bloom Safe Petal");
        for retired in ["contractTransactionHash", "sender", "signature", "origin"] {
            assert_eq!(body.get(retired), None, "{retired}");
        }
        // Every signed field still travels, and under the same name.
        assert_eq!(body["nonce"], state.safe_tx.nonce);
        assert_eq!(body["value"], state.safe_tx.value);
        assert_eq!(body["data"], state.safe_tx.data);
        assert_eq!(body["operation"], json!(state.safe_tx.operation));
        assert_eq!(body["safeTxGas"], state.safe_tx.safe_tx_gas);
        assert_eq!(body["baseGas"], state.safe_tx.base_gas);
        assert_eq!(body["gasPrice"], state.safe_tx.gas_price);

        // An unsigned proposal is never offered to either service.
        state.owner_signature = None;
        assert!(proposal(&binding, &state).is_err());
        let legacy = Binding {
            api: ServiceApi::TransactionService,
            ..binding
        };
        assert!(proposal(&legacy, &state).is_err());
    }

    /// The Queue Service answers for every chain at one base URL, so the chain
    /// is part of a record it returns and this Petal requires it to be this
    /// Safe's chain. It also nulls an address it holds as zero.
    #[test]
    fn a_queue_record_must_name_this_chain_and_may_null_zero_addresses() {
        let mut state = state("signed", TransactionRequest::Rejection);
        state.safe_tx_hash = format!(
            "{:#x}",
            keccak256(
                signing_preimage(
                    &state.snapshot.chain_id,
                    &state.snapshot.safe_address,
                    &state.safe_tx,
                )
                .unwrap()
            )
        );
        let api = ServiceApi::Queue;
        let mut record = json!({
            "chainId":"1","safe":state.snapshot.safe_address,"to":state.safe_tx.to,
            "value":"7","data":null,"operation":0,"safeTxGas":0,"baseGas":"0","gasPrice":0,
            "gasToken":null,"refundReceiver":null,"nonce":4,"safeTxHash":state.safe_tx_hash
        });
        assert!(service_tx_matches(&record, &state, api));
        // A null address is the zero address and nothing else.
        record["to"] = Value::Null;
        assert!(!service_tx_matches(&record, &state, api));
        record["to"] = json!(state.safe_tx.to);
        // A record from another chain is not this transaction, and a record
        // that names no chain at all is not accepted in its place.
        for chain in [json!("137"), json!(137), Value::Null] {
            record["chainId"] = chain.clone();
            assert!(!service_tx_matches(&record, &state, api), "{chain}");
        }
        record.as_object_mut().unwrap().remove("chainId");
        assert!(!service_tx_matches(&record, &state, api));
        // The legacy service is reached per chain and sends no chainId, but a
        // chain it does name still has to agree.
        assert!(service_tx_matches(
            &record,
            &state,
            ServiceApi::TransactionService
        ));
        record["chainId"] = json!(137);
        assert!(!service_tx_matches(
            &record,
            &state,
            ServiceApi::TransactionService
        ));
        record["chainId"] = json!(1);
        assert!(service_tx_matches(
            &record,
            &state,
            ServiceApi::TransactionService
        ));
    }

    /// `data` is the calldata the Safe would run, so a record that does not
    /// state it cannot stand in for the one that was signed. Both services
    /// answer `null` where they hold no calldata, and that is all a `null`
    /// means: an absent or non-string `data` is refused rather than read as
    /// empty calldata, which would let a record match a draft whose calldata
    /// the service never acknowledged.
    #[test]
    fn a_record_must_state_the_calldata_that_was_signed() {
        let empty = state("signed", TransactionRequest::Rejection);
        assert_eq!(empty.safe_tx.data, "0x");
        let mut call = empty.clone();
        call.safe_tx.data = "0x12ab".into();
        for api in [ServiceApi::Queue, ServiceApi::TransactionService] {
            // Empty calldata: `"0x"` as this Petal holds it, and the `null` a
            // service answers in its place.
            assert!(service_tx_matches(&service_record(&empty), &empty, api));
            assert!(service_tx_matches(
                &with(&empty, "data", Value::Null),
                &empty,
                api
            ));
            // Calldata that was signed, in either case, and nothing else.
            assert!(service_tx_matches(
                &with(&call, "data", json!("0x12AB")),
                &call,
                api
            ));
            for other in [json!("0x"), json!(""), json!("0x12ac"), Value::Null] {
                assert!(
                    !service_tx_matches(&with(&call, "data", other.clone()), &call, api),
                    "{api:?} {other}"
                );
            }
            // A record that omits `data`, or answers something that is not a
            // hex string, proves nothing about what the service stored.
            for state in [&empty, &call] {
                let mut missing = service_record(state);
                missing.as_object_mut().unwrap().remove("data");
                assert!(!service_tx_matches(&missing, state, api), "{api:?}");
                for malformed in [json!(0), json!(false), json!([]), json!(["0x"]), json!({})] {
                    assert!(
                        !service_tx_matches(&with(state, "data", malformed.clone()), state, api),
                        "{api:?} {malformed}"
                    );
                }
            }
        }
    }

    #[test]
    fn service_bodies_accept_an_empty_created_response_and_keep_refusal_reasons() {
        assert_eq!(service_body(201, b"").unwrap(), Value::Null);
        assert!(service_body(200, b"<html>").is_err());
        assert_eq!(
            service_body(502, b"<html>bad gateway</html>").unwrap(),
            json!("<html>bad gateway</html>")
        );
        let refusal = service_body(
            422,
            br#"{"code":1,"message":"Checksum address validation failed"}"#,
        )
        .unwrap();
        let DispatchResponse::Error { message, .. } = service_failure("proposal", 422, &refusal)
        else {
            panic!("a refusal must be an error");
        };
        assert!(message.contains("status 422"));
        assert!(message.contains("Checksum address validation failed"));
        let DispatchResponse::Error { message, .. } =
            service_failure("proposal", 500, &json!("line\nbreak\u{7}"))
        else {
            panic!("a refusal must be an error");
        };
        assert!(message.ends_with("status 500: linebreak"));
        // A 65-byte signature echoed back is redacted; an address is kept.
        let signature = format!("0x{}", "ab".repeat(65));
        let echoed = json!({"signature": [format!("{signature} is invalid for 0x977667F2D703138D8C8419531BCBE177c2D78c7d")]});
        let DispatchResponse::Error { message, .. } = service_failure("proposal", 422, &echoed)
        else {
            panic!("a refusal must be an error");
        };
        assert!(!message.contains(&signature[2..]));
        assert!(message.contains("0x[redacted] is invalid"));
        assert!(message.contains("0x977667F2D703138D8C8419531BCBE177c2D78c7d"));
    }

    #[test]
    fn transaction_builder_data_must_agree_with_its_method_and_inputs() {
        let file = |data: &str| -> TransactionBuilderFile {
            serde_json::from_value(json!({
                "chainId":"1",
                "transactions":[{
                    "to":"0x4000000000000000000000000000000000000000","value":"0","data":data,
                    "contractMethod":{"inputs":[{"name":"newValue","type":"bool"}],"name":"testBooleanValue","payable":false},
                    "contractInputsValues":{"newValue":"true"}
                }]
            }))
            .unwrap()
        };
        let encoded = "0x6b8515ae0000000000000000000000000000000000000000000000000000000000000001";
        assert_eq!(builder_calls(&file(encoded)).unwrap()[0].data, encoded);
        // A method shown without inputs cannot vouch for raw data either.
        let mut unverifiable = file(encoded);
        unverifiable.transactions[0].contract_inputs_values = None;
        assert!(builder_calls(&unverifiable).is_err());
        // Same method, but the raw data flips the argument the file displays.
        let other = "0x6b8515ae0000000000000000000000000000000000000000000000000000000000000000";
        assert!(builder_calls(&file(other)).is_err());
    }

    #[test]
    fn service_confirmations_require_the_exact_transaction() {
        let mut state = state("signed", TransactionRequest::Rejection);
        state.safe_tx = tx();
        state.safe_tx_hash = format!(
            "{:#x}",
            keccak256(
                signing_preimage(
                    &state.snapshot.chain_id,
                    &state.snapshot.safe_address,
                    &tx()
                )
                .unwrap()
            )
        );
        // The Queue Service keeps `confirmations[].signature` and carries the
        // chain alongside it; it renamed each entry's `submissionDate` to
        // `created`, which this Petal never read.
        let record = |to: &str| {
            json!({
                "chainId":state.snapshot.chain_id,
                "safe":state.snapshot.safe_address,"to":to,"value":"7","data":null,"operation":0,
                "safeTxGas":0,"baseGas":0,"gasPrice":"0","gasToken":null,"refundReceiver":null,
                "nonce":4,"safeTxHash":state.safe_tx_hash,
                "confirmations":[{"signature":"0x01","created":"2026-11-26T00:00:00Z"},
                                 {"signature":"0x02","created":"2026-11-26T00:00:01Z"}]
            })
        };
        assert_eq!(
            service_confirmations(&record(&state.safe_tx.to), &state, ServiceApi::Queue).unwrap(),
            ["0x01", "0x02"]
        );
        assert!(
            service_confirmations(
                &record("0x5000000000000000000000000000000000000000"),
                &state,
                ServiceApi::Queue
            )
            .is_err()
        );
        // A transaction the service holds with no signatures yet is an empty
        // list, not an error; a record that states no confirmations at all, or
        // states them in another shape, is not read as an empty list.
        let held = |confirmations: Value| {
            let mut value = record(&state.safe_tx.to);
            value["confirmations"] = confirmations;
            service_confirmations(&value, &state, ServiceApi::Queue)
        };
        assert_eq!(held(json!([])).unwrap(), Vec::<String>::new());
        let mut missing = record(&state.safe_tx.to);
        missing.as_object_mut().unwrap().remove("confirmations");
        assert!(service_confirmations(&missing, &state, ServiceApi::Queue).is_err());
        for malformed in [
            Value::Null,
            json!({"0":{"signature":"0x01"}}),
            json!(["0x01"]),
            json!([{"signature":1}]),
            json!([{"owner":"0x1"}]),
            json!([{"signature":"0x01"},{"created":"2026-11-26T00:00:00Z"}]),
        ] {
            assert!(held(malformed.clone()).is_err(), "{malformed}");
        }
        // A list no Safe could have produced is refused before any of it is
        // recovered.
        let many: Vec<Value> = (0..65).map(|_| json!({"signature":"0x01"})).collect();
        assert!(held(json!(many)).is_err());
    }

    #[test]
    fn an_on_chain_approval_counts_toward_the_threshold() {
        let binding = binding();
        let mut state = state("signed", TransactionRequest::Rejection);
        state.owner_signature = None;
        let approver = address(&binding.safe.owners[2], "owner").unwrap();
        let others = binding.safe.owners.len() - 1;
        let threshold: usize = binding.safe.threshold.parse().unwrap();
        // Every owner but one has approved on chain.
        let approved = |owner: Address, _: B256| Ok(owner != approver);
        let ordered = ordered_signatures(&binding, &state, &[], &approved).unwrap();
        assert_eq!(ordered.len(), 65 * threshold.min(others));
        for entry in ordered.chunks(65) {
            assert_eq!(entry[64], 1);
            assert!(entry[..12].iter().chain(&entry[32..64]).all(|b| *b == 0));
            assert_ne!(Address::from_slice(&entry[12..32]), approver);
        }
        // Owners stay in ascending order, as `checkNSignatures` requires.
        let owners: Vec<_> = ordered.chunks(65).map(|e| e[12..32].to_vec()).collect();
        assert!(owners.windows(2).all(|pair| pair[0] < pair[1]));
        // A third party cannot assert an approval the chain does not hold.
        let mut claimed = vec![0u8; 65];
        claimed[12..32].copy_from_slice(approver.as_slice());
        claimed[64] = 1;
        let none = |_: Address, _: B256| Ok(false);
        assert!(
            ordered_signatures(
                &binding,
                &state,
                &[format!("0x{}", hex::encode(claimed))],
                &none
            )
            .is_err()
        );
    }

    #[test]
    fn a_draft_may_queue_behind_the_current_nonce_but_not_before_it() {
        assert_eq!(draft_nonce("4", None).unwrap(), "4");
        assert_eq!(draft_nonce("4", Some("4")).unwrap(), "4");
        assert_eq!(draft_nonce("4", Some("68")).unwrap(), "68");
        assert!(draft_nonce("4", Some("3")).is_err());
        assert!(draft_nonce("4", Some("69")).is_err());
        assert!(draft_nonce("4", Some("04")).is_err());
    }

    #[test]
    fn a_new_safe_is_plain_and_its_owners_are_checked() {
        let a = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266".to_string();
        let b = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8".to_string();
        let (owners, threshold) = deployment_owners(&[a.clone(), b.clone()], "2").unwrap();
        assert!(deployment_owners(&[], "1").is_err());
        assert!(deployment_owners(&[a.clone(), a.clone()], "1").is_err());
        assert!(deployment_owners(&[a.clone(), ZERO.into()], "1").is_err());
        assert!(deployment_owners(&[a.clone(), SENTINEL.into()], "1").is_err());
        assert!(deployment_owners(std::slice::from_ref(&a), "0").is_err());
        assert!(deployment_owners(std::slice::from_ref(&a), "2").is_err());

        let singleton = address(FACTORIES[0].singleton, "singleton").unwrap();
        let handler = address(FACTORIES[0].fallback_handler.address, "handler").unwrap();
        let data =
            deployment_calldata(singleton, handler, owners.clone(), threshold, U256::from(7));
        let outer = createProxyWithNonceCall::abi_decode(&data).unwrap();
        assert_eq!(outer.singleton, singleton);
        assert_eq!(outer.saltNonce, U256::from(7));
        let setup = setupCall::abi_decode(&outer.initializer).unwrap();
        assert_eq!(setup.owners, owners);
        assert_eq!(setup.threshold, U256::from(2));
        assert_eq!(setup.fallbackHandler, handler);
        // Nothing runs during setup and nothing is paid.
        assert_eq!(setup.to, Address::ZERO);
        assert!(setup.data.is_empty());
        assert_eq!(setup.paymentToken, Address::ZERO);
        assert_eq!(setup.payment, U256::ZERO);
        assert_eq!(setup.paymentReceiver, Address::ZERO);
    }

    #[test]
    fn owner_changes_encode_against_the_current_owner_list() {
        let current = snapshot();
        let safe = address(&current.safe_address, "safe").unwrap();
        let [first, second, third] = [0, 1, 2].map(|i| address(&current.owners[i], "o").unwrap());
        let sentinel = address(SENTINEL, "sentinel").unwrap();
        let fresh = "0x9000000000000000000000000000000000000000";
        let encode = |request: TransactionRequest| owner_change(&request, safe, &current);

        let data = encode(TransactionRequest::RemoveOwner {
            owner: current.owners[0].clone(),
            threshold: "2".into(),
        })
        .unwrap()
        .unwrap();
        let call = removeOwnerCall::abi_decode(&data).unwrap();
        assert_eq!((call.prevOwner, call.owner), (sentinel, first));

        let data = encode(TransactionRequest::SwapOwner {
            old_owner: current.owners[2].clone(),
            new_owner: fresh.into(),
        })
        .unwrap()
        .unwrap();
        let call = swapOwnerCall::abi_decode(&data).unwrap();
        assert_eq!((call.prevOwner, call.oldOwner), (second, third));
        assert_eq!(call.newOwner, address(fresh, "o").unwrap());

        let data = encode(TransactionRequest::AddOwner {
            owner: fresh.into(),
            threshold: "4".into(),
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            addOwnerWithThresholdCall::abi_decode(&data)
                .unwrap()
                .threshold,
            U256::from(4)
        );

        for refused in [
            // Already an owner, the Safe itself, or not an address anyone holds.
            TransactionRequest::AddOwner {
                owner: current.owners[1].clone(),
                threshold: "2".into(),
            },
            TransactionRequest::AddOwner {
                owner: current.safe_address.clone(),
                threshold: "2".into(),
            },
            TransactionRequest::AddOwner {
                owner: ZERO.into(),
                threshold: "2".into(),
            },
            TransactionRequest::AddOwner {
                owner: SENTINEL.into(),
                threshold: "2".into(),
            },
            // A threshold the resulting owner set could not meet.
            TransactionRequest::AddOwner {
                owner: fresh.into(),
                threshold: "5".into(),
            },
            TransactionRequest::RemoveOwner {
                owner: current.owners[0].clone(),
                threshold: "3".into(),
            },
            TransactionRequest::ChangeThreshold {
                threshold: "4".into(),
            },
            TransactionRequest::ChangeThreshold {
                threshold: "0".into(),
            },
            // Not an owner.
            TransactionRequest::RemoveOwner {
                owner: fresh.into(),
                threshold: "1".into(),
            },
            TransactionRequest::SwapOwner {
                old_owner: fresh.into(),
                new_owner: fresh.into(),
            },
            TransactionRequest::SwapOwner {
                old_owner: current.owners[0].clone(),
                new_owner: current.owners[1].clone(),
            },
        ] {
            assert!(encode(refused.clone()).is_err(), "{refused:?}");
        }
        assert!(encode(TransactionRequest::Rejection).unwrap().is_none());
    }

    #[test]
    fn parses_transaction_builder_raw_data() {
        let request: TransactionRequest = serde_json::from_value(json!({
            "kind":"transaction_builder",
            "builder":{
                "version":"1.0","chainId":"31337","createdAt":1,
                "meta":{"createdFromSafeAddress":"0x1000000000000000000000000000000000000000"},
                "transactions":[{
                    "to":"0x4000000000000000000000000000000000000000","value":"0",
                    "data":"0x1234","contractMethod":null,"contractInputsValues":null
                }]
            }
        }))
        .unwrap();
        assert!(matches!(
            request,
            TransactionRequest::TransactionBuilder { .. }
        ));
    }

    #[test]
    fn encodes_transaction_builder_methods_and_tuple_arrays() {
        let boolean = BuilderMethod {
            inputs: vec![BuilderInput {
                internal_type: Some("bool".into()),
                name: "newValue".into(),
                sol_type: "bool".into(),
                components: vec![],
            }],
            name: "testBooleanValue".into(),
            payable: false,
        };
        let fields = BTreeMap::from([("newValue".into(), "true".into())]);
        assert_eq!(
            format!(
                "0x{}",
                hex::encode(encode_builder_method(&boolean, Some(&fields)).unwrap())
            ),
            "0x6b8515ae0000000000000000000000000000000000000000000000000000000000000001"
        );

        let tuple_array = BuilderMethod {
            inputs: vec![BuilderInput {
                internal_type: Some("tuple[]".into()),
                name: "items".into(),
                sol_type: "tuple[]".into(),
                components: vec![
                    BuilderInput {
                        internal_type: Some("address".into()),
                        name: "account".into(),
                        sol_type: "address".into(),
                        components: vec![],
                    },
                    BuilderInput {
                        internal_type: Some("uint256".into()),
                        name: "amount".into(),
                        sol_type: "uint256".into(),
                        components: vec![],
                    },
                ],
            }],
            name: "foo".into(),
            payable: false,
        };
        let fields = BTreeMap::from([(
            "items".into(),
            r#"[["0x4000000000000000000000000000000000000000","7"]]"#.into(),
        )]);
        assert_eq!(
            format!(
                "0x{}",
                hex::encode(encode_builder_method(&tuple_array, Some(&fields)).unwrap())
            ),
            "0xe487d1950000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007"
        );
    }

    #[test]
    fn owner_signatures_are_recovered_deduplicated_and_address_sorted() {
        let (first, second) = (OWNER_FIRST, OWNER_SECOND);
        let snapshot = SafeSnapshot {
            chain_id: "31337".into(),
            safe_address: "0x1000000000000000000000000000000000000000".into(),
            safe_version: "1.4.1".into(),
            singleton: "0x41675c099f32341bf84bfc5382af534df5c7461a".into(),
            singleton_code_hash:
                "0x1fe2df852ba3299d6534ef416eefa406e56ced995bca886ab7a553e6d0c5e1c4".into(),
            owners: vec![
                "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266".into(),
                "0x70997970c51812dc3a010c7d01b50e0d17dc79c8".into(),
            ],
            threshold: "2".into(),
            nonce: "4".into(),
            guard: ZERO.into(),
            modules: vec![],
            fallback_handler: ZERO.into(),
        };
        let binding = Binding {
            schema: "bloom.safe.binding.v1".into(),
            mode: BindingMode::Owner,
            wallet: "owner".into(),
            owner: snapshot.owners[0].clone(),
            chain: "anvil".into(),
            safe: snapshot.clone(),
            transaction_service: None,
            api: ServiceApi::Queue,
        };
        let state = TransactionState {
            schema: "bloom.safe.transaction.v1".into(),
            mode: BindingMode::Owner,
            delegate_signature: None,
            wallet: "owner".into(),
            safe_id: "treasury".into(),
            id: "payment".into(),
            request: TransactionRequest::Rejection,
            snapshot,
            safe_tx: tx(),
            safe_tx_hash: "0xa6119a03d6d492a10575b05da6c5eb47b9aae120c346935ef329c9a9a559a509"
                .into(),
            phase: "signed".into(),
            owner_signature: Some(first.into()),
            approval_action_id: None,
            service_status: None,
            outbox_id: None,
            execution_tx_hash: None,
            execution_status: None,
            library_code_hash: None,
            execution_chain: None,
        };
        assert!(transaction_context_matches(
            &binding,
            &state,
            &state.snapshot
        ));
        let mut rebound = binding.clone();
        rebound.safe.safe_address = "0x2000000000000000000000000000000000000000".into();
        assert!(!transaction_context_matches(
            &rebound,
            &state,
            &state.snapshot
        ));
        let ordered =
            ordered_signatures(&binding, &state, &[second.into()], &NONE_APPROVED).unwrap();
        assert_eq!(ordered.len(), 130);
        assert_eq!(&ordered[..65], &hex_bytes(second, "signature").unwrap());
        assert!(ordered_signatures(&binding, &state, &[first.into()], &NONE_APPROVED).is_err());

        // The same owner confirming through `eth_sign` also satisfies the
        // threshold, and its v = 31 is forwarded intact so the Safe recovers
        // it against the prefixed digest.
        let ordered =
            ordered_signatures(&binding, &state, &[ETH_SIGN_SECOND.into()], &NONE_APPROVED)
                .unwrap();
        assert_eq!(ordered.len(), 130);
        assert_eq!(ordered[64], 31);

        // Confirmations the Petal cannot order or re-encode are skipped rather
        // than failing the batch: a stale confirmation from a removed owner
        // still leaves the remaining signatures valid.
        let mut one_owner = binding.clone();
        one_owner.safe.owners.truncate(1);
        one_owner.safe.threshold = "1".into();
        let ordered =
            ordered_signatures(&one_owner, &state, &[second.into()], &NONE_APPROVED).unwrap();
        assert_eq!(ordered.len(), 65);

        // Bloom's own signature is still held strictly.
        let mut foreign = one_owner.clone();
        foreign.safe.owners = vec![binding.safe.owners[1].clone()];
        assert!(ordered_signatures(&foreign, &state, &[], &NONE_APPROVED).is_err());

        // Skipped confirmations cannot make up a missing threshold.
        let mut malformed = hex_bytes(second, "signature").unwrap();
        malformed[64] = 29;
        assert!(
            ordered_signatures(
                &binding,
                &state,
                &[format!("0x{}", hex::encode(malformed))],
                &NONE_APPROVED
            )
            .is_err()
        );
        assert!(
            ordered_signatures(&binding, &state, &[format!("{second}00")], &NONE_APPROVED).is_err()
        );
    }

    /// Owner 0x7099… signing the Safe transaction hash with `eth_sign`; Safe
    /// encodes that recovery id as 27 + 4.
    const ETH_SIGN_SECOND: &str = "0x2e6dca42b83713f6a5fb58df54ceba0c3f2edfeeaa1baef22047fa1002e43ffe4d29eb403cb50415b87c04dcd5d38a0841ec5d8831aaa254a5b9f98ac40e64b91f";

    #[test]
    fn eth_sign_confirmations_recover_against_the_prefixed_digest() {
        let hash = B256::from_slice(
            &hex_bytes(
                "0xa6119a03d6d492a10575b05da6c5eb47b9aae120c346935ef329c9a9a559a509",
                "hash",
            )
            .unwrap(),
        );
        assert_eq!(
            format!("{:#x}", eth_sign_digest(hash)),
            "0x2b43ff160652daadcf59ef3eae61ee073cf001c6d6859cca220940245362b1f9"
        );
        let recovered =
            signature_address(&hex_bytes(ETH_SIGN_SECOND, "signature").unwrap(), hash).unwrap();
        assert_eq!(
            format!("{recovered:#x}"),
            "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
        );
    }

    #[test]
    fn execution_phase_uses_the_outbox_state_vocabulary() {
        // `confirmed` is not an EVM outbox state; matching it left executed
        // transactions stuck in `execution_staged` and then mislabeled as
        // `nonce_conflict` once the Safe nonce advanced.
        assert!(execution_phase("confirmed").is_none());
        assert_eq!(execution_phase("success"), Some("executed"));
        assert_eq!(execution_phase("reverted"), Some("execution_failed"));
        assert_eq!(execution_phase("failed"), Some("execution_failed"));
        assert!(execution_phase("pending").is_none());
        assert!(execution_phase("sent").is_none());
        assert_eq!(execution_phase("cancelled"), Some("execution_cancelled"));
        assert!(attempt_ended("execution_failed"));
        assert!(attempt_ended("execution_cancelled"));
        assert!(!attempt_ended("execution_staged"));
        assert!(!attempt_ended("executed"));
    }

    fn delegate_binding() -> Binding {
        Binding {
            mode: BindingMode::Delegate,
            owner: "0x4000000000000000000000000000000000000000".into(),
            transaction_service: Some("https://api.safe.global/queue".into()),
            ..binding()
        }
    }

    fn delegate_state() -> TransactionState {
        let mut state = state("proposal_signed", TransactionRequest::Rejection);
        state.mode = BindingMode::Delegate;
        state.delegate_signature = Some(format!("0x{}", "ab".repeat(65)));
        state.safe_tx_hash = format!(
            "{:#x}",
            keccak256(
                signing_preimage(
                    &state.snapshot.chain_id,
                    &state.snapshot.safe_address,
                    &state.safe_tx,
                )
                .unwrap()
            )
        );
        state
    }

    /// A binding and signed draft whose Safe transaction hash is the one
    /// `OWNER_FIRST` and `OWNER_SECOND` sign, so a signature the service holds
    /// for it can be recovered to this Bloom account.
    fn owner_signed() -> (Binding, TransactionState) {
        let mut state = state("signed", TransactionRequest::Rejection);
        state.snapshot.chain_id = "31337".into();
        state.owner_signature = Some(OWNER_FIRST.into());
        let mut binding = binding();
        binding.safe.chain_id = "31337".into();
        binding.transaction_service = Some("https://api.safe.global/queue".into());
        assert_eq!(binding.owner, "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266");
        (binding, state)
    }

    /// A service record for this transaction with the confirmations the
    /// service holds for it.
    fn confirmed_record(state: &TransactionState, confirmations: Value) -> Value {
        with(state, "confirmations", confirmations)
    }

    fn service_record(state: &TransactionState) -> Value {
        json!({
            "chainId":state.snapshot.chain_id,
            "safe":state.snapshot.safe_address,"to":state.safe_tx.to,"value":state.safe_tx.value,
            "data":state.safe_tx.data,"operation":state.safe_tx.operation,"safeTxGas":state.safe_tx.safe_tx_gas,
            "baseGas":state.safe_tx.base_gas,"gasPrice":state.safe_tx.gas_price,"gasToken":state.safe_tx.gas_token,
            "refundReceiver":state.safe_tx.refund_receiver,"nonce":state.safe_tx.nonce,"safeTxHash":state.safe_tx_hash
        })
    }

    /// A Transaction Service record for a proposal it authenticated: the same
    /// fields, marked as one owners are shown.
    fn trusted_record(state: &TransactionState) -> Value {
        with(state, "trusted", json!(true))
    }

    fn with(state: &TransactionState, field: &str, value: Value) -> Value {
        let mut record = service_record(state);
        record[field] = value;
        record
    }

    /// A Queue Service grant: chain-scoped, with no `expiryDate` at all.
    fn grant(binding: &Binding) -> Value {
        json!({"chainId":binding.safe.chain_id,"safe":binding.safe.safe_address,
               "delegate":binding.owner,"delegator":binding.safe.owners[0],
               "label":"Untrusted label"})
    }

    #[test]
    fn owner_mode_is_the_backwards_compatible_default() {
        let request: BindingRequest = serde_json::from_value(json!({
            "chain":"ethereum","safe_address":snapshot().safe_address
        }))
        .unwrap();
        assert_eq!(request.mode, BindingMode::Owner);
        let mut legacy_binding = serde_json::to_value(binding()).unwrap();
        legacy_binding.as_object_mut().unwrap().remove("mode");
        assert_eq!(
            serde_json::from_value::<Binding>(legacy_binding)
                .unwrap()
                .mode,
            BindingMode::Owner
        );
        let mut legacy_state =
            serde_json::to_value(state("draft", TransactionRequest::Rejection)).unwrap();
        legacy_state.as_object_mut().unwrap().remove("mode");
        let restored: TransactionState = serde_json::from_value(legacy_state).unwrap();
        assert_eq!(restored.mode, BindingMode::Owner);
        assert!(restored.delegate_signature.is_none());
        assert!(
            serde_json::from_value::<BindingRequest>(json!({
                "chain":"ethereum","safe_address":snapshot().safe_address,"mode":"automatic"
            }))
            .is_err()
        );
    }

    /// Safe's multichain Queue Service is the default queueing API, and the
    /// legacy per-chain Transaction Service is an explicit opt-in. The two
    /// differ in paths, field names and which side computes `safeTxHash`, so
    /// the binding names the API rather than the Petal inferring it from a
    /// URL a service could change.
    #[test]
    fn the_queueing_api_is_named_by_the_binding_and_defaults_to_the_queue_service() {
        let request: BindingRequest = serde_json::from_value(json!({
            "chain":"ethereum","safe_address":snapshot().safe_address,
            "transaction_service":"https://api.safe.global/queue"
        }))
        .unwrap();
        assert_eq!(request.api, ServiceApi::Queue);
        let legacy: BindingRequest = serde_json::from_value(json!({
            "chain":"ethereum","safe_address":snapshot().safe_address,
            "transaction_service":"https://api.safe.global/tx-service/eth",
            "api":"transaction_service"
        }))
        .unwrap();
        assert_eq!(legacy.api, ServiceApi::TransactionService);
        assert!(
            serde_json::from_value::<BindingRequest>(json!({
                "chain":"ethereum","safe_address":snapshot().safe_address,"api":"queue_v2"
            }))
            .is_err()
        );
        // A fresh request defaults to the Queue Service, but a stored binding
        // does not: one written without the field predates it, when the only
        // API this Petal spoke was the per-chain Transaction Service, and the
        // base it holds is a `tx-service` one. Keeping those on their original
        // API keeps their paths, their field names and the hash pin they were
        // proposed with; reading them as the Queue Service would silently
        // change all three under an unchanged base URL.
        let stored_before_the_field = json!({
            "schema":"bloom.safe.binding.v1","wallet":"owner","mode":"owner",
            "owner":"0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266","chain":"ethereum",
            "transaction_service":"https://api.safe.global/tx-service/eth",
            "safe":serde_json::to_value(snapshot()).unwrap()
        });
        let restored: Binding = serde_json::from_value(stored_before_the_field).unwrap();
        assert_eq!(restored.api, ServiceApi::TransactionService);
        assert_eq!(
            proposal(&restored, &delegate_state()).unwrap().0,
            "/api/v1/safes/0x1000000000000000000000000000000000000000/multisig-transactions/"
        );
        // The same holds for a binding older still, from before `mode`, and
        // for one bound offline with no service at all.
        for older in [
            json!({
                "schema":"bloom.safe.binding.v1","wallet":"owner","chain":"ethereum",
                "owner":"0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
                "transaction_service":"https://safe-transaction-mainnet.safe.global",
                "safe":serde_json::to_value(snapshot()).unwrap()
            }),
            json!({
                "schema":"bloom.safe.binding.v1","wallet":"owner","chain":"ethereum",
                "owner":"0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
                "safe":serde_json::to_value(snapshot()).unwrap()
            }),
        ] {
            let restored: Binding = serde_json::from_value(older).unwrap();
            assert_eq!(restored.api, ServiceApi::TransactionService);
            assert_eq!(restored.mode, BindingMode::Owner);
        }
        // Everything this build writes carries the field, on either API, so
        // the legacy default never applies to a binding made from a request.
        for api in [ServiceApi::Queue, ServiceApi::TransactionService] {
            let written = serde_json::to_value(Binding { api, ..binding() }).unwrap();
            assert_eq!(written["api"], json!(api));
            assert_eq!(serde_json::from_value::<Binding>(written).unwrap().api, api);
        }
        assert_eq!(
            serde_json::from_value::<Binding>(serde_json::to_value(legacy_binding()).unwrap())
                .unwrap()
                .api,
            ServiceApi::TransactionService
        );
        // Both hosted bases pass the base-URL check.
        for base in [
            "https://api.safe.global/queue",
            "https://api.safe.global/tx-service/eth",
        ] {
            assert_eq!(
                validate_service(Some(base.into())).unwrap(),
                Some(base.to_owned())
            );
        }
    }

    fn legacy_binding() -> Binding {
        Binding {
            api: ServiceApi::TransactionService,
            transaction_service: Some("https://api.safe.global/tx-service/eth".into()),
            ..binding()
        }
    }

    #[test]
    fn delegate_mode_requires_a_service_and_a_current_non_owner() {
        let mut delegate = delegate_binding();
        assert!(role_constraints(&delegate, &delegate.safe).is_ok());
        assert_eq!(
            bind("wallet", "1", "safe", br#"{"chain":"ethereum","safe_address":"0x4000000000000000000000000000000000000000","mode":"delegate"}"#),
            invalid("delegate mode requires a queueing service")
        );
        let mut promoted = delegate.safe.clone();
        promoted.owners.push(delegate.owner.clone());
        assert!(role_constraints(&delegate, &promoted).is_err());
        delegate.mode = BindingMode::Owner;
        assert!(role_constraints(&delegate, &delegate.safe).is_err());
        assert!(role_constraints(&binding(), &binding().safe).is_ok());
    }

    #[test]
    fn delegation_requires_matching_scope_delegate_and_a_current_owner() {
        let binding = delegate_binding();
        let api = binding.api;
        let exact = grant(&binding);
        assert!(delegate_grant_matches(
            &exact,
            &binding.owner,
            &binding.safe,
            1,
            api
        ));
        let mut global = exact.clone();
        global["safe"] = Value::Null;
        assert!(delegate_grant_matches(
            &global,
            &binding.owner,
            &binding.safe,
            1,
            api
        ));
        for field in ["safe", "delegate", "delegator"] {
            let mut foreign = exact.clone();
            foreign[field] = json!("0x5000000000000000000000000000000000000000");
            assert!(
                !delegate_grant_matches(&foreign, &binding.owner, &binding.safe, 1, api),
                "{field}"
            );
        }
        let mut removed = binding.safe.clone();
        removed.owners.remove(0);
        assert!(!delegate_grant_matches(
            &exact,
            &binding.owner,
            &removed,
            1,
            api
        ));
        let mut missing_scope = exact;
        missing_scope.as_object_mut().unwrap().remove("safe");
        assert!(!delegate_grant_matches(
            &missing_scope,
            &binding.owner,
            &binding.safe,
            1,
            api
        ));
    }

    /// One Queue Service answers for every chain, so a grant names the chain
    /// it was made for. A grant for another chain is not authority here, an
    /// all-chain grant is, and a grant naming no chain at all is refused the
    /// way a grant missing its Safe scope is rather than read as unscoped.
    #[test]
    fn a_delegation_authorizes_only_its_own_chain_or_every_chain() {
        let binding = delegate_binding();
        let matches = |grant: &Value, api| {
            delegate_grant_matches(grant, &binding.owner, &binding.safe, 1, api)
        };
        let exact = grant(&binding);
        assert_eq!(exact["chainId"], binding.safe.chain_id);
        assert!(matches(&exact, ServiceApi::Queue));

        let mut numeric = exact.clone();
        numeric["chainId"] = json!(1);
        assert!(matches(&numeric, ServiceApi::Queue));

        let mut all_chains = exact.clone();
        all_chains["chainId"] = Value::Null;
        assert!(matches(&all_chains, ServiceApi::Queue));

        for foreign in [json!("137"), json!(137), json!("1 "), json!(true)] {
            let mut other = exact.clone();
            other["chainId"] = foreign.clone();
            assert!(!matches(&other, ServiceApi::Queue), "{foreign}");
        }

        let mut unscoped = exact;
        unscoped.as_object_mut().unwrap().remove("chainId");
        assert!(!matches(&unscoped, ServiceApi::Queue));
        // The legacy service is reached per chain through its own base URL and
        // sends no chainId, so its grants stay authority for that chain.
        assert!(matches(&unscoped, ServiceApi::TransactionService));
    }

    #[test]
    fn expired_or_malformed_delegate_grants_do_not_authorize() {
        let binding = delegate_binding();
        let mut record = grant(&binding);
        let api = binding.api;
        let now = 1_735_689_600_000; // 2025-01-01T00:00:00Z
        for expiry in [
            json!("2024-12-31T23:59:59Z"),
            json!("2025-01-01T00:00:00Z"),
            json!("bad date"),
            json!(123),
        ] {
            record["expiryDate"] = expiry;
            assert!(!delegate_grant_matches(
                &record,
                &binding.owner,
                &binding.safe,
                now,
                api
            ));
        }
        record["expiryDate"] = json!("2025-01-01T01:00:01+01:00");
        assert!(delegate_grant_matches(
            &record,
            &binding.owner,
            &binding.safe,
            now,
            api
        ));
    }

    #[test]
    fn delegate_lookup_requires_one_complete_page() {
        let binding = delegate_binding();
        let mut calls = 0;
        verify_delegate_with(&binding, &binding.safe, 1, |path| {
            calls += 1;
            // No chainId filter: a chain-scoped query would hide the all-chain
            // grants that also authorize this Safe.
            assert_eq!(
                path,
                "/api/v1/delegates?delegate=0x4000000000000000000000000000000000000000&limit=100"
            );
            Ok((200, json!({"results":[grant(&binding)],"next":null})))
        })
        .unwrap();
        assert_eq!(calls, 1);
        let legacy = Binding {
            api: ServiceApi::TransactionService,
            ..binding.clone()
        };
        verify_delegate_with(&legacy, &legacy.safe, 1, |path| {
            assert_eq!(
                path,
                "/api/v2/delegates/?delegate=0x4000000000000000000000000000000000000000&limit=100"
            );
            Ok((200, json!({"results":[grant(&legacy)],"next":null})))
        })
        .unwrap();
        for response in [
            json!({"results":[grant(&binding)],"next":"https://other.example/"}),
            json!({"results":[],"next":null}),
            json!({"results":null,"next":null}),
            json!({"results":[grant(&binding)]}),
        ] {
            assert!(
                verify_delegate_with(&binding, &binding.safe, 1, |_| Ok((200, response.clone())))
                    .is_err()
            );
        }
        assert!(
            verify_delegate_with(&binding, &binding.safe, 1, |_| Ok((503, Value::Null))).is_err()
        );
    }

    #[test]
    fn delegate_drafts_cannot_confirm_execute_or_change_modes() {
        let binding = delegate_binding();
        let state = delegate_state();
        assert!(require_mode(&binding, &state, BindingMode::Delegate).is_ok());
        assert!(require_mode(&binding, &state, BindingMode::Owner).is_err());
        let mut rebound = binding.clone();
        rebound.mode = BindingMode::Owner;
        assert!(!transaction_context_matches(
            &rebound,
            &state,
            &state.snapshot
        ));
        assert!(require_mode(&rebound, &state, BindingMode::Owner).is_err());
        assert!(require_mode(&rebound, &state, BindingMode::Delegate).is_err());
    }

    #[test]
    fn an_existing_exact_delegate_proposal_is_idempotent_without_confirmation_post() {
        let binding = delegate_binding();
        let state = delegate_state();
        let mut calls = 0;
        for _ in 0..2 {
            assert_eq!(
                publish_with(&binding, &state, |method, path, body| {
                    calls += 1;
                    assert_eq!(method, "GET");
                    assert_eq!(
                        path,
                        format!("/api/v1/multisig-transactions/{}", state.safe_tx_hash)
                    );
                    assert!(body.is_empty());
                    Ok((200, service_record(&state)))
                })
                .unwrap(),
                "proposed"
            );
        }
        assert_eq!(calls, 2);
    }

    #[test]
    fn new_delegate_proposals_send_only_the_delegate_authentication_signature() {
        let binding = delegate_binding();
        let mut state = delegate_state();
        // Even an unrelated owner signature in private state is not the
        // authentication for a delegate-mode proposal.
        state.owner_signature = Some("never send this".into());
        let mut calls = vec![];
        assert_eq!(
            publish_with(&binding, &state, |method, path, body| {
                calls.push(method.to_owned());
                if method == "GET" {
                    // A creation is read back under the locally computed hash.
                    assert_eq!(
                        path,
                        format!("/api/v1/multisig-transactions/{}", state.safe_tx_hash)
                    );
                    Ok(if calls.len() == 1 {
                        (404, Value::Null)
                    } else {
                        (200, service_record(&state))
                    })
                } else {
                    assert!(!path.contains("signatures"));
                    assert_eq!(path, "/api/v1/multisig-transactions");
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(
                        body["signatures"],
                        json!([state.delegate_signature.clone().unwrap()])
                    );
                    assert_eq!(body["chainId"], state.snapshot.chain_id);
                    assert_eq!(body.get("sender"), None);
                    assert_eq!(body.get("signature"), None);
                    Ok((201, Value::Null))
                }
            })
            .unwrap(),
            "proposed"
        );
        assert_eq!(calls, ["GET", "POST", "GET"]);
    }

    /// The Queue Service computes `safeTxHash` itself and answers a creation
    /// with the new confirmations rather than the transaction, so there is no
    /// hash to pin in the request and nothing in the write to check. What it
    /// stored is proved by reading it back under the hash computed here.
    #[test]
    fn a_queue_proposal_is_read_back_under_the_locally_computed_hash() {
        let binding = delegate_binding();
        let state = delegate_state();
        let read_back = |response: (u16, Value)| {
            let mut gets = 0;
            publish_with(&binding, &state, |method, _, _| {
                if method == "GET" {
                    gets += 1;
                    Ok(if gets == 1 {
                        (404, Value::Null)
                    } else {
                        response.clone()
                    })
                } else {
                    // A creation body says nothing about the transaction.
                    Ok((201, json!([{"owner":"0x1","signature":"0x2"}])))
                }
            })
        };
        assert_eq!(
            read_back((200, service_record(&state))).unwrap(),
            "proposed"
        );
        // Nothing stored under this hash: the service kept other fields.
        assert!(read_back((404, Value::Null)).is_err());
        // Stored under this hash, but not as the transaction that was signed.
        let mut altered = service_record(&state);
        altered["value"] = json!("8");
        assert!(read_back((200, altered)).is_err());
        let mut foreign_chain = service_record(&state);
        foreign_chain["chainId"] = json!("137");
        assert!(read_back((200, foreign_chain)).is_err());
    }

    /// 409 is the Queue Service's answer for a hash it already holds, which is
    /// what a retry after a lost response gets. The record it holds must still
    /// be this transaction, and in owner mode it still needs this signature.
    #[test]
    fn a_queue_conflict_falls_back_to_the_record_the_service_already_holds() {
        let binding = delegate_binding();
        let state = delegate_state();
        let mut calls = vec![];
        assert_eq!(
            publish_with(&binding, &state, |method, _, _| {
                calls.push(method.to_owned());
                Ok(match method {
                    "GET" if calls.len() == 1 => (404, Value::Null),
                    "GET" => (200, service_record(&state)),
                    _ => (409, json!({"detail":"already exists"})),
                })
            })
            .unwrap(),
            "proposed"
        );
        assert_eq!(calls, ["GET", "POST", "GET"]);
        // A conflict over a record the service will not show is not success.
        assert!(
            publish_with(&binding, &state, |method, _, _| {
                Ok(match method {
                    "GET" => (404, Value::Null),
                    _ => (409, json!({"detail":"already exists"})),
                })
            })
            .is_err()
        );
    }

    #[test]
    fn owner_mode_still_confirms_an_existing_service_transaction() {
        let (mut binding, state) = owner_signed();
        binding.transaction_service = Some("https://safe.example".into());
        binding.api = ServiceApi::TransactionService;
        let held = confirmed_record(&state, json!([{"signature":OWNER_FIRST}]));
        let mut calls = vec![];
        assert_eq!(
            publish_with(&binding, &state, |method, path, body| {
                calls.push(method.to_owned());
                if method == "GET" {
                    Ok((200, held.clone()))
                } else {
                    assert!(path.ends_with("/confirmations/"));
                    assert_eq!(
                        serde_json::from_slice::<Value>(&body).unwrap()["signature"],
                        OWNER_FIRST
                    );
                    Ok((201, Value::Null))
                }
            })
            .unwrap(),
            "confirmed"
        );
        // The empty 201 proves nothing, so the stored confirmation is read
        // back under the locally computed hash on this service too.
        assert_eq!(calls, ["GET", "POST", "GET"]);
    }

    /// The legacy Transaction Service keeps its own paths, its single
    /// `signature`, and the `contractTransactionHash` it refuses fields that
    /// do not hash to -- so a non-null echo is checked where it stands, as one
    /// refusal more than the read-back every proposal is held to.
    #[test]
    fn the_legacy_transaction_service_keeps_its_pinned_hash_and_paths() {
        let binding = Binding {
            api: ServiceApi::TransactionService,
            transaction_service: Some("https://api.safe.global/tx-service/eth".into()),
            ..delegate_binding()
        };
        let state = delegate_state();
        assert_eq!(
            transaction_path(binding.api, &state.safe_tx_hash),
            format!("/api/v1/multisig-transactions/{}/", state.safe_tx_hash)
        );
        let (path, body) = confirmation(binding.api, &state.safe_tx_hash, "0xabc");
        assert_eq!(
            path,
            format!(
                "/api/v1/multisig-transactions/{}/confirmations/",
                state.safe_tx_hash
            )
        );
        assert_eq!(body, json!({"signature":"0xabc"}));

        let mut calls = vec![];
        assert_eq!(
            publish_with(&binding, &state, |method, path, body| {
                calls.push(method.to_owned());
                if method == "GET" {
                    Ok(if calls.len() == 1 {
                        (404, Value::Null)
                    } else {
                        (200, trusted_record(&state))
                    })
                } else {
                    assert!(path.starts_with("/api/v1/safes/"));
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(body["contractTransactionHash"], state.safe_tx_hash);
                    assert_eq!(body["sender"], binding.owner);
                    assert_eq!(body["signature"], state.delegate_signature.clone().unwrap());
                    assert_eq!(body.get("chainId"), None);
                    assert_eq!(body.get("signatures"), None);
                    Ok((201, Value::Null))
                }
            })
            .unwrap(),
            "proposed"
        );
        // A delegate proposal is still read back, because the pinned hash says
        // nothing about whether the service kept it as trusted.
        assert_eq!(calls, ["GET", "POST", "GET"]);

        // An owner-mode creation is read back too. The pinned hash commits the
        // service to the fields, but an accepted creation -- here the empty
        // body this service answers with -- says nothing about the owner
        // signature it carried, so success is the confirmation read back.
        let (owner_binding, owner) = legacy_owner_signed();
        let held = confirmed_record(&owner, json!([{"signature":OWNER_FIRST}]));
        let mut calls = vec![];
        assert_eq!(
            publish_with(&owner_binding, &owner, |method, path, body| {
                calls.push(method.to_owned());
                if method == "GET" {
                    Ok(if calls.len() == 1 {
                        (404, Value::Null)
                    } else {
                        (200, held.clone())
                    })
                } else {
                    assert!(path.starts_with("/api/v1/safes/"));
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(body["contractTransactionHash"], owner.safe_tx_hash);
                    // The hosted service refuses an address that is not EIP-55
                    // checksummed, in the path and in the body alike.
                    assert_eq!(
                        body["sender"],
                        json!(
                            address(&owner_binding.owner, "owner")
                                .unwrap()
                                .to_checksum(None)
                        )
                    );
                    assert_eq!(body["signature"], OWNER_FIRST);
                    assert_eq!(body.get("signatures"), None);
                    Ok((201, Value::Null))
                }
            })
            .unwrap(),
            "proposed"
        );
        assert_eq!(calls, ["GET", "POST", "GET"]);

        // An echo that is not this transaction still fails in place, before
        // anything is read back.
        let mut calls = vec![];
        assert!(
            publish_with(&owner_binding, &owner, |method, _, _| {
                calls.push(method.to_owned());
                Ok(if method == "GET" {
                    (404, Value::Null)
                } else {
                    (201, json!({"safeTxHash":"wrong"}))
                })
            })
            .is_err()
        );
        assert_eq!(calls, ["GET", "POST"]);
    }

    /// `owner_signed`, bound to the legacy per-chain Transaction Service.
    fn legacy_owner_signed() -> (Binding, TransactionState) {
        let (binding, state) = owner_signed();
        (
            Binding {
                api: ServiceApi::TransactionService,
                transaction_service: Some("https://api.safe.global/tx-service/eth".into()),
                ..binding
            },
            state,
        )
    }

    /// An owner-mode proposal to the legacy Transaction Service fails closed on
    /// exactly the terms a Queue one does. The service pins the hash it was
    /// sent, so the signed fields it stored are not in doubt -- but the
    /// confirmations are kept beside them, and an accepted creation shows
    /// neither. Nothing short of the record read back under the locally
    /// computed hash, holding a signature that recovers to this account, is
    /// this account's confirmation.
    #[test]
    fn a_legacy_owner_proposal_needs_this_accounts_confirmation_read_back() {
        let (binding, state) = legacy_owner_signed();
        let propose = |read_back: (u16, Value)| {
            let mut gets = 0;
            publish_with(&binding, &state, |method, path, _| {
                if method != "GET" {
                    // The creation is accepted, and answered with nothing.
                    return Ok((201, Value::Null));
                }
                gets += 1;
                assert_eq!(
                    path,
                    format!("/api/v1/multisig-transactions/{}/", state.safe_tx_hash)
                );
                // Nothing is held yet, so the proposal is sent.
                Ok(if gets == 1 {
                    (404, Value::Null)
                } else {
                    read_back.clone()
                })
            })
        };
        assert_eq!(
            propose((
                200,
                confirmed_record(&state, json!([{"signature":OWNER_FIRST}]))
            ))
            .unwrap(),
            "proposed"
        );
        // A creation the service stored while keeping none of this account's
        // signature is not a confirmed proposal, whether it holds no signature
        // at all, only another owner's, or one that cannot be recovered.
        for confirmations in [
            json!([]),
            json!([{"signature":OWNER_SECOND}]),
            json!([{"signature":"0x00"}]),
        ] {
            assert_eq!(
                propose((200, confirmed_record(&state, confirmations.clone()))),
                Err(denied(UNSTORED_CONFIRMATION)),
                "{confirmations}"
            );
        }
        // A record that carries no confirmations at all, or carries them in a
        // shape this Petal will not read, is refused rather than read as
        // holding none.
        for read_back in [
            service_record(&state),
            confirmed_record(&state, json!({})),
            confirmed_record(&state, json!([{"owner":binding.owner}])),
            confirmed_record(&state, json!([{"signature":["0x00"]}])),
        ] {
            assert!(propose((200, read_back.clone())).is_err(), "{read_back}");
        }
        // The read-back is this account's confirmation of this transaction or
        // it is nothing: a signature held against other signed fields, and a
        // read-back that cannot be had at all, both fail closed.
        let mut altered = confirmed_record(&state, json!([{"signature":OWNER_FIRST}]));
        altered["nonce"] = json!("99");
        assert!(propose((200, altered)).is_err());
        assert!(propose((404, Value::Null)).is_err());
        assert!(propose((503, json!("unavailable"))).is_err());
    }

    /// A delegate proposal only counts as published once the service holds it
    /// where owners are shown it.
    ///
    /// The Queue Service requires a signature with a creation and derives the
    /// proposer from it, so a record it holds was authenticated when it was
    /// made. The Transaction Service also stores proposals it did not
    /// authenticate, as `trusted: false`, and leaves those out of the listings
    /// owners read -- anyone who can reach the service can leave one under this
    /// hash. Reporting one of those back as this delegate's published proposal
    /// would tell the operator owners can act on something they cannot see, so
    /// the proposal is sent instead, and nothing short of `trusted: true` is
    /// taken as proof.
    #[test]
    fn a_legacy_untrusted_record_is_not_a_published_delegate_proposal() {
        let binding = Binding {
            api: ServiceApi::TransactionService,
            transaction_service: Some("https://api.safe.global/tx-service/eth".into()),
            ..delegate_binding()
        };
        let state = delegate_state();
        // Only `trusted: true` is proof; anything else, including the field
        // being absent as in a record this Petal did not propose, is not.
        assert!(proposal_is_published(&trusted_record(&state), binding.api));
        for held in [
            service_record(&state),
            with(&state, "trusted", json!(false)),
            with(&state, "trusted", json!("true")),
            with(&state, "trusted", json!(1)),
            with(&state, "trusted", Value::Null),
        ] {
            assert!(!proposal_is_published(&held, binding.api));
            // On the Queue Service the question does not arise: it holds no
            // record it did not authenticate.
            assert!(proposal_is_published(&held, ServiceApi::Queue));
        }

        // An untrusted record under this hash is not success: the delegate
        // proposal is sent, and publishing it is proved by the read-back.
        let mut calls = vec![];
        assert_eq!(
            publish_with(&binding, &state, |method, _, _| {
                calls.push(method.to_owned());
                Ok(match method {
                    "GET" if calls.len() == 1 => (200, with(&state, "trusted", json!(false))),
                    "GET" => (200, trusted_record(&state)),
                    _ => (201, Value::Null),
                })
            })
            .unwrap(),
            "proposed"
        );
        assert_eq!(calls, ["GET", "POST", "GET"]);

        // A service that keeps the proposal untrusted is a failure, not a
        // proposal reported as published.
        for after in [
            with(&state, "trusted", json!(false)),
            service_record(&state),
        ] {
            assert!(
                publish_with(&binding, &state, |method, _, _| {
                    Ok(if method == "GET" {
                        (200, after.clone())
                    } else {
                        (201, Value::Null)
                    })
                })
                .is_err()
            );
        }

        // A trusted record that already holds this proposal stays idempotent,
        // with no write at all.
        let mut calls = vec![];
        assert_eq!(
            publish_with(&binding, &state, |method, _, _| {
                calls.push(method.to_owned());
                Ok((200, trusted_record(&state)))
            })
            .unwrap(),
            "proposed"
        );
        assert_eq!(calls, ["GET"]);

        // An untrusted record whose fields are not the signed ones is refused
        // outright rather than re-proposed over.
        let mut altered = trusted_record(&state);
        altered["trusted"] = json!(false);
        altered["nonce"] = json!("99");
        assert!(publish_with(&binding, &state, |_, _, _| Ok((200, altered.clone()))).is_err());
    }

    /// The Queue Service takes a list of signatures at its own `signatures`
    /// path, and refuses a repeat confirmation from an owner it already holds
    /// one from with 409 -- the answer a retry after a lost response gets.
    /// Neither a 2xx nor a 409 is success by itself: the signature the service
    /// holds has to be recovered to this owner over this transaction.
    #[test]
    fn a_queue_confirmation_sends_a_signature_list_and_verifies_what_is_stored() {
        // `OWNER_FIRST` and `OWNER_SECOND` are those owners' signatures of the
        // hash this state holds, so a held confirmation can be recovered.
        let (binding, state) = owner_signed();
        let signature = OWNER_FIRST;
        let held = confirmed_record(&state, json!([{"signature":signature}]));

        let mut calls = vec![];
        assert_eq!(
            publish_with(&binding, &state, |method, path, body| {
                calls.push(method.to_owned());
                if method == "GET" {
                    Ok((200, held.clone()))
                } else {
                    assert_eq!(
                        path,
                        format!(
                            "/api/v1/multisig-transactions/{}/signatures",
                            state.safe_tx_hash
                        )
                    );
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(body["signatures"], json!([signature]));
                    assert_eq!(body.get("signature"), None);
                    Ok((201, json!([{"owner":binding.owner,"signature":signature}])))
                }
            })
            .unwrap(),
            "confirmed"
        );
        // The creation answer is a signature list, not the transaction, so
        // what was stored is proved by the read-back and not by the 201.
        assert_eq!(calls, ["GET", "POST", "GET"]);

        // Whatever the write answered, success is the confirmation the service
        // is read back as holding.
        let stored = |confirmations: Value, status: u16| {
            let record = confirmed_record(&state, confirmations);
            publish_with(&binding, &state, |method, _, _| {
                Ok(match method {
                    "GET" => (200, record.clone()),
                    _ => (status, json!({"detail":"already confirmed"})),
                })
            })
        };
        for status in [200, 201, 202, 409] {
            assert_eq!(
                stored(json!([{"signature":signature}]), status).unwrap(),
                "confirmed",
                "{status}"
            );
            // Nothing of ours held is not a confirmation, whether the service
            // holds no signature at all, only another owner's, or one that
            // cannot be recovered -- and a 2xx does not make it one.
            for confirmations in [
                json!([]),
                json!([{"signature":OWNER_SECOND}]),
                json!([{"signature":"0x00"}]),
            ] {
                assert!(
                    stored(confirmations.clone(), status).is_err(),
                    "{status} {confirmations}"
                );
            }
        }
    }

    /// A confirmation the service accepted but will not show back is not a
    /// confirmation. Neither is one whose read-back cannot be had at all: an
    /// accepted write whose outcome is unknown fails closed rather than
    /// reporting an owner confirmation the service may never have kept.
    #[test]
    fn an_accepted_confirmation_fails_closed_when_the_read_back_does_not_hold_it() {
        let (binding, state) = owner_signed();
        let confirm = |read_back: (u16, Value)| {
            let mut gets = 0;
            publish_with(&binding, &state, |method, _, _| {
                if method != "GET" {
                    return Ok((201, Value::Null));
                }
                gets += 1;
                Ok(if gets == 1 {
                    (200, confirmed_record(&state, json!([])))
                } else {
                    read_back.clone()
                })
            })
        };
        assert_eq!(
            confirm((
                200,
                confirmed_record(&state, json!([{"signature":OWNER_FIRST}]))
            ))
            .unwrap(),
            "confirmed"
        );
        // The record cannot be read back, or is no longer there.
        assert!(confirm((404, Value::Null)).is_err());
        assert!(confirm((503, json!("unavailable"))).is_err());
        // It is read back, but not as the transaction that was signed.
        let mut altered = confirmed_record(&state, json!([{"signature":OWNER_FIRST}]));
        altered["nonce"] = json!("99");
        assert!(confirm((200, altered)).is_err());
        // It is read back as this transaction, holding no confirmations at
        // all, or holding them in a shape this Petal will not read.
        assert!(confirm((200, service_record(&state))).is_err());
        assert!(confirm((200, confirmed_record(&state, json!({})))).is_err());
        assert!(
            confirm((
                200,
                confirmed_record(&state, json!([{"owner":binding.owner}]))
            ))
            .is_err()
        );
        assert!(
            confirm((
                200,
                confirmed_record(&state, json!([{"signature":["0x00"]}]))
            ))
            .is_err()
        );
    }

    /// An owner-mode Queue proposal carries this account's owner signature as
    /// the creation's authentication, so it is only success once the service
    /// is read back holding that confirmation. Matching signed fields do not
    /// show it: a record reads the same whether the signature was kept or
    /// dropped. Delegate mode is checked separately -- a delegate contributes
    /// no confirmation, and what it needs is a published proposal.
    #[test]
    fn an_owner_mode_queue_proposal_needs_this_accounts_confirmation_read_back() {
        let (binding, state) = owner_signed();
        let mut posts = 0;
        let propose = |read_back: Value, posts: &mut usize| {
            let mut gets = 0;
            publish_with(&binding, &state, |method, path, body| {
                if method == "GET" {
                    gets += 1;
                    // Nothing is held yet, so the proposal is sent.
                    return Ok(if gets == 1 {
                        (404, Value::Null)
                    } else {
                        (200, read_back.clone())
                    });
                }
                *posts += 1;
                // An owner-mode proposal is a creation, never a confirmation.
                assert_eq!(path, "/api/v1/multisig-transactions");
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["signatures"], json!([OWNER_FIRST]));
                // The Queue Service answers a creation with the confirmations
                // it now holds rather than with the transaction.
                Ok((
                    201,
                    json!([{"owner":binding.owner,"signature":OWNER_FIRST}]),
                ))
            })
        };
        assert_eq!(
            propose(
                confirmed_record(&state, json!([{"signature":OWNER_FIRST}])),
                &mut posts
            )
            .unwrap(),
            "proposed"
        );
        // A creation the service stored while keeping none of this account's
        // signature is not a confirmed proposal, however it answered.
        for read_back in [
            service_record(&state),
            confirmed_record(&state, json!([])),
            confirmed_record(&state, json!([{"signature":OWNER_SECOND}])),
            confirmed_record(&state, json!([{"signature":"0x00"}])),
        ] {
            assert!(
                propose(read_back.clone(), &mut posts).is_err(),
                "{read_back}"
            );
        }
        assert_eq!(posts, 5);

        // In delegate mode the same read-back needs a published proposal
        // instead, and no confirmation of its own.
        let delegate = delegate_binding();
        let delegate_state = delegate_state();
        let mut gets = 0;
        assert_eq!(
            publish_with(&delegate, &delegate_state, |method, _, _| {
                if method == "GET" {
                    gets += 1;
                    Ok(if gets == 1 {
                        (404, Value::Null)
                    } else {
                        (200, service_record(&delegate_state))
                    })
                } else {
                    Ok((201, Value::Null))
                }
            })
            .unwrap(),
            "proposed"
        );
    }

    #[test]
    fn delegate_signatures_stay_private_and_never_reduce_owner_quorum() {
        let binding = delegate_binding();
        let state = delegate_state();
        let signature = state.delegate_signature.as_ref().unwrap();
        let view = transaction_view(&state, Some("4".into()), false);
        assert_eq!(view["mode"], "delegate");
        assert!(view.get("delegate_signature").is_none());
        assert!(view.get("owner_signature").is_none());
        assert!(!view.to_string().contains(signature));
        let plan = plan_markdown(&binding, &state);
        assert!(!plan.contains(signature));
        assert!(plan.contains("Signatures Bloom holds: 0"));
        assert!(plan.contains("Still needs 2 more signature(s)"));
        assert!(plan.contains("contributes zero owner signatures"));
        assert!(plan.contains("`propose.json`"));
        let mut published = state.clone();
        published.phase = "proposed".into();
        assert!(!plan_markdown(&binding, &published).contains("write `execute.json`"));
    }

    #[test]
    fn delegate_review_preserves_brokers_exact_existing_safe_envelope() {
        let binding = delegate_binding();
        let state = delegate_state();
        let review = envelope(&binding, &state);
        assert_eq!(review.owner, binding.owner);
        assert!(!review.owners.contains(&review.owner));
        let value = serde_json::to_value(&review).unwrap();
        assert_eq!(value["schema"], "bloom.safe.review.v1");
        assert!(value.get("mode").is_none());
        assert!(value.get("delegate_signature").is_none());
        assert_eq!(
            serde_json::to_value(&review.safe_tx).unwrap(),
            serde_json::to_value(&state.safe_tx).unwrap()
        );
        assert_eq!(
            format!(
                "{:#x}",
                keccak256(
                    signing_preimage(&review.chain_id, &review.safe_address, &review.safe_tx,)
                        .unwrap()
                )
            ),
            state.safe_tx_hash
        );
    }

    #[test]
    fn safe_config_slots_match_the_deployed_contract_constants() {
        // GuardManager.GUARD_STORAGE_SLOT and
        // FallbackManager.FALLBACK_HANDLER_STORAGE_SLOT on Safe 1.3.0/1.4.1
        // are the unmodified keccak256 of their namespace strings; neither
        // uses the ERC-1967 `keccak256(...) - 1` convention.
        assert_eq!(
            format!("{:#066x}", guard_slot()),
            "0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8"
        );
        assert_eq!(
            format!("{:#066x}", fallback_slot()),
            "0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5"
        );
    }

    #[test]
    fn load_error_maps_not_found_to_minus_one_with_label() {
        let DispatchResponse::Error { code, message } =
            load_error(SdkError::Host(HostStatus::NotFound), "Safe transaction")
        else {
            panic!("expected DispatchResponse::Error");
        };
        assert_eq!(code, -1);
        assert_eq!(message, "Safe transaction not found");

        let DispatchResponse::Error { code, .. } = sdk_error(SdkError::Host(HostStatus::NotFound))
        else {
            panic!("expected DispatchResponse::Error");
        };
        assert_eq!(code, -4);
    }
}
