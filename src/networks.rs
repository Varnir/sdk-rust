//! The networks Varnir settles on, as the ledger names them.

/// One network, as the ledger names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chain {
    /// The short name a caller passes: `"niles"`, `"sep"`, `"tbnb"`.
    pub alias: &'static str,
    /// What the ledger and the contracts use. Case is significant and NOT
    /// uniform - `"TRX-NILE"` is upper, `"tBNB"` is mixed - so it is stored
    /// rather than derived from the alias.
    pub ledger_code: &'static str,
    pub native_decimals: u32,
    pub native_symbol: &'static str,
    /// The pool the pregen wallet claim draws from. NOT the native symbol:
    /// every EVM chain shares one `eth` pool because one secp256k1 key gives
    /// the same address on all of them, while Tron derives its own.
    pub pool_symbol: &'static str,
    /// Held back from a native-asset send so the resulting L1 transaction can
    /// pay for itself, in smallest units.
    pub native_send_gas_reserve: &'static str,
}

/// The network registry, copied in from `@varnir/network-codes` by
/// `copy-vectors.sh` (the same bytes as
/// `tests/vectors/networks.json`; a test checks they have
/// not drifted).
pub const NETWORKS_JSON: &str = include_str!("networks.json");

#[derive(serde::Deserialize)]
struct RegistryDoc {
    networks: Vec<RegistryNetwork>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistryNetwork {
    canonical: String,
    ledger: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    aliases: Vec<String>,
    family: String,
    enabled: bool,
    environment: String,
    native_symbol: String,
    native_decimals: u32,
    native_gas_reserve: String,
    pool: Option<RegistryPool>,
}

#[derive(serde::Deserialize)]
struct RegistryPool {
    symbol: String,
}

/// Builds the chain table from a networks.json document: every enabled testnet
/// entry with a pregen pool (generate.ts's rule), in registry order - the same rule as the TypeScript
/// reference. The strings are leaked once so [`Chain`] keeps its
/// `&'static str` fields and stays `Copy`.
pub fn chains_from_registry(json: &str) -> Result<Vec<Chain>, serde_json::Error> {
    let doc: RegistryDoc = serde_json::from_str(json)?;
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    Ok(doc
        .networks
        .into_iter()
        .filter(|n| n.enabled && n.environment == "testnet")
        .filter_map(|n| {
            let pool = n.pool?;
            Some(Chain {
                alias: leak(n.canonical),
                ledger_code: leak(n.ledger),
                native_decimals: n.native_decimals,
                native_symbol: leak(n.native_symbol),
                pool_symbol: leak(pool.symbol),
                native_send_gas_reserve: leak(n.native_gas_reserve),
            })
        })
        .collect())
}

/// The chain table, read once from the embedded network registry rather than
/// written out by hand, and gated by the shared golden vectors - which is
/// what stops this drifting into a sixth spelling of the same table.
pub fn chains() -> &'static [Chain] {
    static CHAINS: std::sync::OnceLock<Vec<Chain>> = std::sync::OnceLock::new();
    CHAINS.get_or_init(|| {
        chains_from_registry(NETWORKS_JSON).expect("embedded networks.json is readable")
    })
}

/// Resolves an alias or a ledger code, either case.
pub fn chain_config(name_or_code: &str) -> Option<Chain> {
    let key = name_or_code.trim();
    chains()
        .iter()
        .find(|c| c.alias.eq_ignore_ascii_case(key) || c.ledger_code.eq_ignore_ascii_case(key))
        .copied()
}

/// Maps an alias or a ledger code to the ledger's own spelling.
///
/// An unknown value is UPPER-CASED and returned rather than rejected. That
/// matches every other Varnir SDK: a network the table has not learned yet
/// should reach the ledger and be refused there, by the component that
/// actually knows what exists, rather than blocked here by a stale table.
pub fn to_ledger_code(name_or_code: &str) -> String {
    chain_config(name_or_code)
        .map(|c| c.ledger_code.to_string())
        .unwrap_or_else(|| name_or_code.trim().to_uppercase())
}

/// A registry network found by [`registry_entry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryInfo {
    pub canonical: String,
    pub family: String,
}

/// Finds ANY registry network, enabled or not, by canonical code, ledger code
/// or alias (case-insensitive).
pub fn registry_entry(name_or_code: &str) -> Option<RegistryInfo> {
    network_facts(name_or_code).map(|n| RegistryInfo { canonical: n.canonical, family: n.family })
}

/// What the deposit minimum reads of a registry network (`@varnir/network-codes`
/// `tryNetworkFacts`): any network, enabled or not.
#[derive(Debug, Clone)]
pub(crate) struct NetworkFacts {
    pub canonical: String,
    /// The human label (`"Tron Nile"`).
    pub label: String,
    pub family: String,
    pub environment: String,
    pub native_symbol: String,
    pub native_decimals: u32,
}

/// [`NetworkFacts`] by canonical code, ledger code or alias (case-insensitive).
pub(crate) fn network_facts(name_or_code: &str) -> Option<NetworkFacts> {
    let doc: RegistryDoc = serde_json::from_str(NETWORKS_JSON).ok()?;
    let want = name_or_code.trim();
    doc.networks
        .into_iter()
        .find(|n| {
            n.canonical.eq_ignore_ascii_case(want)
                || n.ledger.eq_ignore_ascii_case(want)
                || n.aliases.iter().any(|a| a.eq_ignore_ascii_case(want))
        })
        .map(|n| NetworkFacts {
            canonical: n.canonical,
            label: n.label,
            family: n.family,
            environment: n.environment,
            native_symbol: n.native_symbol,
            native_decimals: n.native_decimals,
        })
}

/// The family of ANY registry network, enabled or not: `"evm"`, `"tron"`,
/// `"solana"` or `"bitcoin"`. `None` for a code the registry does not carry.
/// Unlike [`chain_config`] it reads the whole registry, so a disabled network
/// such as `"btc-testnet4"` still answers.
pub fn network_family(name_or_code: &str) -> Option<String> {
    registry_entry(name_or_code).map(|n| n.family)
}
