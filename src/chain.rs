use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;

/// Supported blockchain networks.
///
/// EVM networks use EIP-155 chain IDs. The `ethereum` feature also provides
/// conversions from Alloy's canonical `Chain` and `NamedChain` registry.
#[cfg_attr(feature = "typeshare", typeshare::typeshare)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum Chain {
    /// Ethereum mainnet.
    #[default]
    Ethereum,
    /// Ethereum Sepolia.
    EthereumTestnet,
    /// Any other EIP-155-compatible EVM chain.
    Evm(u64),
    /// Solana mainnet.
    Solana,
    /// Solana testnet/devnet.
    SolanaTestnet,
}

impl Chain {
    /// Create an EVM chain from an EIP-155 chain ID.
    ///
    /// Ethereum mainnet and Sepolia are normalized to the legacy variants to
    /// preserve backwards compatibility.
    pub const fn evm(chain_id: u64) -> Self {
        match chain_id {
            1 => Self::Ethereum,
            11155111 => Self::EthereumTestnet,
            id => Self::Evm(id),
        }
    }

    /// Resolve a SIWX chain ID into a supported chain.
    pub const fn from_chain_id(chain_id: u64) -> Self {
        match chain_id {
            101 => Self::Solana,
            102 => Self::SolanaTestnet,
            id => Self::evm(id),
        }
    }

    /// Get the network's chain ID.
    pub const fn chain_id(&self) -> u64 {
        match self {
            Self::Ethereum => 1,
            Self::EthereumTestnet => 11155111,
            Self::Evm(chain_id) => *chain_id,
            Self::Solana => 101,
            Self::SolanaTestnet => 102,
        }
    }

    /// Get the human-readable name of the chain.
    pub fn name(&self) -> Cow<'static, str> {
        match self {
            Self::Ethereum => Cow::Borrowed("Ethereum"),
            Self::EthereumTestnet => Cow::Borrowed("Ethereum Sepolia"),
            Self::Evm(chain_id) => {
                #[cfg(feature = "ethereum")]
                {
                    Cow::Owned(alloy_chains::Chain::from_id(*chain_id).to_string())
                }
                #[cfg(not(feature = "ethereum"))]
                {
                    Cow::Owned(format!("EVM ({chain_id})"))
                }
            }
            Self::Solana => Cow::Borrowed("Solana"),
            Self::SolanaTestnet => Cow::Borrowed("Solana Testnet"),
        }
    }

    /// Get the chain-family prefix used in SIWX messages.
    pub const fn prefix(&self) -> &'static str {
        if self.is_evm() {
            "Ethereum"
        } else {
            "Solana"
        }
    }

    /// Check whether this is an EIP-155-compatible EVM chain.
    pub const fn is_evm(&self) -> bool {
        matches!(self, Self::Ethereum | Self::EthereumTestnet | Self::Evm(_))
    }

    /// Check whether this is a Solana chain.
    pub const fn is_solana(&self) -> bool {
        matches!(self, Self::Solana | Self::SolanaTestnet)
    }

    /// Returns whether both chains belong to the same protocol family.
    pub const fn same_family(&self, other: Self) -> bool {
        (self.is_evm() && other.is_evm()) || (self.is_solana() && other.is_solana())
    }

    /// Check if this chain supports EIP-191 personal signatures.
    pub const fn supports_eip191(&self) -> bool {
        self.is_evm()
    }

    /// Check if this chain supports smart contract wallets.
    pub const fn supports_smart_contracts(&self) -> bool {
        self.is_evm()
    }

    /// Get the address validation regex pattern.
    pub const fn address_pattern(&self) -> &'static str {
        if self.is_evm() {
            r"^0x[a-fA-F0-9]{40}$"
        } else {
            r"^[1-9A-HJ-NP-Za-km-z]{32,44}$"
        }
    }

    /// Return the equivalent Alloy chain when this is an EVM chain.
    #[cfg(feature = "ethereum")]
    pub fn as_evm_chain(&self) -> Option<alloy_chains::Chain> {
        self.is_evm()
            .then(|| alloy_chains::Chain::from_id(self.chain_id()))
    }
}

#[cfg(feature = "ethereum")]
impl From<alloy_chains::NamedChain> for Chain {
    fn from(chain: alloy_chains::NamedChain) -> Self {
        Self::evm(chain as u64)
    }
}

#[cfg(feature = "ethereum")]
impl From<alloy_chains::Chain> for Chain {
    fn from(chain: alloy_chains::Chain) -> Self {
        Self::evm(chain.id())
    }
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_properties() {
        assert_eq!(Chain::Ethereum.chain_id(), 1);
        assert_eq!(Chain::Ethereum.name(), "Ethereum");
        assert_eq!(Chain::Ethereum.prefix(), "Ethereum");
        assert!(Chain::Ethereum.supports_eip191());
        assert!(Chain::Ethereum.supports_smart_contracts());

        let polygon = Chain::evm(137);
        assert_eq!(polygon.chain_id(), 137);
        assert_eq!(polygon.prefix(), "Ethereum");
        assert!(polygon.is_evm());
        assert!(polygon.supports_eip191());

        assert_eq!(Chain::Solana.chain_id(), 101);
        assert_eq!(Chain::Solana.name(), "Solana");
        assert_eq!(Chain::Solana.prefix(), "Solana");
        assert!(Chain::Solana.is_solana());
        assert!(!Chain::Solana.supports_eip191());
        assert!(!Chain::Solana.supports_smart_contracts());
    }

    #[test]
    fn test_chain_display() {
        assert_eq!(Chain::Ethereum.to_string(), "Ethereum");
        assert_eq!(Chain::Solana.to_string(), "Solana");
    }

    #[cfg(feature = "ethereum")]
    #[test]
    fn test_alloy_chain_conversions() {
        use alloy_chains::NamedChain;

        assert_eq!(Chain::from(NamedChain::Mainnet), Chain::Ethereum);
        assert_eq!(Chain::from(NamedChain::Sepolia), Chain::EthereumTestnet);
        assert_eq!(Chain::from(NamedChain::Polygon), Chain::Evm(137));
        assert_eq!(Chain::from(NamedChain::Base), Chain::Evm(8453));
        assert_eq!(Chain::from(NamedChain::Arbitrum), Chain::Evm(42161));
    }
}
