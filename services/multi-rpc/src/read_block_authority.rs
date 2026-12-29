//! Governed request bounds, independent of the provider qualification sample.
//! This narrows admitted reads; it grants no identity, method or CIGL permission.
use crate::{provider_probe::HashPinnedCallProbePlan, route_witness::ChainAnchor};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum ReadBlockAuthority {
    Pinned {
        block_number: String,
        block_hash: Digest,
        state_root: Digest,
    },
    CanonicalRange {
        minimum_block: String,
        maximum_block: String,
    },
}

fn number(value: &str) -> RuntimeResult<u64> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| RuntimeError::InvalidInput)?;
    if parsed.to_string() != value {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(parsed)
}

impl ReadBlockAuthority {
    pub fn legacy(plan: &HashPinnedCallProbePlan) -> Self {
        Self::Pinned {
            block_number: plan.block_number.to_string(),
            block_hash: plan.block_hash.clone(),
            state_root: plan.state_root.clone(),
        }
    }

    pub fn validate(&self) -> RuntimeResult<()> {
        match self {
            Self::Pinned { block_number, .. } => number(block_number).map(drop),
            Self::CanonicalRange {
                minimum_block,
                maximum_block,
            } if number(minimum_block)? <= number(maximum_block)? => Ok(()),
            _ => Err(RuntimeError::InvalidInput),
        }
    }

    pub fn require_number(&self, selected: u64) -> RuntimeResult<()> {
        self.validate()?;
        let admitted = match self {
            Self::Pinned { block_number, .. } => selected == number(block_number)?,
            Self::CanonicalRange {
                minimum_block,
                maximum_block,
            } => (number(minimum_block)?..=number(maximum_block)?).contains(&selected),
        };
        if admitted {
            Ok(())
        } else {
            Err(RuntimeError::Denied)
        }
    }

    pub fn require_anchor(&self, chain_id: u64, anchor: &ChainAnchor) -> RuntimeResult<()> {
        if chain_id != anchor.chain_id {
            return Err(RuntimeError::GenerationMismatch);
        }
        self.require_number(anchor.block_number)?;
        if let Self::Pinned {
            block_hash,
            state_root,
            ..
        } = self
            && (block_hash != &anchor.block_hash || state_root != &anchor.state_root)
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
