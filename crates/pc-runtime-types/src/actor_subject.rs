//! Stable runtime subjects shared by policy, broker ownership and admitted
//! transaction viewers. Names and wallet addresses never substitute for these.
use crate::{RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum ActorSubject {
    #[serde(rename_all = "camelCase")]
    Human { identity_subject_id: String },
    #[serde(rename_all = "camelCase")]
    Workload { workload_id: String },
}
impl ActorSubject {
    pub fn validate(&self) -> RuntimeResult<()> {
        let id = match self {
            Self::Human {
                identity_subject_id,
            } => Some(identity_subject_id.as_str()),
            Self::Workload { workload_id } => workload_id.strip_prefix("urn:openpc:workload:"),
        }
        .ok_or(RuntimeError::InvalidInput)?;
        let parsed = uuid::Uuid::try_parse(id).map_err(|_| RuntimeError::InvalidInput)?;
        if parsed.get_version_num() != 7
            || parsed.get_variant() != uuid::Variant::RFC4122
            || parsed.to_string() != id
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }
}
