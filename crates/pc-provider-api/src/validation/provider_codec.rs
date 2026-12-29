//! V1 keeps its original preimage. Stateful event sources use an explicit V2
//! schema/purpose envelope; a bare historical V1 payload cannot gain WS meaning.
use super::*;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProviderProfileV2 {
    schema_id: u32,
    schema_version: String,
    purpose: String,
    profile: ProviderProfileV1,
}

pub fn encode_provider_profile_pc_cbor(
    profile: &ProviderProfileV1,
) -> Result<Vec<u8>, ProviderContractError> {
    if profile.idempotency != IdempotencyClass::StatefulSession {
        return encode_canonical_cbor(profile, "provider profile PC-CBOR");
    }
    if profile.profile_version != STATEFUL_PROVIDER_PROFILE_VERSION {
        return Err(invalid("event provider version"));
    }
    encode_canonical_cbor(
        &ProviderProfileV2 {
            schema_id: PROVIDER_PROFILE_V2_IDENTITY.numeric_schema_id,
            schema_version: PROVIDER_PROFILE_V2_SCHEMA_VERSION.into(),
            purpose: PROVIDER_PROFILE_V2_IDENTITY.purpose_separator.into(),
            profile: profile.clone(),
        },
        "provider profile V2 PC-CBOR",
    )
}

pub fn decode_provider_profile_pc_cbor(
    bytes: &[u8],
) -> Result<ProviderProfileV1, ProviderContractError> {
    if let Ok(envelope) =
        decode_canonical_cbor::<ProviderProfileV2>(bytes, "provider profile V2 PC-CBOR")
    {
        if provider_schema_identity_exact(
            envelope.schema_id,
            &envelope.schema_version,
            &envelope.purpose,
        ) != Some(PROVIDER_PROFILE_V2_IDENTITY)
            || envelope.profile.profile_version != STATEFUL_PROVIDER_PROFILE_VERSION
            || envelope.profile.idempotency != IdempotencyClass::StatefulSession
        {
            return Err(invalid("provider profile V2 identity"));
        }
        return Ok(envelope.profile);
    }
    let profile: ProviderProfileV1 = decode_canonical_cbor(bytes, "provider profile PC-CBOR")?;
    if profile.idempotency == IdempotencyClass::StatefulSession {
        return Err(invalid("stateful meaning under V1 identity"));
    }
    Ok(profile)
}
