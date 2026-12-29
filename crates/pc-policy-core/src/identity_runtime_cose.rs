//! ES256 verification for Identity runtime authority artifacts.
use crate::pc_cbor_1;
use crate::runtime_wire::{
    Profile, decode,
    fields::{map, uint},
};
use ciborium::value::Value;
use pc_runtime_types::{RuntimeError, RuntimeResult};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sha2::{Digest as _, Sha256};

const SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const PURPOSE: &str = "pc.cose.identity-runtime.v2";

fn schema(profile: Profile) -> RuntimeResult<u64> {
    match profile {
        Profile::IdentityAssertion => Ok(3002),
        Profile::IdentityActorProjection => Ok(3003),
        Profile::IdentitySnapshot => Ok(3004),
        Profile::IdentityProfile => Ok(3010),
        _ => Err(RuntimeError::InvalidAuthorization),
    }
}

#[derive(Clone)]
pub struct IdentityRuntimeVerifier {
    point: [u8; 65],
    spki: Vec<u8>,
}

impl IdentityRuntimeVerifier {
    pub fn from_spki_der(bytes: &[u8]) -> RuntimeResult<Self> {
        let point: [u8; 65] = bytes
            .strip_prefix(SPKI_PREFIX)
            .ok_or(RuntimeError::InvalidAuthorization)?
            .try_into()
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        if point[0] != 4 {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(Self {
            point,
            spki: bytes.to_vec(),
        })
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.point
    }

    pub fn verify(&self, profile: Profile, cose: &[u8], maximum: usize) -> RuntimeResult<Vec<u8>> {
        let schema = schema(profile)?;
        let kid = format!(
            "sha256:{}",
            Sha256::digest(&self.spki)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        let header = pc_cbor_1(&map(vec![
            (1, Value::Integer((-7).into())),
            (2, Value::Array([100, 101, 102, 103].map(uint).to_vec())),
            (3, Value::Text("application/pc+cbor".into())),
            (4, Value::Bytes(kid.into_bytes())),
            (100, uint(schema)),
            (101, uint(2)),
            (102, Value::Text(PURPOSE.into())),
            (103, uint(2)),
        ]));
        let decoded = decode(cose.strip_prefix(&[0xd2]).unwrap_or(cose), maximum + 1024)?;
        let fields = decoded
            .as_array()
            .filter(|items| items.len() == 4)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let actual_header = fields[0]
            .as_bytes()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if actual_header.as_slice() != header || fields[1] != Value::Map(vec![]) {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let payload = fields[2]
            .as_bytes()
            .filter(|value| value.len() <= maximum + 32)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let signature = fields[3]
            .as_bytes()
            .filter(|value| value.len() == 64)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let structure = pc_cbor_1(&Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(header),
            Value::Bytes([b"pcplane:cose-sign1:v2\0".as_slice(), PURPOSE.as_bytes()].concat()),
            Value::Bytes(payload.to_vec()),
        ]));
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, self.point)
            .verify(&structure, signature)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        let envelope = decode(payload, maximum + 32)?;
        let contents = envelope
            .as_map()
            .filter(|items| items.len() == 4)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if contents[0] != (uint(0), uint(1))
            || contents[1] != (uint(1), uint(schema))
            || contents[2] != (uint(2), uint(2))
            || contents[3].0 != uint(3)
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let decoded_payload = pc_cbor_1(&contents[3].1);
        if decoded_payload.len() > maximum {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(decoded_payload)
    }
}
