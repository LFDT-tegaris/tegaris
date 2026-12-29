use super::{release::ReadVersions, viewer_proof::ExplorerViewer};
use base64ct::{Base64UrlUnpadded, Encoding};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const KEY_BYTES: usize = 32;
const CURSOR_DOMAIN: &[u8] = b"openpc-explorer-reader-v3-cursor";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagingError {
    RestartPage,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum PagePosition {
    Contract { address: [u8; 20] },
    Event { visible_offset: u64 },
}

pub struct PageContext<'a> {
    pub viewer: &'a ExplorerViewer,
    pub target_id: Uuid,
    pub query_digest: [u8; 32],
    pub versions: ReadVersions,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PageBinding {
    authorization_id: [u8; 16],
    participant_id: [u8; 16],
    privacy_domain_id: [u8; 16],
    target_id: [u8; 16],
    installation_binding: [u8; 32],
    query_digest: [u8; 32],
    versions: ReadVersions,
}

impl From<&PageContext<'_>> for PageBinding {
    fn from(context: &PageContext<'_>) -> Self {
        Self {
            authorization_id: context.viewer.authorization_id.into_bytes(),
            participant_id: context.viewer.participant_id.into_bytes(),
            privacy_domain_id: context.viewer.privacy_domain_id.into_bytes(),
            target_id: context.target_id.into_bytes(),
            installation_binding: context.viewer.installation_binding,
            query_digest: context.query_digest,
            versions: context.versions,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PageCursor {
    binding: PageBinding,
    position: PagePosition,
}

/// Owned by one serving reader. A restart requires a new page. Proof renewal
/// in the same authorization can continue while the decision inputs match.
pub struct ExplorerPaging {
    key: LessSafeKey,
    history_key: hmac::Key,
    random: SystemRandom,
}

impl ExplorerPaging {
    pub fn new() -> Result<Self, PagingError> {
        let random = SystemRandom::new();
        let mut key = [0; KEY_BYTES];
        random
            .fill(&mut key)
            .map_err(|_| PagingError::Unavailable)?;
        let key = UnboundKey::new(&AES_256_GCM, &key).map_err(|_| PagingError::Unavailable)?;
        Ok(Self {
            key: LessSafeKey::new(key),
            history_key: hmac::Key::generate(hmac::HMAC_SHA256, &random)
                .map_err(|_| PagingError::Unavailable)?,
            random,
        })
    }

    /// Discovery and batch authorization for the same history query both use
    /// this value. It neither exposes the version inputs nor grants a read.
    pub fn history_revision(&self, context: &PageContext<'_>) -> Result<String, PagingError> {
        let bytes = serde_json::to_vec(&PageBinding::from(context))
            .map_err(|_| PagingError::Unavailable)?;
        Ok(Base64UrlUnpadded::encode_string(
            hmac::sign(&self.history_key, &bytes).as_ref(),
        ))
    }

    pub fn verify_history_revision(
        &self,
        context: &PageContext<'_>,
        revision: &str,
    ) -> Result<(), PagingError> {
        if revision.len() != Base64UrlUnpadded::encoded_len(&[0; KEY_BYTES]) {
            return Err(PagingError::RestartPage);
        }
        let tag = Base64UrlUnpadded::decode_vec(revision).map_err(|_| PagingError::RestartPage)?;
        if Base64UrlUnpadded::encode_string(&tag) != revision {
            return Err(PagingError::RestartPage);
        }
        let bytes = serde_json::to_vec(&PageBinding::from(context))
            .map_err(|_| PagingError::Unavailable)?;
        hmac::verify(&self.history_key, &bytes, &tag).map_err(|_| PagingError::RestartPage)
    }

    pub fn issue(
        &self,
        context: &PageContext<'_>,
        position: PagePosition,
    ) -> Result<String, PagingError> {
        let mut nonce = [0; NONCE_LEN];
        self.random
            .fill(&mut nonce)
            .map_err(|_| PagingError::Unavailable)?;
        let mut body = serde_json::to_vec(&PageCursor {
            binding: context.into(),
            position,
        })
        .map_err(|_| PagingError::Unavailable)?;
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(CURSOR_DOMAIN),
                &mut body,
            )
            .map_err(|_| PagingError::Unavailable)?;
        let mut token = Vec::with_capacity(nonce.len() + body.len());
        token.extend_from_slice(&nonce);
        token.extend_from_slice(&body);
        let encoded = Base64UrlUnpadded::encode_string(&token);
        if encoded.len() > super::read_request::MAXIMUM_CURSOR_BYTES {
            return Err(PagingError::Unavailable);
        }
        Ok(encoded)
    }

    pub fn read(
        &self,
        context: &PageContext<'_>,
        encoded: &str,
    ) -> Result<PagePosition, PagingError> {
        if encoded.len() > super::read_request::MAXIMUM_CURSOR_BYTES {
            return Err(PagingError::RestartPage);
        }
        let mut token =
            Base64UrlUnpadded::decode_vec(encoded).map_err(|_| PagingError::RestartPage)?;
        if token.len() <= NONCE_LEN || Base64UrlUnpadded::encode_string(&token) != encoded {
            return Err(PagingError::RestartPage);
        }
        let (nonce, body) = token.split_at_mut(NONCE_LEN);
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| PagingError::RestartPage)?;
        let clear = self
            .key
            .open_in_place(nonce, Aad::from(CURSOR_DOMAIN), body)
            .map_err(|_| PagingError::RestartPage)?;
        let cursor: PageCursor =
            serde_json::from_slice(clear).map_err(|_| PagingError::RestartPage)?;
        if cursor.binding != context.into() {
            return Err(PagingError::RestartPage);
        }
        Ok(cursor.position)
    }
}
