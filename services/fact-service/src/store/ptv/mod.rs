//! Existing Fact transaction/capability/publication owners retain custody.
//! This module adds exact hash indexing, not another Fact store or broadcaster.
use super::*;
use crate::{PtvShardArtifact, source_authority::AuthorizedPtvPublication};
use pc_facts_core::{
    PTV_SCHEMA_DIGEST_V2, PTV_TRANSACTION_INDEX_PURPOSE, PTV_TRANSACTION_INDEX_SCHEMA_ID,
    ptv_index::{PtvIndexEntry, PtvTransactionIndex},
};
use std::collections::BTreeMap;
mod admission;
mod coverage;
mod reads;
mod receipt;
mod reconciliation;
mod record;
mod retained;
mod writes;
pub(crate) use retained::RetainedPtvSource;

impl FactStore {
    pub(crate) async fn ptv_index_due(
        &self,
        scope: &pc_facts_core::ptv_index::PtvIndexScope,
        covered: bool,
        source_digest: &str,
    ) -> Result<bool, FactStoreError> {
        scope.validate()?;
        let mut tx = self.pool.begin().await?;
        set_context(&mut tx, &scope.participant_id, &scope.privacy_domain_id).await?;
        let due = reads::index_due(&mut tx, scope, covered, source_digest).await?;
        tx.rollback().await?;
        Ok(due)
    }
    pub(crate) async fn publish_ptv_index(
        &self,
        source: &mut AuthorizedPtvPublication,
        signer: &PurposeBoundFactSigner,
        proof: Option<(
            coverage::CoveragePlan,
            crate::source_authority::CoverageObservation,
        )>,
    ) -> Result<(), FactStoreError> {
        source
            .confirm_live()
            .await
            .map_err(|_| FactStoreError::Lifecycle)?;
        let scope = source.scope.clone();
        let mut tx = self.pool.begin().await?;
        set_context(&mut tx, &scope.participant_id, &scope.privacy_domain_id).await?;
        writes::lock_scope(&mut tx, &scope).await?;
        let now = reads::now_ms(&mut tx).await?;
        let (sequence, predecessor) = reads::head(&mut tx, &scope).await?;
        let incremental = proof
            .as_ref()
            .is_some_and(|(plan, _)| plan.previous.is_some());
        let rows = reads::transactions(&mut tx, &scope, incremental).await?;
        if rows.len() > pc_facts_core::ptv_index::MAX_COVERED_ENTRIES
            || (proof.is_none() && rows.len() > 4096)
        {
            return Err(FactStoreError::Lifecycle);
        }
        let verifier = signer.verifier();
        let mut entries = Vec::with_capacity(rows.len());
        let mut artifacts = BTreeMap::new();
        let mut expiry = source.expires_at_ms;
        if (source.profile.version == 2) != proof.is_some() {
            return Err(FactStoreError::Lifecycle);
        }
        if let Some((plan, observed)) = &proof {
            observed.require_same_source(source)?;
            if plan.predecessor != predecessor || plan.entries.len() != rows.len() {
                return Err(FactStoreError::PtvPredecessorChanged);
            }
            expiry = expiry.min(observed.expires);
        }
        for row in rows {
            let candidate: String = row.try_get("candidate_id")?;
            let original = super::signed_record::load(
                &mut tx,
                &scope.participant_id,
                &scope.privacy_domain_id,
                &candidate,
            )
            .await?;
            let record = super::signed_record::verify(
                &original,
                &verifier,
                &scope.participant_id,
                &scope.privacy_domain_id,
            )?
            .ok_or(FactStoreError::Lifecycle)?;
            let manifest_cose: Vec<u8> = row.try_get("shard_cose_sign1")?;
            let content = crate::signing::shard::content_bytes(&[original.try_get("cose_sign1")?])?;
            let shard = verifier.verify_shard_cose(&manifest_cose)?;
            verifier.verify_local_facts(&shard, &content)?;
            let entry = PtvIndexEntry {
                transaction_hash: row.try_get("transaction_hash")?,
                runtime_binding_id: row.try_get("runtime_binding_id")?,
                fact_id: record.identity.fact_id.clone(),
                fact_digest: record.identity.local_fact_digest.clone(),
                shard_manifest_digest: crate::signing::shard::digest_text(&pc_facts_core::sha256(
                    &manifest_cose,
                )),
                shard_content_digest: crate::signing::shard::digest_text(shard.shard_digest()),
                canonical_generation: record.identity.canonical_generation,
            };
            if !entry.matches(&scope, &record)
                || original.try_get::<String, _>("lifecycle_state")? != "FINALIZED"
                || !row.try_get::<bool, _>("ready")?
                || row.try_get::<bool, _>("conflicting")?
            {
                return Err(FactStoreError::Lifecycle);
            }
            let (start, end) = record.temporal_millis()?;
            if start > now as i64 || (proof.is_none() && end <= now as i64) {
                return Err(FactStoreError::Lifecycle);
            }
            if let Some((plan, _)) = &proof {
                if plan.entries.get(&entry.transaction_hash) != Some(&entry.fact_digest) {
                    return Err(FactStoreError::PtvPredecessorChanged);
                }
            } else {
                expiry = expiry.min(u64::try_from(end).map_err(|_| FactStoreError::Lifecycle)?);
            }
            artifacts.insert(
                entry.shard_manifest_digest.clone(),
                (manifest_cose, content),
            );
            entries.push(entry);
        }
        if expiry <= now {
            return Err(FactStoreError::Lifecycle);
        }
        let mut claims = PtvTransactionIndex {
            coverage: None,
            schema_id: PTV_TRANSACTION_INDEX_SCHEMA_ID,
            schema_version: pc_runtime_types::ptv_fact_schema::PTV_SCHEMA_VERSION.into(),
            schema_digest: crate::signing::shard::digest_text(&*PTV_SCHEMA_DIGEST_V2),
            purpose: PTV_TRANSACTION_INDEX_PURPOSE.into(),
            scope,
            publication_id: uuid::Uuid::now_v7().to_string(),
            sequence,
            predecessor_digest: predecessor,
            source_digest: source.source_digest.clone(),
            entries_digest: if proof.is_some() {
                String::new()
            } else {
                PtvTransactionIndex::entries_digest(&entries)?
            },
            entries,
            not_before_ms: now,
            expires_at_ms: expiry,
            max_age_ms: expiry - now,
            signer_key_id: signer.record_key_id()?,
        };
        let mut pages = BTreeMap::new();
        if let Some((plan, mut observed)) = proof {
            use pc_runtime_types::ptv_fact_schema::{
                PTV_COVERED_INDEX_PURPOSE, PTV_COVERED_INDEX_SCHEMA_ID,
            };
            let mut directory = BTreeMap::<String, Vec<String>>::new();
            if let Some(previous) = plan.previous {
                let mut by_hash: BTreeMap<_, _> = claims
                    .entries
                    .drain(..)
                    .map(|e| (e.transaction_hash.clone(), e))
                    .collect();
                let changed = by_hash
                    .keys()
                    .map(|hash| hash[..5].to_string())
                    .collect::<std::collections::BTreeSet<_>>();
                let old=sqlx::query("select prefix,entry_count,encode(page_digest,'hex') id,
                    case when prefix=any($6::text[]) then payload end body from facts.ptv_index_page
                    where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3 and chain_id=$4::text::numeric
                    and page_digest in (select decode(substr(id,8),'hex') from unnest($5::text[]) id)")
                    .bind(&claims.scope.participant_id).bind(&claims.scope.privacy_domain_id).bind(&claims.scope.runtime_target_id)
                    .bind(claims.scope.chain_id.to_string()).bind(&previous.pages).bind(changed.into_iter().collect::<Vec<_>>())
                    .fetch_all(&mut *tx).await?;
                let prior = old
                    .into_iter()
                    .map(|r| Ok((format!("sha256:{}", r.try_get::<String, _>("id")?), r)))
                    .collect::<Result<BTreeMap<_, _>, sqlx::Error>>()?;
                for digest in previous.pages {
                    let row = prior.get(&digest).ok_or(FactStoreError::Lifecycle)?;
                    if let Some(bytes) = row.try_get::<Option<Vec<u8>>, _>("body")? {
                        if crate::signing::shard::digest_text(&pc_facts_core::sha256(&bytes))
                            != digest
                        {
                            return Err(FactStoreError::Lifecycle);
                        }
                        let old: Vec<PtvIndexEntry> = serde_json::from_slice(&bytes)
                            .map_err(|_| FactStoreError::Lifecycle)?;
                        for item in old {
                            by_hash.entry(item.transaction_hash.clone()).or_insert(item);
                        }
                    } else {
                        directory
                            .entry(row.try_get("prefix")?)
                            .or_default()
                            .push(digest);
                        observed.claims.entry_count +=
                            usize::try_from(row.try_get::<i32, _>("entry_count")?)
                                .map_err(|_| FactStoreError::Lifecycle)?;
                    }
                }
                claims.entries = by_hash.into_values().collect();
            }
            observed.claims.entry_count += claims.entries.len();
            for (digest, bytes) in pc_facts_core::ptv_index::index_pages(&claims.entries)? {
                let group: Vec<PtvIndexEntry> =
                    serde_json::from_slice(&bytes).map_err(|_| FactStoreError::Lifecycle)?;
                directory
                    .entry(group[0].transaction_hash[..5].to_owned())
                    .or_default()
                    .push(digest);
                let id = pc_runtime_types::Digest::of(&bytes);
                sqlx::query("insert into facts.ptv_index_page(participant_id,privacy_domain_id,runtime_target_id,chain_id,page_digest,payload)
                    values($1,$2,$3,$4::text::numeric,sha256($5),$5) on conflict do nothing")
                    .bind(&claims.scope.participant_id).bind(&claims.scope.privacy_domain_id).bind(&claims.scope.runtime_target_id)
                    .bind(claims.scope.chain_id.to_string()).bind(&bytes).execute(&mut *tx).await?;

                pages.insert(id, bytes);
            }
            observed.claims.pages = directory.into_values().flatten().collect();
            claims.entries.clear();
            claims.entries_digest = PtvTransactionIndex::page_root(&observed.claims.pages)?;
            claims.coverage = Some(observed.claims);
            claims.schema_id = PTV_COVERED_INDEX_SCHEMA_ID;
            claims.schema_version = "1.0.0".into();
            claims.schema_digest = pc_facts_core::ptv_index::coverage_schema_digest();
            claims.purpose = PTV_COVERED_INDEX_PURPOSE.into();
            claims.max_age_ms = source.profile.maximum_staleness_ms;
        }
        let payload = claims.to_cbor()?;
        let cose = signer.sign_ptv_index(&payload)?;
        let artifact_refs = artifacts
            .values()
            .map(|(manifest, content)| PtvShardArtifact {
                manifest_cose: manifest,
                content_cbor: content,
            })
            .collect::<Vec<_>>();
        if incremental {
            if verifier.verify_index_signature(&cose)? != claims {
                return Err(FactStoreError::Lifecycle);
            }
        } else {
            verifier.verify_ptv_index(&cose, &claims.scope, &artifact_refs, &pages, now)?;
        }
        let material = serde_json::to_vec(&claims).map_err(|_| FactStoreError::Lifecycle)?;
        let capability = self.capabilities.ptv_index(&material, &cose);
        source
            .confirm_live()
            .await
            .map_err(|_| FactStoreError::Lifecycle)?;
        writes::commit(&mut tx, &material, &cose, &capability).await?;
        source
            .confirm_live()
            .await
            .map_err(|_| FactStoreError::Lifecycle)?;
        tx.commit().await?;
        Ok(())
    }
}

/// Only fetch pages named by an authenticated, scope-matched root.
pub(super) async fn load_pages(
    tx: &mut Transaction<'_, Postgres>,
    claims: &PtvTransactionIndex,
) -> Result<BTreeMap<pc_runtime_types::Digest, Vec<u8>>, FactStoreError> {
    let mut pages = BTreeMap::new();
    if let Some(coverage) = &claims.coverage {
        let scope = &claims.scope;
        for group in coverage.pages.chunks(64) {
            let rows:Vec<Vec<u8>>=sqlx::query_scalar("select payload from facts.ptv_index_page
                where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3 and chain_id=$4::text::numeric
                 and page_digest in (select decode(substr(id,8),'hex') from unnest($5::text[]) id)")
                .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
                .bind(scope.chain_id.to_string()).bind(group).fetch_all(&mut **tx).await?;
            for bytes in rows {
                pages.insert(pc_runtime_types::Digest::of(&bytes), bytes);
            }
        }
        if pages.len() != coverage.pages.len() {
            return Err(FactStoreError::Lifecycle);
        }
    }
    Ok(pages)
}
