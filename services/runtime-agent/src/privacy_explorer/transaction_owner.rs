//! Coordinate the exact, history and receipt reads under one transaction rule.
//! Never retain an active capsule lease across chain or history I/O.
use super::{
    chain_read::{ExplorerProviderRead, unavailable},
    disclosure::{Projection, projection_until},
    event_read::visible_event_page,
    module_features::ExplorerFeature,
    paging::PageContext,
    read_request::{ExplorerReadRequest, TransactionsRequest},
    reader_http::{ExplorerRequestAuthority, NANOS_PER_MILLISECOND},
    reader_owner::{TegarisExplorerReader, anchor_digest},
    reader_response::{ReaderDecision, ReaderError, VisibleResult},
    release::ReleaseSubject,
    selected_event::{EventFactChecks, project_event},
    transaction_access::SummaryPermission,
    transaction_inputs::{TransactionBatch, TransactionScope, covered},
    transaction_read::{transaction_summaries, visible_transaction},
    transaction_sources::project_sources,
};
use crate::target_state::{ExplorerIdentityLease, ExplorerInstalledPolicies, wall_clock_ns};
use sha2::{Digest as _, Sha256};

impl TegarisExplorerReader {
    fn summary_permission(
        &self,
        active: &ExplorerIdentityLease<'_>,
        policies: &ExplorerInstalledPolicies,
    ) -> Result<(SummaryPermission, u64), ReaderError> {
        match projection_until(active, policies, Projection::Summary).map_err(unavailable)? {
            Some(until) => Ok((SummaryPermission::Allowed, until)),
            None => Ok((SummaryPermission::Denied, active.active().expires_at_ns())),
        }
    }

    pub(super) async fn read_transaction_request(
        &self,
        authority: ExplorerRequestAuthority<'_>,
        mut request: ExplorerReadRequest,
    ) -> Result<ReaderDecision, ReaderError> {
        let (subject, anchor, hints, exact_hash) = match &request {
            ExplorerReadRequest::TransactionSources(source) => (
                ReleaseSubject::TransactionPage {
                    anchor: source.anchor.clone(),
                },
                source.anchor.clone(),
                &[][..],
                None,
            ),
            ExplorerReadRequest::Transactions(TransactionsRequest::Exact {
                hash,
                anchor,
                candidates,
            }) => (
                ReleaseSubject::ExactTransaction {
                    hash: hash.clone(),
                    anchor: anchor.clone(),
                },
                anchor.clone(),
                candidates.as_slice(),
                Some(hash.as_str()),
            ),
            ExplorerReadRequest::Transactions(TransactionsRequest::Page {
                anchor,
                candidates,
                ..
            }) => (
                ReleaseSubject::TransactionPage {
                    anchor: anchor.clone(),
                },
                anchor.clone(),
                candidates.as_slice(),
                None,
            ),
            ExplorerReadRequest::VisibleEvents(events) => (
                ReleaseSubject::Events {
                    hash: events.hash.clone(),
                    anchor: events.anchor.clone(),
                },
                events.anchor.clone(),
                events.candidates.as_slice(),
                Some(events.hash.as_str()),
            ),
            _ => return Err(ReaderError::TemporarilyUnavailable),
        };
        let (start_version, selected) = {
            let active = authority.acquire()?;
            let (version, _) = self.versions(&active, &subject)?;
            let selected = (self.provider)(active.active().capsule()).map_err(unavailable)?;
            (version, selected)
        };
        let connection = selected.connection.capture_lease().map_err(unavailable)?;
        let provider =
            ExplorerProviderRead::admit(&connection, authority, &anchor, selected.capabilities)
                .await?;
        let canonical = provider.candidates(hints, exact_hash).await?;
        match &mut request {
            ExplorerReadRequest::Transactions(TransactionsRequest::Exact {
                candidates, ..
            })
            | ExplorerReadRequest::Transactions(TransactionsRequest::Page { candidates, .. }) => {
                *candidates = canonical
            }
            ExplorerReadRequest::VisibleEvents(events) => events.candidates = canonical,
            ExplorerReadRequest::TransactionSources(_) => {}
            _ => return Err(ReaderError::TemporarilyUnavailable),
        }
        let viewer = authority.viewer();
        let registered = authority.registration();
        let scope = TransactionScope {
            human_id: viewer.human_id.to_string(),
            participant_id: viewer.participant_id.to_string(),
            privacy_domain_id: viewer.privacy_domain_id.to_string(),
            chain_id: self.chain_id.to_string(),
            genesis_hash: self.genesis_hash.clone(),
            network_id: &self.network_id,
        };
        let receipt = if let ExplorerReadRequest::VisibleEvents(events) = &request {
            let candidate = {
                let active = authority.acquire()?;
                let (current, _) = self.versions(&active, &subject)?;
                if current != start_version {
                    return Err(ReaderError::RestartPage);
                }
                let tx_viewer = scope.viewer(
                    active.verified_wallets().map_err(unavailable)?,
                    active.history_wallets().map_err(unavailable)?,
                );
                let installed = active.installed_policies().map_err(unavailable)?;
                let ptv = self.load_ptv(
                    &active,
                    &installed,
                    wall_clock_ns().map_err(unavailable)? / NANOS_PER_MILLISECOND,
                )?;
                let index = ptv
                    .as_ref()
                    .map(|state| state.index(active.active()))
                    .transpose()
                    .map_err(unavailable)?;
                let (summary, _) = self.summary_permission(&active, &installed)?;
                let batch = TransactionBatch::new(&tx_viewer, index, anchor.block_number, summary)?;
                let candidate = events.candidates.first();
                let trusted = batch.lookup(&active, &installed, &events.hash, candidate)?;
                visible_transaction(&tx_viewer, &anchor, &events.hash, candidate, trusted)?
                    .ok_or(ReaderError::NotFound)?;
                covered(candidate)?
            };
            Some(provider.receipt(candidate).await?)
        } else {
            None
        };
        let active = authority.acquire()?;
        let (versions, valid_until_ns) = self.versions(&active, &subject)?;
        if start_version != versions {
            return Err(if subject.is_page() {
                ReaderError::RestartPage
            } else {
                ReaderError::TemporarilyUnavailable
            });
        }
        let now_ms = wall_clock_ns().map_err(unavailable)? / NANOS_PER_MILLISECOND;
        let transaction_viewer = scope.viewer(
            active.verified_wallets().map_err(unavailable)?,
            active.history_wallets().map_err(unavailable)?,
        );
        let installed = active.installed_policies().map_err(unavailable)?;
        let ptv_state = self.load_ptv(&active, &installed, now_ms)?;
        let ptv = ptv_state
            .as_ref()
            .map(|state| state.index(active.active()))
            .transpose()
            .map_err(unavailable)?;
        let context = PageContext {
            viewer,
            target_id: registered.target_id,
            query_digest: anchor_digest(&anchor),
            versions,
        };
        match request {
            ExplorerReadRequest::TransactionSources(ref source) => {
                let (summary, deadline) = self.summary_permission(&active, &installed)?;
                if summary != SummaryPermission::Allowed {
                    return Err(ReaderError::AccessDenied);
                }
                let records = ptv.map_or_else(
                    || Ok(Vec::new()),
                    |index| {
                        self.named_history
                            .page(index, &transaction_viewer, source, now_ms)
                    },
                )?;
                let sources = project_sources(
                    source,
                    &transaction_viewer,
                    &records,
                    &context,
                    &self.paging,
                )?;
                Ok(ReaderDecision::Sources {
                    sources,
                    anchor: anchor.clone(),
                    versions,
                    valid_until_ms: (valid_until_ns.min(deadline) / NANOS_PER_MILLISECOND)
                        .min(ptv.map_or(u64::MAX, |index| index.expires_at_ms())),
                })
            }
            ExplorerReadRequest::Transactions(ref transactions) => {
                if let TransactionsRequest::Page { revision, .. } = transactions {
                    self.paging.verify_history_revision(&context, revision)?;
                }
                let (summary, summary_expiry) = self.summary_permission(&active, &installed)?;
                let batch =
                    TransactionBatch::new(&transaction_viewer, ptv, anchor.block_number, summary)?;
                let items =
                    transaction_summaries(&transaction_viewer, transactions, |hash, candidate| {
                        batch.lookup(&active, &installed, hash, candidate)
                    })?;
                Ok(ReaderDecision::Visible {
                    result: VisibleResult::Transactions { items },
                    versions,
                    event_facts: Vec::new(),
                    valid_until_ms: valid_until_ns
                        .min(summary_expiry)
                        .min(batch.fact_expiry_ns())
                        / NANOS_PER_MILLISECOND,
                })
            }
            ExplorerReadRequest::VisibleEvents(ref events) => {
                let (summary, summary_expiry) = self.summary_permission(&active, &installed)?;
                let batch =
                    TransactionBatch::new(&transaction_viewer, ptv, anchor.block_number, summary)?;
                let trusted =
                    batch.lookup(&active, &installed, &events.hash, events.candidates.first())?;
                let expiry = std::cell::Cell::new(
                    valid_until_ns
                        .min(summary_expiry)
                        .min(batch.fact_expiry_ns()),
                );
                let event_context = PageContext {
                    query_digest: Sha256::new()
                        .chain_update(context.query_digest)
                        .chain_update(events.hash.as_bytes())
                        .finalize()
                        .into(),
                    ..context
                };
                let fact_checks = EventFactChecks::default();
                let result = visible_event_page(
                    &transaction_viewer,
                    events,
                    trusted,
                    receipt.as_ref(),
                    |tx, log| {
                        project_event(
                            &active,
                            &installed,
                            &self.event_bindings,
                            tx,
                            log,
                            &expiry,
                            &fact_checks,
                        )
                    },
                    &self.paging,
                    &event_context,
                )?;
                Ok(ReaderDecision::Visible {
                    result,
                    versions,
                    event_facts: fact_checks.used.into_inner(),
                    valid_until_ms: expiry.get() / NANOS_PER_MILLISECOND,
                })
            }
            _ => Err(ReaderError::TemporarilyUnavailable),
        }
    }

    pub(super) fn load_ptv(
        &self,
        active: &ExplorerIdentityLease<'_>,
        installed: &ExplorerInstalledPolicies,
        now_ms: u64,
    ) -> Result<Option<crate::ptv_custody::InstalledPtvState>, ReaderError> {
        let named_enabled = active
            .human()
            .map_err(unavailable)?
            .explorer_feature_enabled(ExplorerFeature::NamedTransactions)
            .map_err(unavailable)?;
        let published = active
            .active()
            .capsule()
            .artifact_components
            .iter()
            .any(|component| {
                component.component_id
                    == openpc_fact_service::ptv_publication::PTV_INDEX_COMPONENT_ID
            });
        if published != installed.requires_ptv_index || (published && !named_enabled) {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        if !installed.requires_ptv_index {
            // Wallet visibility still requires an independently verified occurrence.
            return Ok(None);
        }
        let state = covered(active.installed_ptv().map_err(unavailable)?)?;
        let index = state.index(active.active()).map_err(unavailable)?;
        let context = active.human().map_err(unavailable)?.explorer_context();
        let scope = index.scope();
        if !index.is_current(now_ms)
            || scope.participant_id != context.participant_id
            || scope.privacy_domain_id != context.privacy_domain_id
            || scope.runtime_target_id != active.active().capsule().target_runtime_id
            || scope.chain_id != self.chain_id.get()
            || scope.genesis_hash != self.genesis_hash
        {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        Ok(Some(state))
    }
}
