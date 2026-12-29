//! Bind socket sessions to this target's signed WSS and HTTP source owners.
use super::*;
use openpc_runtime_agent::{
    event_session::{EventSource, EventSourceOwner},
    target_state::CapturedRequestLease,
};
use pc_policy_core::event_stream::record::{EventLog, quantity};
use std::{future::Future, pin::Pin, time::Duration};

impl TargetAuthority {
    pub(super) fn event_query_source(
        &self,
        original: &openpc_runtime_agent::target_state::CapturedEventRead,
    ) -> RuntimeResult<openpc_runtime_agent::protected_target::EventReadSource> {
        let assignments = original.source_assignments()?;
        let first = assignments.first().ok_or(RuntimeError::Denied)?;
        let provider = self.request_provider(first)?;
        let record = provider
            .connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        for assignment in &assignments {
            let next = self.request_provider(assignment)?;
            if next
                .connection
                .record()
                .map_err(|_| RuntimeError::GenerationMismatch)?
                != record
                || next.read_block_authority != provider.read_block_authority
                || assignment.chain_environment_id != first.chain_environment_id
                || assignment.canonical_generation != first.canonical_generation
            {
                return Err(RuntimeError::ConflictingRoute);
            }
        }
        provider
            .connection
            .require_current()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        Ok(openpc_runtime_agent::protected_target::EventReadSource {
            request_budget: pc_runtime_types::event::budget::EventReadBudget::from_profile(
                provider.profile.timeout_budget_millis,
            )?,
            connection: provider.connection.clone(),
            chain_id: provider.plan.chain_id,
            genesis: provider.plan.genesis_hash.clone(),
            read_blocks: provider.read_block_authority.clone(),
            maximum_blocks: provider.profile.limits.max_range,
            maximum_response_bytes: provider.profile.limits.max_response_bytes as u64,
        })
    }
    fn event_source(
        &self,
        captured: &CapturedTargetRequest,
        state: &CapturedRequestLease<'_>,
    ) -> RuntimeResult<(connections::EventProvider, RoutingAssignment)> {
        let route = state
            .state()
            .route_for_request(captured.decoded().request())?;
        let routes = self.routes()?;
        if !routes.matches(state.state().active().capsule()) {
            return Err(RuntimeError::GenerationMismatch);
        }
        let provider = routes
            .events
            .iter()
            .find(|provider| {
                provider.record.provider_id == route.certification.provider_profile_id
                    && provider.record.endpoint_id == route.assignment.endpoint_id
            })
            .ok_or(RuntimeError::GenerationMismatch)?;
        let snapshot = provider
            .registry
            .websocket(
                &provider.record.provider_id,
                &provider.record.endpoint_id,
                &route.certification.connection_configuration_digest,
            )
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        if snapshot.record() != &provider.record {
            return Err(RuntimeError::GenerationMismatch);
        }
        route.validate_connection(snapshot.record(), wall_clock_ns()?)?;
        let assignment = route.assignment.clone();
        self.event_subscription_cohort(state, provider, &assignment)?;
        Ok((provider.clone(), assignment))
    }

    fn event_subscription_cohort(
        &self,
        state: &CapturedRequestLease<'_>,
        source: &connections::EventProvider,
        original: &RoutingAssignment,
    ) -> RuntimeResult<()> {
        let mut companion = None;
        for routes in state.event_subscription_routes()? {
            if routes.websocket.provider_profile_id != source.record.provider_id
                || routes.websocket.endpoint_id != source.record.endpoint_id
                || routes.websocket_configuration != source.record.configuration_digest
                || routes.websocket.chain_environment_id != original.chain_environment_id
                || routes.websocket.canonical_generation != original.canonical_generation
                || routes.http.chain_environment_id != original.chain_environment_id
                || routes.http.canonical_generation != original.canonical_generation
            {
                return Err(RuntimeError::ConflictingRoute);
            }
            let provider = self.request_provider(&routes.http)?;
            let record = provider
                .connection
                .record()
                .map_err(|_| RuntimeError::GenerationMismatch)?;
            provider
                .connection
                .require_current()
                .map_err(|_| RuntimeError::GenerationMismatch)?;
            if record.configuration_digest != routes.http_configuration
                || provider.profile.chain_id != source.profile.chain_id
                || provider.profile.genesis_hash != source.profile.genesis_hash
                || provider.profile.network_id != source.profile.network_id
                || companion
                    .as_ref()
                    .is_some_and(|expected| expected != record)
            {
                return Err(RuntimeError::ConflictingRoute);
            }
            companion = Some(record.clone());
        }
        if companion.is_none() {
            return Err(RuntimeError::Denied);
        }
        Ok(())
    }
    fn event_companion(
        &self,
        captured: &CapturedTargetRequest,
        source: &connections::EventProvider,
        state: &CapturedRequestLease<'_>,
    ) -> RuntimeResult<connections::RequestProvider> {
        let route = state
            .state()
            .event_companion_route(captured.decoded().request())?;
        let provider = self.request_provider(&route.assignment)?;
        let record = provider
            .connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        route.validate_connection(record, wall_clock_ns()?)?;
        if provider.profile.idempotency != pc_provider_api::IdempotencyClass::IdempotentRead
            || provider.profile.chain_id != source.profile.chain_id
            || provider.profile.genesis_hash != source.profile.genesis_hash
            || provider.profile.network_id != source.profile.network_id
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        provider
            .connection
            .require_current()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        Ok(provider)
    }
    fn event_sources(
        &self,
        captured: &CapturedTargetRequest,
        authorize: bool,
    ) -> RuntimeResult<(
        connections::EventProvider,
        RoutingAssignment,
        connections::RequestProvider,
    )> {
        let mut timing = openpc_multi_rpc::event_timing::Step::start(
            "ANCHOR_CURRENTNESS",
            captured.trace().as_str(),
        );
        let result = (|| {
            let started = std::time::Instant::now();
            let state = captured.acquire()?;
            let acquired_ms = started.elapsed().as_secs_f64() * 1000.0;
            if authorize {
                state.authorize_invocation()?;
            }
            let (source, assignment) = self.event_source(captured, &state)?;
            let companion = self.event_companion(captured, &source, &state)?;
            state.revalidate_current()?;
            companion
                .connection
                .require_current()
                .map_err(|_| RuntimeError::GenerationMismatch)?;
            drop(state);
            openpc_multi_rpc::event_timing::mark(
                "ANCHOR_STATE_ACQUIRED",
                captured.trace().as_str(),
                serde_json::json!({"acquisitions":1,"elapsedMs":acquired_ms}),
            );
            Ok((source, assignment, companion))
        })();
        timing.finish(&result);
        result
    }
}
impl EventSourceOwner for TargetAuthority {
    fn source(&self, captured: &CapturedTargetRequest) -> RuntimeResult<EventSource> {
        let (provider, _, companion) = self.event_sources(captured, false)?;
        Ok(EventSource {
            registry: provider.registry.clone(),
            record_budget: pc_runtime_types::event::budget::EventReadBudget::from_profile(
                companion.profile.timeout_budget_millis,
            )?,
        })
    }
    fn observe<'a>(
        &'a self,
        captured: &'a CapturedTargetRequest,
        log: &'a EventLog,
    ) -> Pin<Box<dyn Future<Output = RuntimeResult<VerifiedChainAnchor>> + Send + 'a>> {
        Box::pin(async move {
            let (source, assignment, companion) = self.event_sources(captured, false)?;
            companion
                .read_block_authority
                .require_number(quantity(&log.block_number)?)?;
            if companion.plan.chain_id != source.plan.chain_id
                || companion.plan.genesis_hash != source.plan.genesis_hash
            {
                return Err(RuntimeError::GenerationMismatch);
            }
            let request = captured.decoded().request();
            let revalidate = || {
                self.event_sources(captured, true)?;
                companion
                    .connection
                    .require_current()
                    .map_err(|_| RuntimeError::GenerationMismatch)
            };
            let remaining = request
                .deadline_at_ms
                .checked_sub(wall_clock_ns()? / 1_000_000)
                .filter(|remaining| *remaining > 0)
                .ok_or(RuntimeError::ExpiredAuthorization)?;
            let observed = openpc_multi_rpc::event_anchor::observe_event_anchor(
                &companion.connection,
                request,
                log,
                source.plan.chain_id,
                &source.plan.genesis_hash,
                tokio::time::Instant::now() + Duration::from_millis(remaining),
                &revalidate,
            )
            .await?;
            revalidate()?;
            observed.validate(
                companion
                    .connection
                    .record()
                    .map_err(|_| RuntimeError::GenerationMismatch)?,
                request,
                log,
                wall_clock_ns()? / 1_000_000,
            )?;
            let anchor = observed.chain_anchor(
                &assignment.chain_environment_id,
                assignment.canonical_generation,
            )?;
            companion
                .read_block_authority
                .require_anchor(source.plan.chain_id, &anchor)?;
            VerifiedChainAnchor::verify(
                &self.anchor.verifier(),
                &anchor.sign(&self.anchor)?,
                &ChainAnchorBindings {
                    chain_environment_id: &assignment.chain_environment_id,
                    chain_id: source.plan.chain_id,
                    canonical_generation: assignment.canonical_generation,
                    maximum_age_ns: openpc_multi_rpc::event_anchor::MAX_EVENT_ANCHOR_AGE_MS
                        * 1_000_000,
                },
                wall_clock_ns()?,
            )
        })
    }
}
