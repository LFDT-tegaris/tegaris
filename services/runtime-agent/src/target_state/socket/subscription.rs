//! Finite subscription binding/routing scope and current peer-grant selection.
use super::*;

pub struct EventSubscriptionRoutes {
    pub websocket: crate::routing_custody::RoutingAssignment,
    pub websocket_configuration: Digest,
    pub http: crate::routing_custody::RoutingAssignment,
    pub http_configuration: Digest,
}

impl CapturedTargetRequest {
    pub fn event_subscription_routes(&self) -> RuntimeResult<Vec<EventSubscriptionRoutes>> {
        self.acquire()?.event_subscription_routes()
    }
    pub fn event_subscription_bindings(
        &self,
    ) -> RuntimeResult<Vec<openpc_broker::event_stream::SubscriptionBinding>> {
        self.acquire()?.event_subscription_bindings()
    }
}

impl CapturedRequestLease<'_> {
    pub fn event_subscription_routes(&self) -> RuntimeResult<Vec<EventSubscriptionRoutes>> {
        let bindings = self.event_subscription_bindings()?;
        let state = self.state();
        bindings
            .into_iter()
            .map(|binding| {
                let resource = state
                    .visibility_resources
                    .iter()
                    .find(|resource| resource.selector.resource_id() == binding.id)
                    .ok_or(RuntimeError::InvalidAuthorization)?;
                if resource
                    .contract_binding
                    .as_ref()
                    .ok_or(RuntimeError::InvalidAuthorization)?
                    .digest()?
                    != binding.digest
                {
                    return Err(RuntimeError::InvalidAuthorization);
                }
                let budget = self.request.decoded.request().response_budget_bytes;
                let websocket = state
                    .admit_route(state.routing.select_event_subscription(resource, budget)?)?;
                let http = state.admit_route(state.routing.select_event_read(resource, budget)?)?;
                Ok(EventSubscriptionRoutes {
                    websocket: websocket.assignment.clone(),
                    websocket_configuration: websocket
                        .certification
                        .connection_configuration_digest
                        .clone(),
                    http: http.assignment.clone(),
                    http_configuration: http.certification.connection_configuration_digest.clone(),
                })
            })
            .collect()
    }
    pub fn event_subscription_bindings(
        &self,
    ) -> RuntimeResult<Vec<openpc_broker::event_stream::SubscriptionBinding>> {
        let state = self.state();
        let selector = self.request.decoded.event_subscription_selector()?;
        crate::request_decode::resolve_event_bindings(&state.visibility_resources, &selector)?
            .into_iter()
            .map(|binding| {
                Ok(openpc_broker::event_stream::SubscriptionBinding {
                    id: binding.id().to_owned(),
                    digest: binding.digest().clone(),
                    address: binding.address().to_owned(),
                })
            })
            .collect()
    }
}

impl CapturedTargetRequest {
    fn subscription_projection(
        &self,
        binding: &crate::request_decode::EventBinding,
    ) -> RuntimeResult<Self> {
        Ok(Self {
            context: CapturedTargetState {
                owner: self.context.owner.clone(),
                peer: self.context.peer.clone(),
                generation: self.context.generation.clone(),
                capsule_digest: self.context.capsule_digest.clone(),
                configuration_digest: None,
                submission_data_refresh: false,
                read_routing: None,
                event_data_fence: self.context.event_data_fence.clone(),
                trace: self.context.trace.clone(),
            },
            decoded: Arc::new(self.decoded.event_binding_projection(binding)?),
            assertion: self.assertion.clone(),
        })
    }

    pub(super) fn select_subscription_binding(self) -> RuntimeResult<Self> {
        let bindings = {
            let state = self.acquire()?;
            crate::request_decode::resolve_event_bindings(
                &state.state.visibility_resources,
                &self.decoded.event_subscription_selector()?,
            )?
        };
        // A permitted peer binding cannot conceal a foreign resource/risk scope.
        let mut selected = None;
        for binding in &bindings {
            let projected = self.subscription_projection(binding)?;
            let allowed = {
                let lease = projected.acquire()?;
                let grant = lease.authorize_invocation()?;
                if selected.is_some() {
                    continue;
                }
                let state = lease.state();
                let request = projected.decoded.request();
                let resource = pc_policy_core::visibility_policy::read_resource(
                    &state.visibility_resources,
                    request,
                )?;
                pc_policy_core::visibility_policy::ValidatedVisibilityRead::evaluate(
                    request,
                    &state.active().capsule().policy_bundle_digest,
                    pc_policy_core::visibility_policy::VisibilityReadPolicySet {
                        resource,
                        resources: &state.visibility_resources,
                        policies: &state.visibility_policies,
                        rpc: &state.rpc_policies,
                        required: &state.required_facts,
                    },
                    grant.authorization.facts(),
                    |_| false,
                )
            };
            match allowed {
                Ok(_) => selected = Some(projected),
                Err(RuntimeError::Denied) => {}
                Err(error) => return Err(error),
            }
        }
        // Preserve an actual PDS denial under the original command trace.
        Ok(selected.unwrap_or(self))
    }
}
