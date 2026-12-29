//! Exact mined-block preparation for hash reads, under the same current
//! identity/RPC/visibility/PTV and qualified connection owners as final dispatch.
use super::*;
impl CapturedTargetRequest {
    pub(crate) fn requires_ptv_read_anchor(&self) -> RuntimeResult<bool> {
        Ok(self
            .acquire()?
            .state()
            .ptv_read_record(self.decoded().request())?
            .is_some())
    }
    fn ptv_read_inputs(&self, connection: &ConnectionLease) -> RuntimeResult<(u64, Digest, u64)> {
        let lease = self.acquire()?;
        let grant = lease.authorize_invocation()?;
        let facts = lease.acquire_required_facts()?;
        let request = self.decoded().request();
        let (chain, hash) = lease
            .state()
            .authorize_ptv_before_observation(request, &grant)?;
        let route = lease.state().route_for_request(request)?;
        route.validate_connection(
            connection
                .record()
                .map_err(|_| RuntimeError::GenerationMismatch)?,
            wall_clock_ns()?,
        )?;
        let profile = route.provider_profile()?;
        if profile.idempotency != pc_provider_api::IdempotencyClass::IdempotentRead
            || [
                ("eth_chainId", "CHAIN_METADATA"),
                ("eth_getBlockByNumber", "BLOCK_HEADER"),
            ]
            .iter()
            .any(|(method, class)| {
                !profile
                    .method_data_classes
                    .iter()
                    .any(|entry| entry.method == *method && entry.data_class == *class)
            })
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        facts
            .revalidate()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        Ok((
            chain,
            hash,
            grant.valid_until_ns.min(route.valid_until_ns()) / 1_000_000,
        ))
    }
    pub(crate) async fn prepare_ptv_read_route(
        self: Arc<Self>,
        connection: Arc<ConnectionLease>,
        sign: impl FnOnce(
            &openpc_multi_rpc::ptv_read::ObservedPtvReadAnchor,
        ) -> RuntimeResult<RequestRouteEvidence>
        + Send,
    ) -> RuntimeResult<CapturedRequestRoute> {
        let (chain, hash, until) = self.ptv_read_inputs(&connection)?;
        let remaining = until
            .checked_sub(wall_clock_ns()? / 1_000_000)
            .filter(|v| *v > 0)
            .ok_or(RuntimeError::ExpiredAuthorization)?;
        let revalidate = || {
            let (current_chain, current_hash, _) = self.ptv_read_inputs(&connection)?;
            if chain != current_chain || hash != current_hash {
                return Err(RuntimeError::GenerationMismatch);
            }
            Ok(())
        };
        let observed = openpc_multi_rpc::ptv_read::observe_ptv_read_anchor(
            &connection,
            self.decoded().request(),
            chain,
            &hash,
            tokio::time::Instant::now() + std::time::Duration::from_millis(remaining),
            &revalidate,
        )
        .await?;
        let evidence = sign(&observed)?;
        self.bind_route_evidence_inner(evidence, Some(observed))
    }
}
