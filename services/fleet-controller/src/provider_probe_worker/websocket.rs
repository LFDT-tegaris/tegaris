//! Off-path WSS qualification uses the same renewable candidate ownership.
use super::*;
use openpc_multi_rpc::provider_connection::websocket_probe;

impl ProviderProbeWorker {
    pub(super) async fn observe_websocket(
        &self,
        pool: &PgPool,
        candidate: &Candidate,
        participant: &str,
        privacy: &str,
        profile: &pc_provider_api::ProviderProfileV1,
    ) -> Result<ProviderProbeObservation, String> {
        let prepared = provider_probe_source::prepare_websocket(
            &self.source_directory,
            &candidate.endpoint_secret_ref,
            profile,
            participant,
            privacy,
            now_ms()?,
        )?;
        let prior = match self.connections.readback(&prepared.endpoint_id).await {
            Ok(record) => record.dispatcher_generation,
            Err(ConnectionError::NotInstalled) => 0,
            Err(_) => return Err("WSS probe connection owner unavailable".into()),
        };
        let record = self
            .connections
            .install_websocket(&candidate.provider_id, prior, prepared.connection)
            .await
            .map_err(|_| "WSS probe installation rejected")?;
        let result = async {
            let snapshot = self
                .connections
                .websocket(
                    &record.provider_id,
                    &record.endpoint_id,
                    &record.configuration_digest,
                )
                .map_err(|_| "WSS probe snapshot unavailable")?;
            let remaining = prepared
                .valid_until_ms
                .checked_sub(now_ms()?)
                .ok_or("WSS probe expired")?;
            self.while_current(pool, participant, privacy, candidate, async {
                websocket_probe::probe(
                    &snapshot,
                    prepared.plan,
                    Instant::now() + Duration::from_millis(remaining),
                )
                .await
                .map(ProviderProbeObservation::Websocket)
                .map_err(|_| "WSS protocol observation rejected".to_owned())
            })
            .await
        }
        .await;
        self.connections
            .retire(&record.endpoint_id, record.dispatcher_generation)
            .await
            .map_err(|_| "WSS probe retirement failed")?;
        result
    }
}
