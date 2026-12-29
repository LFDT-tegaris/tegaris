//! One bounded source reader per owned subscription. It continues reading while
//! the session observes a block or writes to a slow downstream client.
use super::*;
use openpc_multi_rpc::provider_connection::WebsocketConnectionSnapshot;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

pub(super) struct SourceFrame {
    pub source: u64,
    pub value: Value,
    pub received_at: Instant,
    pub trace: String,
    _bytes: OwnedSemaphorePermit,
}
struct Command {
    value: Value,
    deadline: Instant,
    reply: oneshot::Sender<RuntimeResult<Value>>,
}
pub(super) struct Upstream {
    commands: mpsc::Sender<Command>,
    task: JoinHandle<()>,
}
impl Drop for Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Upstream {
    pub async fn stop(mut self) -> RuntimeResult<()> {
        self.task.abort();
        tokio::time::timeout(
            Duration::from_millis(super::EVENT_CLEANUP_MS),
            &mut self.task,
        )
        .await
        .map_err(|_| RuntimeError::RuntimeUnavailable)?
        .ok();
        Ok(())
    }
    pub async fn start(
        source: u64,
        session_trace: String,
        snapshot: WebsocketConnectionSnapshot,
        deadline: Instant,
        frames: mpsc::Sender<SourceFrame>,
        bytes: Arc<Semaphore>,
        failures: watch::Sender<Option<RuntimeError>>,
    ) -> RuntimeResult<Self> {
        snapshot
            .require_current()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        let socket = snapshot
            .prepared()
            .connect(deadline)
            .await
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let (commands, receiver) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            let result = pump(
                source,
                session_trace,
                snapshot,
                socket,
                receiver,
                frames,
                bytes,
            )
            .await;
            if let Err(error) = result {
                let _ = failures.send(Some(error));
            }
        });
        Ok(Self { commands, task })
    }
    pub async fn request(&self, value: Value, deadline: Instant) -> RuntimeResult<Value> {
        let (reply, response) = oneshot::channel();
        self.commands
            .try_send(Command {
                value,
                deadline,
                reply,
            })
            .map_err(|_| RuntimeError::BudgetExhausted)?;
        tokio::time::timeout_at(deadline, response)
            .await
            .map_err(|_| RuntimeError::BudgetExhausted)?
            .map_err(|_| RuntimeError::RuntimeUnavailable)?
    }
}

async fn pump(
    source: u64,
    session_trace: String,
    snapshot: WebsocketConnectionSnapshot,
    mut socket: openpc_multi_rpc::provider_connection::websocket::ProviderWebsocket,
    mut commands: mpsc::Receiver<Command>,
    frames: mpsc::Sender<SourceFrame>,
    bytes: Arc<Semaphore>,
) -> RuntimeResult<()> {
    let mut pending: Option<Command> = None;
    let mut sequence = 0u64;
    loop {
        snapshot
            .require_current()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        let now = crate::target_state::wall_clock_ns()? / 1_000_000;
        let remaining = snapshot
            .record()
            .valid_until_ms
            .checked_sub(now)
            .filter(|value| *value > 0)
            .ok_or(RuntimeError::ExpiredAuthorization)?;
        let deadline = pending.as_ref().map_or(
            Instant::now() + Duration::from_millis(remaining),
            |command| command.deadline,
        );
        tokio::select! {
            command = commands.recv(), if pending.is_none() => {
                let Some(command) = command else { return Ok(()) };
                snapshot.require_current().map_err(|_| RuntimeError::GenerationMismatch)?;
                socket.send_json(&command.value, command.deadline).await.map_err(|_| RuntimeError::RuntimeUnavailable)?;
                pending = Some(command);
            }
            value = socket.next_json(deadline) => {
                let received_at = Instant::now();
                let value = value.map_err(|_| RuntimeError::RuntimeUnavailable)?;
                snapshot.require_current().map_err(|_| RuntimeError::GenerationMismatch)?;
                if value["method"] == pc_policy_core::event_stream::NOTIFICATION_METHOD {
                    let size: u32 = openpc_multi_rpc::rfc8785_canonical_bytes(&value)
                        .map_err(|_| RuntimeError::ResponseWithheld)?.len().try_into()
                        .map_err(|_| RuntimeError::BudgetExhausted)?;
                    let permit = bytes.clone().try_acquire_many_owned(size).map_err(|_| RuntimeError::BudgetExhausted)?;
                    sequence = sequence.checked_add(1).ok_or(RuntimeError::BudgetExhausted)?;
                    let trace = format!("{session_trace}:{source}:{sequence}");
                    openpc_multi_rpc::event_timing::mark("INGRESS", &trace, serde_json::json!({"status":"RECEIVED"}));
                    frames.try_send(SourceFrame { source, value, received_at, trace, _bytes: permit }).map_err(|_| RuntimeError::BudgetExhausted)?;
                } else {
                    let command = pending.take().ok_or(RuntimeError::ResponseWithheld)?;
                    if value["jsonrpc"] != "2.0" || value["id"] != command.value["id"]
                        || value.as_object().is_none_or(|object| object.len()!=3 || !object.contains_key("result")) {
                        let _ = command.reply.send(Err(RuntimeError::ResponseWithheld));
                        return Err(RuntimeError::ResponseWithheld);
                    }
                    command.reply.send(Ok(value)).map_err(|_| RuntimeError::ExpiredAuthorization)?;
                }
            }
        }
    }
}
