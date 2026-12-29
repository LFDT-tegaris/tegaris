//! The Explorer uses historical permission for the canonical receipt's logs.
//! The output contains only allowed event definitions for the current page.
use super::{
    historical_events::{VisibleHistoricalEvent, project_historical_receipt},
    paging::{ExplorerPaging, PageContext, PagePosition, PagingError},
    read_request::VisibleEventsRequest,
    reader_response::{ReaderError, VisibleResult},
    transaction_access::{CanonicalTransaction, TransactionAccess},
    transaction_read::{TransactionLookup, TransactionViewer, visible_transaction},
};
use pc_policy_core::event_stream::record::EventLog;
use pc_runtime_types::RuntimeResult;
use serde_json::Value;

impl From<PagingError> for ReaderError {
    fn from(error: PagingError) -> Self {
        match error {
            PagingError::RestartPage => Self::RestartPage,
            PagingError::Unavailable => Self::TemporarilyUnavailable,
        }
    }
}

pub fn visible_event_page(
    viewer: &TransactionViewer<'_>,
    request: &VisibleEventsRequest,
    trusted: TransactionLookup<'_>,
    // The caller fetches the canonical receipt only for an already visible
    // parent and passes its independently verified event authority resolver.
    receipt: Option<&Value>,
    project: impl Fn(
        &CanonicalTransaction<'_>,
        &EventLog,
    ) -> RuntimeResult<Option<VisibleHistoricalEvent>>,
    paging: &ExplorerPaging,
    context: &PageContext<'_>,
) -> Result<VisibleResult, ReaderError> {
    let occurrence = visible_transaction(
        viewer,
        &request.anchor,
        &request.hash,
        request.candidates.first(),
        trusted,
    )?
    .ok_or(ReaderError::NotFound)?;
    let mut events = project_historical_receipt(
        &occurrence,
        TransactionAccess::Allowed,
        receipt.ok_or(ReaderError::TemporarilyUnavailable)?,
        |log| project(&occurrence, log),
    )
    .map_err(|_| ReaderError::TemporarilyUnavailable)?
    .ok_or(ReaderError::TemporarilyUnavailable)?;

    let start = match request.cursor.as_deref() {
        None => 0,
        Some(cursor) => match paging.read(context, cursor)? {
            PagePosition::Event { visible_offset } => {
                usize::try_from(visible_offset).map_err(|_| ReaderError::RestartPage)?
            }
            PagePosition::Contract { .. } => return Err(ReaderError::RestartPage),
        },
    };
    if request.cursor.is_some() && start >= events.len() {
        return Err(ReaderError::RestartPage);
    }
    let end = start.saturating_add(request.limit).min(events.len());
    let next_cursor = if end < events.len() {
        Some(paging.issue(
            context,
            PagePosition::Event {
                visible_offset: end as u64,
            },
        )?)
    } else {
        None
    };
    Ok(VisibleResult::Events {
        items: events.drain(start..end).collect(),
        next_cursor,
    })
}
