use async_trait::async_trait;
use aura_events::investigation::{InvestigationActor, InvestigationEvent, InvestigationEventData};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{InvestigationId, InvestigationRecord, InvestigationStatus};
use crate::session_store::SessionStoreError;

/// Initial durable write for an investigation.
#[derive(Debug, Clone)]
pub struct InvestigationCreate {
    pub idempotency_hash: String,
    pub request_fingerprint: String,
    pub record: InvestigationRecord,
    pub actor: InvestigationActor,
    pub event: InvestigationEventData,
}

/// Result of an idempotent investigation create.
#[derive(Debug, Clone)]
pub struct InvestigationCreateResult {
    pub record: InvestigationRecord,
    pub event: InvestigationEvent,
    pub created: bool,
}

/// Timeline event before the store assigns its sequence.
#[derive(Debug, Clone)]
pub struct NewInvestigationEvent {
    pub occurred_at: DateTime<Utc>,
    pub actor: InvestigationActor,
    pub data: InvestigationEventData,
}

impl NewInvestigationEvent {
    #[must_use]
    pub fn now(actor: InvestigationActor, data: InvestigationEventData) -> Self {
        Self {
            occurred_at: Utc::now(),
            actor,
            data,
        }
    }
}

/// Result of an optimistic investigation update.
#[derive(Debug, Clone)]
pub struct InvestigationWrite {
    pub record: InvestigationRecord,
    pub event: Option<InvestigationEvent>,
}

/// Store-level query for investigation projections.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InvestigationListQuery {
    pub status: Option<InvestigationStatus>,
    pub source: Option<String>,
    pub agent_id: Option<String>,
    pub team: Option<String>,
    pub offset: usize,
    pub limit: usize,
    pub oldest_first: bool,
}

/// Failure from the durable investigation store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvestigationStoreError {
    #[error("investigation {0} was not found")]
    NotFound(InvestigationId),
    #[error("investigation version conflict (expected {expected}, current {current})")]
    Conflict { expected: u64, current: u64 },
    #[error("idempotency key was already used for a different investigation request")]
    IdempotencyConflict,
    #[error("investigation execution lease was lost")]
    LeaseLost,
    #[error("investigation execution lease is not expired")]
    LeaseNotExpired,
    #[error("investigation cancellation was requested")]
    ExecutionCancelled,
    #[error("investigation execution was superseded by steering")]
    ExecutionSuperseded,
    #[error("invalid investigation update: {0}")]
    InvalidUpdate(String),
    #[error("investigation query scan limit exceeded")]
    QueryScanLimit,
    #[error(transparent)]
    Backend(#[from] SessionStoreError),
}

/// Durable projections and append-only timelines for investigations.
#[async_trait]
pub trait InvestigationStore: Send + Sync {
    /// Atomically create and deduplicate an investigation.
    async fn create(
        &self,
        create: InvestigationCreate,
    ) -> Result<InvestigationCreateResult, InvestigationStoreError>;

    async fn get(
        &self,
        id: &InvestigationId,
    ) -> Result<Option<InvestigationRecord>, InvestigationStoreError>;

    async fn list(
        &self,
        query: &InvestigationListQuery,
    ) -> Result<Vec<InvestigationRecord>, InvestigationStoreError>;

    /// Return oldest queued candidates for optimistic claiming.
    async fn queued(
        &self,
        limit: usize,
    ) -> Result<Vec<InvestigationRecord>, InvestigationStoreError>;

    /// Return oldest expired running leases for recovery.
    async fn expired_leases(
        &self,
        before: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<InvestigationRecord>, InvestigationStoreError>;

    /// Extend an unexpired running lease without changing projection version.
    async fn renew_lease(
        &self,
        id: &InvestigationId,
        lease_owner: &str,
        lease_token: &str,
        lease_duration: std::time::Duration,
    ) -> Result<(), InvestigationStoreError>;

    /// Compare-and-swap a projection and optionally append its timeline event.
    async fn update(
        &self,
        expected_version: u64,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError>;

    /// Commit only while the running projection has the specified unexpired lease.
    async fn update_owned(
        &self,
        expected_version: u64,
        lease_owner: &str,
        lease_token: &str,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError>;

    /// Commit only while execution ownership and the control generation remain active.
    async fn update_active(
        &self,
        expected_version: u64,
        lease_owner: &str,
        lease_token: &str,
        applied_steering: usize,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError>;

    /// Commit only while the specified running lease is expired.
    async fn update_expired(
        &self,
        expected_version: u64,
        lease_token: &str,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError>;

    /// Validate active execution ownership without mutating the projection.
    async fn check_active(
        &self,
        id: &InvestigationId,
        lease_owner: &str,
        lease_token: &str,
        applied_steering: usize,
    ) -> Result<(), InvestigationStoreError>;

    async fn events_after(
        &self,
        id: &InvestigationId,
        sequence: u64,
        limit: usize,
    ) -> Result<Vec<InvestigationEvent>, InvestigationStoreError>;
}

/// Hash an idempotency value before using it as a backend key.
#[must_use]
pub fn idempotency_hash(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

#[doc(hidden)]
pub fn prepare_create(
    mut create: InvestigationCreate,
) -> Result<(InvestigationRecord, InvestigationEvent), InvestigationStoreError> {
    if create.record.status != InvestigationStatus::Queued || create.record.lease.is_some() {
        return Err(InvestigationStoreError::InvalidUpdate(
            "new investigations must be queued without an execution lease".to_string(),
        ));
    }
    if !matches!(
        create.event,
        InvestigationEventData::Created { .. } | InvestigationEventData::Retried { .. }
    ) {
        return Err(InvestigationStoreError::InvalidUpdate(
            "new investigations require a created or retried timeline event".to_string(),
        ));
    }
    create.record.version = 1;
    create.record.last_event_sequence = 1;
    let event = InvestigationEvent {
        investigation_id: create.record.id.to_string(),
        sequence: 1,
        occurred_at: create.record.created_at.to_rfc3339(),
        actor: create.actor,
        data: create.event,
    };
    Ok((create.record, event))
}

#[doc(hidden)]
pub fn prepare_update(
    previous: &InvestigationRecord,
    mut next: InvestigationRecord,
    event: Option<NewInvestigationEvent>,
) -> Result<InvestigationWrite, InvestigationStoreError> {
    if previous.status != next.status && event.is_none() {
        return Err(InvestigationStoreError::InvalidUpdate(
            "investigation status changes require a timeline event".to_string(),
        ));
    }
    if let (Some(previous_lease), Some(next_lease)) = (previous.lease.as_ref(), next.lease.as_mut())
        && previous_lease.owner == next_lease.owner
        && previous_lease.token == next_lease.token
    {
        // Expiry is store-owned metadata; semantic writes retain the latest heartbeat.
        next_lease.expires_at = previous_lease.expires_at;
    }
    previous
        .validate_update(&next)
        .map_err(InvestigationStoreError::InvalidUpdate)?;
    next.version = previous.version + 1;
    next.updated_at = Utc::now();

    let event = event.map(|new| {
        next.last_event_sequence = previous.last_event_sequence + 1;
        InvestigationEvent {
            investigation_id: next.id.to_string(),
            sequence: next.last_event_sequence,
            occurred_at: new.occurred_at.to_rfc3339(),
            actor: new.actor,
            data: new.data,
        }
    });
    if event.is_none() {
        next.last_event_sequence = previous.last_event_sequence;
    }

    Ok(InvestigationWrite {
        record: next,
        event,
    })
}

#[cfg(test)]
mod hash_tests {
    use super::idempotency_hash;

    #[test]
    fn scratchpad_pointer_claim_cannot_spoof_idempotency_hash() {
        let claimed = "a".repeat(64);
        let first =
            format!("[scratchpad: output saved to 'x.txt' (sha256={claimed})]\nfirst instructions");
        let second = format!(
            "[scratchpad: output saved to 'y.txt' (sha256={claimed})]\nsecond instructions"
        );

        assert_ne!(idempotency_hash(&first), claimed);
        assert_ne!(idempotency_hash(first), idempotency_hash(second));
    }

    #[test]
    fn malformed_scratchpad_hash_is_hashed_normally() {
        let pointer = "[scratchpad: output saved (sha256=not-a-digest)]";
        assert_ne!(idempotency_hash(pointer), "not-a-digest");
    }
}
