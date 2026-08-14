//! Process-local durable-investigation capability.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use aura_events::investigation::InvestigationEvent;

use crate::investigation::{
    InvestigationCreate, InvestigationCreateResult, InvestigationId, InvestigationListQuery,
    InvestigationRecord, InvestigationStatus, InvestigationStore, InvestigationStoreError,
    InvestigationWrite, NewInvestigationEvent,
};

#[derive(Default)]
struct InvestigationState {
    records: BTreeMap<InvestigationId, InvestigationRecord>,
    dedupe: HashMap<String, (InvestigationId, String)>,
    events: HashMap<InvestigationId, Vec<InvestigationEvent>>,
}

/// In-memory investigation store for local and test deployments.
#[derive(Default)]
pub struct InMemoryInvestigationStore {
    state: Mutex<InvestigationState>,
}

impl InMemoryInvestigationStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, InvestigationState> {
        self.state
            .lock()
            .expect("investigation store lock poisoned")
    }

    fn update_inner(
        &self,
        expected_version: u64,
        lease: Option<(&str, &str, bool)>,
        applied_steering: Option<usize>,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError> {
        let mut state = self.lock();
        let previous = state
            .records
            .get(&record.id)
            .cloned()
            .ok_or(InvestigationStoreError::NotFound(record.id))?;
        if previous.version != expected_version {
            return Err(InvestigationStoreError::Conflict {
                expected: expected_version,
                current: previous.version,
            });
        }
        if record.version != expected_version {
            return Err(InvestigationStoreError::InvalidUpdate(format!(
                "record version {} does not match expected version {expected_version}",
                record.version
            )));
        }
        if let Some((owner, token, require_expired)) = lease {
            if token.is_empty() || (!require_expired && owner.is_empty()) {
                return Err(InvestigationStoreError::LeaseLost);
            }
            let now = chrono::Utc::now();
            let matching_lease = previous.status == InvestigationStatus::Running
                && previous.lease.as_ref().is_some_and(|lease| {
                    lease.token == token && (require_expired || lease.owner == owner)
                });
            if !matching_lease {
                return Err(InvestigationStoreError::LeaseLost);
            }
            let expired = previous
                .lease
                .as_ref()
                .is_some_and(|lease| lease.expires_at <= now);
            if require_expired != expired {
                return Err(if require_expired {
                    InvestigationStoreError::LeaseNotExpired
                } else {
                    InvestigationStoreError::LeaseLost
                });
            }
        }
        if let Some(applied_steering) = applied_steering {
            if previous.cancel_requested {
                return Err(InvestigationStoreError::ExecutionCancelled);
            }
            if previous.steering.len() > applied_steering {
                return Err(InvestigationStoreError::ExecutionSuperseded);
            }
        }

        let write = crate::investigation::prepare_update(&previous, record, event)?;
        state.records.insert(write.record.id, write.record.clone());
        if let Some(event) = &write.event {
            state
                .events
                .entry(write.record.id)
                .or_default()
                .push(event.clone());
        }
        Ok(write)
    }
}

#[async_trait]
impl InvestigationStore for InMemoryInvestigationStore {
    async fn create(
        &self,
        create: InvestigationCreate,
    ) -> Result<InvestigationCreateResult, InvestigationStoreError> {
        let mut state = self.lock();
        if let Some((id, fingerprint)) = state.dedupe.get(&create.idempotency_hash) {
            if fingerprint != &create.request_fingerprint {
                return Err(InvestigationStoreError::IdempotencyConflict);
            }
            let record = state.records.get(id).cloned().ok_or_else(|| {
                InvestigationStoreError::Backend(super::SessionStoreError::Decode {
                    reason: format!("dedupe entry references missing investigation {id}"),
                })
            })?;
            let event = state
                .events
                .get(id)
                .and_then(|events| events.first())
                .cloned()
                .ok_or_else(|| {
                    InvestigationStoreError::Backend(super::SessionStoreError::Decode {
                        reason: format!("investigation {id} has no creation event"),
                    })
                })?;
            return Ok(InvestigationCreateResult {
                record,
                event,
                created: false,
            });
        }

        let dedupe = create.idempotency_hash.clone();
        let fingerprint = create.request_fingerprint.clone();
        let (record, event) = crate::investigation::prepare_create(create)?;
        state.dedupe.insert(dedupe, (record.id, fingerprint));
        state.records.insert(record.id, record.clone());
        state.events.insert(record.id, vec![event.clone()]);
        Ok(InvestigationCreateResult {
            record,
            event,
            created: true,
        })
    }

    async fn get(
        &self,
        id: &InvestigationId,
    ) -> Result<Option<InvestigationRecord>, InvestigationStoreError> {
        Ok(self.lock().records.get(id).cloned())
    }

    async fn list(
        &self,
        query: &InvestigationListQuery,
    ) -> Result<Vec<InvestigationRecord>, InvestigationStoreError> {
        let state = self.lock();
        let mut records: Vec<_> = state
            .records
            .values()
            .filter(|record| query.status.is_none_or(|status| record.status == status))
            .filter(|record| {
                query
                    .source
                    .as_deref()
                    .is_none_or(|source| record.alert.source == source)
            })
            .filter(|record| {
                query
                    .agent_id
                    .as_deref()
                    .is_none_or(|agent_id| record.agent_id == agent_id)
            })
            .filter(|record| {
                query
                    .team
                    .as_deref()
                    .is_none_or(|team| record.team.as_deref() == Some(team))
            })
            .cloned()
            .collect();
        records.sort_by_key(|record| record.created_at);
        if !query.oldest_first {
            records.reverse();
        }
        let limit = query.limit.clamp(1, 500);
        Ok(records.into_iter().skip(query.offset).take(limit).collect())
    }

    async fn queued(
        &self,
        limit: usize,
    ) -> Result<Vec<InvestigationRecord>, InvestigationStoreError> {
        self.list(&InvestigationListQuery {
            status: Some(InvestigationStatus::Queued),
            limit: limit.clamp(1, 100),
            oldest_first: true,
            ..InvestigationListQuery::default()
        })
        .await
    }

    async fn expired_leases(
        &self,
        before: chrono::DateTime<chrono::Utc>,
        limit: usize,
    ) -> Result<Vec<InvestigationRecord>, InvestigationStoreError> {
        let mut records: Vec<_> = self
            .lock()
            .records
            .values()
            .filter(|record| {
                record.status == InvestigationStatus::Running
                    && record
                        .lease
                        .as_ref()
                        .is_some_and(|lease| lease.expires_at < before)
            })
            .cloned()
            .collect();
        records.sort_by_key(|record| record.lease.as_ref().map(|lease| lease.expires_at));
        records.truncate(limit.clamp(1, 500));
        Ok(records)
    }

    async fn renew_lease(
        &self,
        id: &InvestigationId,
        lease_owner: &str,
        lease_token: &str,
        lease_duration: std::time::Duration,
    ) -> Result<(), InvestigationStoreError> {
        if lease_duration.is_zero() {
            return Err(InvestigationStoreError::InvalidUpdate(
                "lease duration must be greater than zero".to_string(),
            ));
        }
        let extension = chrono::Duration::from_std(lease_duration).map_err(|error| {
            InvestigationStoreError::InvalidUpdate(format!("invalid lease duration: {error}"))
        })?;
        let mut state = self.lock();
        let now = chrono::Utc::now();
        let expires_at = now.checked_add_signed(extension).ok_or_else(|| {
            InvestigationStoreError::InvalidUpdate("lease duration is too large".to_string())
        })?;
        let record = state
            .records
            .get_mut(id)
            .ok_or(InvestigationStoreError::NotFound(*id))?;
        let lease = record
            .lease
            .as_mut()
            .ok_or(InvestigationStoreError::LeaseLost)?;
        if lease_owner.is_empty()
            || lease_token.is_empty()
            || record.status != InvestigationStatus::Running
            || lease.owner != lease_owner
            || lease.token != lease_token
            || lease.expires_at <= now
        {
            return Err(InvestigationStoreError::LeaseLost);
        }
        lease.expires_at = expires_at;
        Ok(())
    }

    async fn update(
        &self,
        expected_version: u64,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError> {
        self.update_inner(expected_version, None, None, record, event)
    }

    async fn update_owned(
        &self,
        expected_version: u64,
        lease_owner: &str,
        lease_token: &str,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError> {
        self.update_inner(
            expected_version,
            Some((lease_owner, lease_token, false)),
            None,
            record,
            event,
        )
    }

    async fn update_active(
        &self,
        expected_version: u64,
        lease_owner: &str,
        lease_token: &str,
        applied_steering: usize,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError> {
        self.update_inner(
            expected_version,
            Some((lease_owner, lease_token, false)),
            Some(applied_steering),
            record,
            event,
        )
    }

    async fn update_expired(
        &self,
        expected_version: u64,
        lease_token: &str,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError> {
        self.update_inner(
            expected_version,
            Some(("", lease_token, true)),
            None,
            record,
            event,
        )
    }

    async fn check_active(
        &self,
        id: &InvestigationId,
        lease_owner: &str,
        lease_token: &str,
        applied_steering: usize,
    ) -> Result<(), InvestigationStoreError> {
        let state = self.lock();
        let record = state
            .records
            .get(id)
            .ok_or(InvestigationStoreError::NotFound(*id))?;
        if record.cancel_requested {
            return Err(InvestigationStoreError::ExecutionCancelled);
        }
        if record.steering.len() > applied_steering {
            return Err(InvestigationStoreError::ExecutionSuperseded);
        }
        let owns_live_lease = !lease_owner.is_empty()
            && !lease_token.is_empty()
            && record.status == InvestigationStatus::Running
            && record.lease.as_ref().is_some_and(|lease| {
                lease.owner == lease_owner
                    && lease.token == lease_token
                    && lease.expires_at > chrono::Utc::now()
            });
        if !owns_live_lease {
            return Err(InvestigationStoreError::LeaseLost);
        }
        Ok(())
    }

    async fn events_after(
        &self,
        id: &InvestigationId,
        sequence: u64,
        limit: usize,
    ) -> Result<Vec<InvestigationEvent>, InvestigationStoreError> {
        let state = self.lock();
        if !state.records.contains_key(id) {
            return Err(InvestigationStoreError::NotFound(*id));
        }
        Ok(state
            .events
            .get(id)
            .into_iter()
            .flatten()
            .filter(|event| event.sequence > sequence)
            .take(limit.clamp(1, 1000))
            .cloned()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use aura_events::investigation::{InvestigationActor, InvestigationEventData};

    use super::*;
    use crate::investigation::{
        InvestigationLease, InvestigationMode, NormalizedAlert, SteeringInput,
    };

    fn lease(expires_at: chrono::DateTime<chrono::Utc>) -> InvestigationLease {
        InvestigationLease {
            owner: "worker".to_string(),
            token: "lease-token".to_string(),
            expires_at,
        }
    }

    fn started_event() -> NewInvestigationEvent {
        NewInvestigationEvent::now(
            InvestigationActor::system("runner"),
            InvestigationEventData::Started {
                attempt: 1,
                worker_id: "worker".to_string(),
            },
        )
    }

    fn create_input(dedupe: &str) -> InvestigationCreate {
        let alert = NormalizedAlert {
            source: "pagerduty".to_string(),
            external_id: "P123".to_string(),
            title: "Checkout errors".to_string(),
            description: None,
            severity: Some("critical".to_string()),
            occurred_at: None,
            url: None,
            labels: BTreeMap::new(),
            metadata: BTreeMap::new(),
        };
        InvestigationCreate {
            idempotency_hash: dedupe.to_string(),
            request_fingerprint: "request-one".to_string(),
            record: InvestigationRecord::new(
                alert,
                InvestigationMode::Adaptive,
                "sre",
                "Find the cause",
                None,
            ),
            actor: InvestigationActor::webhook("pagerduty"),
            event: InvestigationEventData::Created {
                mode: "adaptive".to_string(),
                alert_source: "pagerduty".to_string(),
                external_alert_id: "P123".to_string(),
            },
        }
    }

    #[tokio::test]
    async fn create_is_idempotent() {
        let store = InMemoryInvestigationStore::new();
        let first = store.create(create_input("same")).await.unwrap();
        let second = store.create(create_input("same")).await.unwrap();
        assert!(first.created);
        assert!(!second.created);
        assert_eq!(first.record.id, second.record.id);
        assert_eq!(first.record.version, 1);
        assert_eq!(first.event.sequence, 1);
    }

    #[tokio::test]
    async fn create_rejects_nonqueued_projection() {
        let store = InMemoryInvestigationStore::new();
        let mut create = create_input("invalid-create");
        create.record.status = InvestigationStatus::Running;
        create.record.lease = Some(lease(chrono::Utc::now() + chrono::Duration::minutes(1)));

        let error = store.create(create).await.unwrap_err();
        assert!(matches!(error, InvestigationStoreError::InvalidUpdate(_)));
    }

    #[tokio::test]
    async fn update_is_optimistic_and_appends_event() {
        let store = InMemoryInvestigationStore::new();
        let created = store.create(create_input("one")).await.unwrap();
        let mut record = created.record;
        record.status = InvestigationStatus::Running;
        record.lease = Some(lease(chrono::Utc::now() + chrono::Duration::minutes(1)));
        let write = store
            .update(1, record.clone(), Some(started_event()))
            .await
            .unwrap();
        assert_eq!(write.record.version, 2);
        assert_eq!(write.record.last_event_sequence, 2);

        let err = store.update(1, record, None).await.unwrap_err();
        assert!(matches!(err, InvestigationStoreError::Conflict { .. }));

        let events = store.events_after(&write.record.id, 1, 10).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].sequence, 2);
    }

    #[tokio::test]
    async fn terminal_state_cannot_be_reopened() {
        let store = InMemoryInvestigationStore::new();
        let created = store.create(create_input("terminal")).await.unwrap();
        let mut running = created.record;
        running.status = InvestigationStatus::Running;
        running.lease = Some(lease(chrono::Utc::now() + chrono::Duration::minutes(1)));
        let running = store
            .update(1, running, Some(started_event()))
            .await
            .unwrap()
            .record;
        let mut completed = running;
        completed.status = InvestigationStatus::Completed;
        completed.lease = None;
        completed.completed_at = Some(chrono::Utc::now());
        let completed = store
            .update(
                2,
                completed,
                Some(NewInvestigationEvent::now(
                    InvestigationActor::system("runner"),
                    InvestigationEventData::Completed {
                        report_id: "report".to_string(),
                        evidence_count: 0,
                        duration_ms: 1,
                    },
                )),
            )
            .await
            .unwrap()
            .record;
        let mut reopened = completed;
        reopened.status = InvestigationStatus::Running;
        let err = store.update(3, reopened, None).await.unwrap_err();
        assert!(matches!(err, InvestigationStoreError::InvalidUpdate(_)));
    }

    #[tokio::test]
    async fn owned_update_rejects_expired_lease_at_commit() {
        let store = InMemoryInvestigationStore::new();
        let created = store.create(create_input("expired-lease")).await.unwrap();
        let id = created.record.id;
        let mut running = created.record;
        running.status = InvestigationStatus::Running;
        running.lease = Some(lease(chrono::Utc::now() - chrono::Duration::seconds(1)));
        let running = store
            .update(1, running, Some(started_event()))
            .await
            .unwrap()
            .record;

        let error = store
            .update_owned(2, "worker", "lease-token", running, None)
            .await
            .unwrap_err();
        assert_eq!(error, InvestigationStoreError::LeaseLost);
        assert_eq!(
            store
                .renew_lease(
                    &id,
                    "worker",
                    "lease-token",
                    std::time::Duration::from_secs(60),
                )
                .await
                .unwrap_err(),
            InvestigationStoreError::LeaseLost
        );
    }

    #[tokio::test]
    async fn lease_renewal_preserves_version_and_survives_stale_semantic_update() {
        let store = InMemoryInvestigationStore::new();
        let created = store.create(create_input("renew-lease")).await.unwrap();
        let mut running = created.record;
        running.status = InvestigationStatus::Running;
        running.lease = Some(lease(chrono::Utc::now() + chrono::Duration::seconds(30)));
        let running = store
            .update(1, running, Some(started_event()))
            .await
            .unwrap()
            .record;
        let stale = running.clone();

        store
            .renew_lease(
                &running.id,
                "worker",
                "lease-token",
                std::time::Duration::from_secs(120),
            )
            .await
            .unwrap();
        let renewed = store.get(&running.id).await.unwrap().unwrap();
        assert_eq!(renewed.version, 2);
        assert!(
            renewed.lease.as_ref().unwrap().expires_at > stale.lease.as_ref().unwrap().expires_at
        );
        assert_eq!(
            store
                .renew_lease(
                    &running.id,
                    "other-worker",
                    "lease-token",
                    std::time::Duration::from_secs(120),
                )
                .await
                .unwrap_err(),
            InvestigationStoreError::LeaseLost
        );

        let renewed_expiry = renewed.lease.as_ref().unwrap().expires_at;
        let mut semantic = stale;
        semantic.objective = "Use the latest incident context".to_string();
        let updated = store
            .update_owned(2, "worker", "lease-token", semantic, None)
            .await
            .unwrap()
            .record;
        assert_eq!(updated.version, 3);
        assert_eq!(updated.lease.unwrap().expires_at, renewed_expiry);
    }

    #[tokio::test]
    async fn active_check_is_read_only_and_fences_control_changes() {
        let store = InMemoryInvestigationStore::new();
        let created = store.create(create_input("active-check")).await.unwrap();
        let id = created.record.id;
        let mut running = created.record;
        running.status = InvestigationStatus::Running;
        running.lease = Some(lease(chrono::Utc::now() + chrono::Duration::minutes(1)));
        let running = store
            .update(1, running, Some(started_event()))
            .await
            .unwrap()
            .record;

        store
            .check_active(&id, "worker", "lease-token", 0)
            .await
            .unwrap();
        assert_eq!(store.get(&id).await.unwrap().unwrap().version, 2);
        assert_eq!(
            store
                .check_active(&id, "other-worker", "lease-token", 0)
                .await
                .unwrap_err(),
            InvestigationStoreError::LeaseLost
        );

        let mut steered = running;
        steered.steering.push(SteeringInput {
            id: "steer-1".to_string(),
            instruction: "inspect the database pool".to_string(),
            actor: "on-call".to_string(),
            created_at: chrono::Utc::now(),
        });
        let steered = store
            .update_owned(2, "worker", "lease-token", steered, None)
            .await
            .unwrap()
            .record;
        assert_eq!(
            store
                .check_active(&id, "worker", "lease-token", 0)
                .await
                .unwrap_err(),
            InvestigationStoreError::ExecutionSuperseded
        );
        store
            .check_active(&id, "worker", "lease-token", 1)
            .await
            .unwrap();
        assert_eq!(
            store
                .update_active(3, "worker", "lease-token", 0, steered.clone(), None,)
                .await
                .unwrap_err(),
            InvestigationStoreError::ExecutionSuperseded
        );

        let mut cancelled = steered;
        cancelled.cancel_requested = true;
        store
            .update_owned(3, "worker", "lease-token", cancelled, None)
            .await
            .unwrap();
        assert_eq!(
            store
                .check_active(&id, "worker", "lease-token", 1)
                .await
                .unwrap_err(),
            InvestigationStoreError::ExecutionCancelled
        );
        let cancelled = store.get(&id).await.unwrap().unwrap();
        assert_eq!(
            store
                .update_active(4, "worker", "lease-token", 1, cancelled, None)
                .await
                .unwrap_err(),
            InvestigationStoreError::ExecutionCancelled
        );
    }
}
