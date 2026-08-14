#![cfg(feature = "integration-session-store")]

//! Integration tests for the Redis/Valkey session-store backend against a
//! live server (`docs/design/session-storage.md` §12).
//!
//! Requires a reachable Redis/Valkey; point `AURA_TEST_REDIS_URL` at it
//! (default `redis://127.0.0.1:6379`). Locally:
//!
//! ```sh
//! docker run --rm -d -p 6379:6379 valkey/valkey:8
//! cargo test -p aura-web-server --features integration-session-store --test redis_session_store_test
//! ```
//!
//! Each test namespaces its keys under a unique prefix with a short TTL, so
//! tests neither collide nor leave state behind.

use std::time::Duration;

use a2a::{ListTasksRequest, Message, Part, Role, Task, TaskState, TaskStatus};
use aura::hitl::{
    AgentScope, ApprovalDecision, ApprovalItem, ApprovalOrigin, ApprovalOutcome, ApprovalRequest,
    DecisionId, PROTOCOL_VERSION, ParkedApproval, PendingApprovals, ResolveError,
};
use aura::investigation::{
    InvestigationCreate, InvestigationLease, InvestigationMode, InvestigationRecord,
    InvestigationStatus, InvestigationStoreError, NewInvestigationEvent, NormalizedAlert,
    SteeringInput,
};
use aura::request_cancellation::RequestCancelToken;
use aura::session_store::ParkedApprovalRecord;
use aura_config::{RedisSessionStoreConfig, SessionStoreBackend};
use aura_events::investigation::{InvestigationActor, InvestigationEventData};
use aura_web_server::session_store::{RedisSessionStore, SessionStore};
use bytes::Bytes;
use futures_util::StreamExt;

fn redis_url() -> String {
    std::env::var("AURA_TEST_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string())
}

fn test_config(task_ttl_secs: u64) -> RedisSessionStoreConfig {
    RedisSessionStoreConfig {
        url: redis_url(),
        key_prefix: format!("aura:test:{}", uuid::Uuid::new_v4()),
        connect_timeout: std::time::Duration::from_secs(5),
        task_ttl_secs: std::num::NonZeroU64::new(task_ttl_secs),
        investigation_ttl_secs: std::num::NonZeroU64::new(task_ttl_secs),
    }
}

async fn connect(config: &RedisSessionStoreConfig) -> RedisSessionStore {
    RedisSessionStore::connect(config)
        .await
        .expect("failed to connect to redis; is it running? (see AURA_TEST_REDIS_URL)")
}

fn make_task(id: &str, ctx: &str, state: TaskState) -> Task {
    Task {
        id: id.to_string(),
        context_id: ctx.to_string(),
        status: TaskStatus {
            state,
            message: None,
            timestamp: None,
        },
        artifacts: None,
        history: None,
        metadata: None,
    }
}

fn list_req() -> ListTasksRequest {
    ListTasksRequest {
        context_id: None,
        status: None,
        page_size: None,
        page_token: None,
        history_length: None,
        status_timestamp_after: None,
        include_artifacts: None,
        tenant: None,
    }
}

fn make_investigation_create(dedupe: &str) -> InvestigationCreate {
    let alert = NormalizedAlert {
        source: "pagerduty".to_string(),
        external_id: "P123".to_string(),
        title: "Checkout errors".to_string(),
        description: Some("Elevated HTTP 500 rate".to_string()),
        severity: Some("critical".to_string()),
        occurred_at: None,
        url: Some("https://pagerduty.example/P123".to_string()),
        labels: std::collections::BTreeMap::new(),
        metadata: std::collections::BTreeMap::new(),
    };
    InvestigationCreate {
        idempotency_hash: dedupe.to_string(),
        request_fingerprint: "request-one".to_string(),
        record: InvestigationRecord::new(
            alert,
            InvestigationMode::Deep,
            "sre-investigator",
            "Find root cause",
            Some("checkout".to_string()),
        ),
        actor: InvestigationActor::webhook("pagerduty"),
        event: InvestigationEventData::Created {
            mode: "deep".to_string(),
            alert_source: "pagerduty".to_string(),
            external_alert_id: "P123".to_string(),
        },
    }
}

fn investigation_record_key(
    config: &RedisSessionStoreConfig,
    id: impl std::fmt::Display,
) -> String {
    format!("{}:investigation:{id}", config.key_prefix)
}

fn investigation_events_key(
    config: &RedisSessionStoreConfig,
    id: impl std::fmt::Display,
) -> String {
    format!("{}:investigation:{id}:events", config.key_prefix)
}

fn investigation_dedupe_key(config: &RedisSessionStoreConfig, hash: &str) -> String {
    format!("{}:investigation:dedupe:{hash}", config.key_prefix)
}

fn investigation_index_key(config: &RedisSessionStoreConfig) -> String {
    format!("{}:investigations", config.key_prefix)
}

fn investigation_queue_key(config: &RedisSessionStoreConfig) -> String {
    format!("{}:investigations:queue", config.key_prefix)
}

fn investigation_leases_key(config: &RedisSessionStoreConfig) -> String {
    format!("{}:investigations:leases", config.key_prefix)
}

#[tokio::test]
async fn investigation_create_deduplicates_across_instances() {
    let config = test_config(60);
    let store_a = connect(&config).await.investigations();
    let store_b = connect(&config).await.investigations();

    let first = store_a
        .create(make_investigation_create("delivery-1"))
        .await
        .unwrap();
    let duplicate = store_b
        .create(make_investigation_create("delivery-1"))
        .await
        .unwrap();

    assert!(first.created);
    assert!(!duplicate.created);
    assert_eq!(first.record.id, duplicate.record.id);
    assert_eq!(duplicate.event.sequence, 1);
}

#[tokio::test]
async fn investigation_update_is_single_winner_and_replayable() {
    let config = test_config(60);
    let store_a = connect(&config).await.investigations();
    let store_b = connect(&config).await.investigations();
    let created = store_a
        .create(make_investigation_create("delivery-2"))
        .await
        .unwrap();

    let mut from_a = created.record.clone();
    from_a.status = InvestigationStatus::Running;
    from_a.lease = Some(InvestigationLease {
        owner: "worker-a".to_string(),
        token: "token-a".to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::minutes(1),
    });
    let mut from_b = created.record.clone();
    from_b.status = InvestigationStatus::Running;
    from_b.lease = Some(InvestigationLease {
        owner: "worker-b".to_string(),
        token: "token-b".to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::minutes(1),
    });
    let update = |worker: &str| {
        Some(NewInvestigationEvent::now(
            InvestigationActor::system(worker),
            InvestigationEventData::Started {
                attempt: 1,
                worker_id: worker.to_string(),
            },
        ))
    };
    let (result_a, result_b) = tokio::join!(
        store_a.update(1, from_a, update("worker-a")),
        store_b.update(1, from_b, update("worker-b")),
    );
    assert_ne!(result_a.is_ok(), result_b.is_ok());
    let conflict = if result_a.is_err() {
        result_a
    } else {
        result_b
    };
    assert!(matches!(
        conflict.unwrap_err(),
        InvestigationStoreError::Conflict { .. }
    ));

    let events = store_a
        .events_after(&created.record.id, 0, 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].sequence, 1);
    assert_eq!(events[1].sequence, 2);
}

#[tokio::test]
async fn investigation_owned_update_rejects_expired_redis_lease() {
    let store = connect(&test_config(60)).await.investigations();
    let created = store
        .create(make_investigation_create("expired-owned-update"))
        .await
        .unwrap();
    let mut running = created.record;
    running.status = InvestigationStatus::Running;
    running.lease = Some(InvestigationLease {
        owner: "worker".to_string(),
        token: "lease-token".to_string(),
        expires_at: chrono::Utc::now() - chrono::Duration::seconds(1),
    });
    let running = store
        .update(
            1,
            running,
            Some(NewInvestigationEvent::now(
                InvestigationActor::system("worker"),
                InvestigationEventData::Started {
                    attempt: 1,
                    worker_id: "worker".to_string(),
                },
            )),
        )
        .await
        .unwrap()
        .record;

    let error = store
        .update_owned(2, "worker", "lease-token", running.clone(), None)
        .await
        .unwrap_err();
    assert_eq!(error, InvestigationStoreError::LeaseLost);

    let expired = store.expired_leases(chrono::Utc::now(), 10).await.unwrap();
    assert_eq!(expired.len(), 1);
    let mut interrupted = running;
    interrupted.status = InvestigationStatus::Interrupted;
    interrupted.lease = None;
    interrupted.completed_at = Some(chrono::Utc::now());
    store
        .update_expired(
            2,
            "lease-token",
            interrupted,
            Some(NewInvestigationEvent::now(
                InvestigationActor::system("reconciler"),
                InvestigationEventData::Interrupted {
                    reason: "lease expired".to_string(),
                },
            )),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn investigation_active_check_uses_durable_control_and_lease_state() {
    let store = connect(&test_config(60)).await.investigations();
    let created = store
        .create(make_investigation_create("active-check"))
        .await
        .unwrap();
    let id = created.record.id;
    let mut running = created.record;
    running.status = InvestigationStatus::Running;
    running.lease = Some(InvestigationLease {
        owner: "worker".to_string(),
        token: "lease-token".to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::minutes(1),
    });
    let running = store
        .update(
            1,
            running,
            Some(NewInvestigationEvent::now(
                InvestigationActor::system("worker"),
                InvestigationEventData::Started {
                    attempt: 1,
                    worker_id: "worker".to_string(),
                },
            )),
        )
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

#[tokio::test]
async fn undecodable_investigation_is_quarantined_without_blocking_queued_work() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let created = store
        .create(make_investigation_create("undecodable-active"))
        .await
        .unwrap();
    let id = created.record.id.to_string();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let healthy = store
        .create(make_investigation_create("healthy-after-corrupt"))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("HSET")
        .arg(format!("{}:investigation:{id}", config.key_prefix))
        .arg("record")
        .arg("not json")
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let queued = store.queued(10).await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, healthy.record.id);
    let queue_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(format!("{}:investigations:queue", config.key_prefix))
        .arg(&id)
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(queue_score.is_none());
    let index_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(format!("{}:investigations", config.key_prefix))
        .arg(&id)
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(index_score.is_some());
    assert!(matches!(
        store.get(&created.record.id).await.unwrap_err(),
        InvestigationStoreError::Backend(aura::session_store::SessionStoreError::Decode { .. })
    ));
}

#[tokio::test]
async fn binary_corrupt_investigation_is_quarantined_without_blocking_queued_work() {
    struct BinaryRecord;
    impl redis::ToRedisArgs for BinaryRecord {
        fn write_redis_args<W>(&self, out: &mut W)
        where
            W: ?Sized + redis::RedisWrite,
        {
            out.write_arg(b"\xff\xfe");
        }
    }

    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let corrupt = store
        .create(make_investigation_create("binary-corrupt-active"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let healthy = store
        .create(make_investigation_create("healthy-after-binary-corrupt"))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("HSET")
        .arg(format!(
            "{}:investigation:{}",
            config.key_prefix, corrupt.record.id
        ))
        .arg("record")
        .arg(BinaryRecord)
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let queued = store.queued(10).await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, healthy.record.id);
    let queue_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(format!("{}:investigations:queue", config.key_prefix))
        .arg(corrupt.record.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(queue_score.is_none());
}

#[tokio::test]
async fn invalid_lease_hash_field_is_quarantined_without_blocking_queued_work() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let corrupt = store
        .create(make_investigation_create("invalid-lease-field"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let healthy = store
        .create(make_investigation_create("healthy-after-invalid-lease"))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("HSET")
        .arg(format!(
            "{}:investigation:{}",
            config.key_prefix, corrupt.record.id
        ))
        .arg("lease_expires_at")
        .arg("not-a-timestamp")
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let queued = store.queued(10).await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, healthy.record.id);
    let queue_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(format!("{}:investigations:queue", config.key_prefix))
        .arg(corrupt.record.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(queue_score.is_none());
}

#[tokio::test]
async fn invalid_version_metadata_is_quarantined_without_blocking_queued_work() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let corrupt = store
        .create(make_investigation_create("invalid-version-field"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let healthy = store
        .create(make_investigation_create("healthy-after-invalid-version"))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("HSET")
        .arg(investigation_record_key(&config, corrupt.record.id))
        .arg("version")
        .arg("not-a-version")
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let queued = store.queued(10).await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, healthy.record.id);
    let queue_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(investigation_queue_key(&config))
        .arg(corrupt.record.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(queue_score.is_none());
    assert!(matches!(
        store.get(&corrupt.record.id).await.unwrap_err(),
        InvestigationStoreError::Backend(aura::session_store::SessionStoreError::Decode { .. })
    ));
}

#[tokio::test]
async fn wrong_type_timeline_is_quarantined_without_blocking_queued_work() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let corrupt = store
        .create(make_investigation_create("wrong-type-timeline"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let healthy = store
        .create(make_investigation_create(
            "healthy-after-wrong-type-timeline",
        ))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::pipe()
        .del(investigation_events_key(&config, corrupt.record.id))
        .set(
            investigation_events_key(&config, corrupt.record.id),
            "wrong type",
        )
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let queued = store.queued(10).await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, healthy.record.id);
    let queue_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(investigation_queue_key(&config))
        .arg(corrupt.record.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(queue_score.is_none());
}

#[tokio::test]
async fn empty_dedupe_metadata_is_quarantined_without_blocking_queued_work() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let corrupt = store
        .create(make_investigation_create("empty-dedupe-field"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let healthy = store
        .create(make_investigation_create("healthy-after-empty-dedupe"))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("HSET")
        .arg(investigation_record_key(&config, corrupt.record.id))
        .arg("dedupe_hash")
        .arg("")
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let queued = store.queued(10).await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, healthy.record.id);
    let queue_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(investigation_queue_key(&config))
        .arg(corrupt.record.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(queue_score.is_none());

    let mut claimed = queued[0].clone();
    claimed.status = InvestigationStatus::Running;
    claimed.lease = Some(InvestigationLease {
        owner: "worker".to_string(),
        token: "lease-token".to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::seconds(30),
    });
    let claimed = store
        .update(
            claimed.version,
            claimed,
            Some(NewInvestigationEvent::now(
                InvestigationActor::system("worker"),
                InvestigationEventData::Started {
                    attempt: 1,
                    worker_id: "worker".to_string(),
                },
            )),
        )
        .await
        .unwrap();
    assert_eq!(claimed.record.status, InvestigationStatus::Running);
}

#[tokio::test]
async fn mismatched_dedupe_mapping_is_quarantined_without_blocking_queued_work() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let corrupt = store
        .create(make_investigation_create("mismatched-dedupe-mapping"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let healthy = store
        .create(make_investigation_create("healthy-after-mismatched-dedupe"))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("SET")
        .arg(investigation_dedupe_key(
            &config,
            "mismatched-dedupe-mapping",
        ))
        .arg(format!("{}|request-one", healthy.record.id))
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let queued = store.queued(10).await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, healthy.record.id);
    let queue_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(investigation_queue_key(&config))
        .arg(corrupt.record.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(queue_score.is_none());
}

#[tokio::test]
async fn mismatched_record_id_is_quarantined_and_cannot_redirect_queued_work() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let corrupt = store
        .create(make_investigation_create("mismatched-record-id"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let healthy = store
        .create(make_investigation_create("healthy-after-mismatched-id"))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    let healthy_json = serde_json::to_string(&healthy.record).unwrap();
    redis::cmd("HSET")
        .arg(investigation_record_key(&config, corrupt.record.id))
        .arg("record")
        .arg(healthy_json)
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    assert!(matches!(
        store.get(&corrupt.record.id).await.unwrap_err(),
        InvestigationStoreError::Backend(aura::session_store::SessionStoreError::Decode { .. })
    ));
    let queued = store.queued(10).await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, healthy.record.id);
    let corrupt_queue_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(investigation_queue_key(&config))
        .arg(corrupt.record.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(corrupt_queue_score.is_none());
    assert_eq!(
        store
            .get(&healthy.record.id)
            .await
            .unwrap()
            .unwrap()
            .version,
        1
    );
}

#[tokio::test]
async fn noncanonical_queue_id_cannot_alias_a_healthy_record() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let healthy = store
        .create(make_investigation_create("healthy-with-aliased-queue-id"))
        .await
        .unwrap();
    let alias = healthy.record.id.to_string().replace('-', "");
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("ZADD")
        .arg(investigation_queue_key(&config))
        .arg(0)
        .arg(&alias)
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let queued = store.queued(10).await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, healthy.record.id);
    let alias_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(investigation_queue_key(&config))
        .arg(alias)
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(alias_score.is_none());
}

#[tokio::test]
async fn investigation_list_quarantines_corrupt_and_mismatched_records() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let corrupt = store
        .create(make_investigation_create("corrupt-list-record"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let mismatched = store
        .create(make_investigation_create("mismatched-list-record"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let healthy = store
        .create(make_investigation_create("healthy-list-record"))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::pipe()
        .hset(
            investigation_record_key(&config, corrupt.record.id),
            "record",
            "not json",
        )
        .hset(
            investigation_record_key(&config, mismatched.record.id),
            "record",
            serde_json::to_string(&healthy.record).unwrap(),
        )
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let records = store
        .list(&aura::investigation::InvestigationListQuery {
            limit: 10,
            oldest_first: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, healthy.record.id);
    for id in [corrupt.record.id, mismatched.record.id] {
        let index_score: Option<f64> = redis::cmd("ZSCORE")
            .arg(investigation_index_key(&config))
            .arg(id.to_string())
            .query_async(&mut raw)
            .await
            .unwrap();
        assert!(index_score.is_none());
    }
}

#[tokio::test]
async fn stale_non_running_lease_window_does_not_hide_expired_running_lease() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let expired = store
        .create(make_investigation_create("expired-behind-stale-leases"))
        .await
        .unwrap();
    let mut running = expired.record;
    running.status = InvestigationStatus::Running;
    running.lease = Some(InvestigationLease {
        owner: "worker".to_string(),
        token: "lease-token".to_string(),
        expires_at: chrono::Utc::now() - chrono::Duration::seconds(1),
    });
    let running = store
        .update(
            1,
            running,
            Some(NewInvestigationEvent::now(
                InvestigationActor::system("worker"),
                InvestigationEventData::Started {
                    attempt: 1,
                    worker_id: "worker".to_string(),
                },
            )),
        )
        .await
        .unwrap()
        .record;

    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    let mut pipe = redis::pipe();
    for index in 0..500 {
        let dedupe_hash = format!("stale-lease-{index}");
        let mut queued = make_investigation_create(&dedupe_hash).record;
        queued.version = 1;
        queued.last_event_sequence = 1;
        let id = queued.id.to_string();
        pipe.hset_multiple(
            investigation_record_key(&config, queued.id),
            &[
                ("version", "1".to_string()),
                ("status", "queued".to_string()),
                ("terminal", "0".to_string()),
                ("lease_owner", String::new()),
                ("lease_token", String::new()),
                ("lease_expires_at", "0".to_string()),
                ("cancel_requested", "0".to_string()),
                ("steering_count", "0".to_string()),
                ("terminal_expires_at", "0".to_string()),
                ("dedupe_hash", dedupe_hash.clone()),
                ("record", serde_json::to_string(&queued).unwrap()),
            ],
        )
        .ignore()
        .set(
            investigation_dedupe_key(&config, &dedupe_hash),
            format!("{id}|request-one"),
        )
        .ignore()
        .zadd(investigation_leases_key(&config), id, 0)
        .ignore();
    }
    pipe.query_async::<()>(&mut raw).await.unwrap();

    let records = store.expired_leases(chrono::Utc::now(), 500).await.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, running.id);
    let stale_remaining: usize = redis::cmd("ZCOUNT")
        .arg(investigation_leases_key(&config))
        .arg("-inf")
        .arg("+inf")
        .query_async(&mut raw)
        .await
        .unwrap();
    assert_eq!(stale_remaining, 1, "only the running lease remains indexed");
}

#[tokio::test]
async fn invalid_running_lease_window_does_not_hide_expired_running_lease() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let expired = store
        .create(make_investigation_create("expired-behind-invalid-leases"))
        .await
        .unwrap();
    let mut running = expired.record;
    running.status = InvestigationStatus::Running;
    running.lease = Some(InvestigationLease {
        owner: "worker".to_string(),
        token: "lease-token".to_string(),
        expires_at: chrono::Utc::now() - chrono::Duration::seconds(1),
    });
    let running = store
        .update(
            1,
            running,
            Some(NewInvestigationEvent::now(
                InvestigationActor::system("worker"),
                InvestigationEventData::Started {
                    attempt: 1,
                    worker_id: "worker".to_string(),
                },
            )),
        )
        .await
        .unwrap()
        .record;

    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    let mut pipe = redis::pipe();
    for index in 0..501 {
        let dedupe_hash = format!("invalid-running-lease-{index}");
        let mut invalid = make_investigation_create(&dedupe_hash).record;
        invalid.version = 1;
        invalid.last_event_sequence = 1;
        invalid.status = InvestigationStatus::Running;
        invalid.lease = Some(InvestigationLease {
            owner: "worker".to_string(),
            token: "lease-token".to_string(),
            expires_at: chrono::Utc::now() - chrono::Duration::seconds(1),
        });
        let id = invalid.id.to_string();
        pipe.hset_multiple(
            investigation_record_key(&config, invalid.id),
            &[
                ("version", "1".to_string()),
                ("status", "running".to_string()),
                ("terminal", "0".to_string()),
                ("lease_owner", String::new()),
                ("lease_token", String::new()),
                ("lease_expires_at", "0".to_string()),
                ("cancel_requested", "0".to_string()),
                ("steering_count", "0".to_string()),
                ("terminal_expires_at", "0".to_string()),
                ("dedupe_hash", dedupe_hash.clone()),
                ("record", serde_json::to_string(&invalid).unwrap()),
            ],
        )
        .ignore()
        .zadd(investigation_events_key(&config, invalid.id), "event", 1)
        .ignore()
        .set(
            investigation_dedupe_key(&config, &dedupe_hash),
            format!("{id}|request-one"),
        )
        .ignore()
        .zadd(investigation_leases_key(&config), id, 0)
        .ignore();
    }
    pipe.query_async::<()>(&mut raw).await.unwrap();

    let records = store.expired_leases(chrono::Utc::now(), 500).await.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, running.id);
    let remaining: usize = redis::cmd("ZCOUNT")
        .arg(investigation_leases_key(&config))
        .arg("-inf")
        .arg("+inf")
        .query_async(&mut raw)
        .await
        .unwrap();
    assert_eq!(remaining, 1, "only the valid running lease remains indexed");
}

#[tokio::test]
async fn investigation_lease_renewal_is_metadata_only() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let created = store
        .create(make_investigation_create("metadata-only-renewal"))
        .await
        .unwrap();
    let mut running = created.record;
    running.status = InvestigationStatus::Running;
    running.lease = Some(InvestigationLease {
        owner: "worker".to_string(),
        token: "lease-token".to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::seconds(30),
    });
    let running = store
        .update(
            1,
            running,
            Some(NewInvestigationEvent::now(
                InvestigationActor::system("worker"),
                InvestigationEventData::Started {
                    attempt: 1,
                    worker_id: "worker".to_string(),
                },
            )),
        )
        .await
        .unwrap()
        .record;
    let stale = running.clone();

    store
        .renew_lease(
            &running.id,
            "worker",
            "lease-token",
            Duration::from_secs(120),
        )
        .await
        .unwrap();
    let renewed = store.get(&running.id).await.unwrap().unwrap();
    assert_eq!(renewed.version, 2);
    assert!(renewed.lease.as_ref().unwrap().expires_at > stale.lease.as_ref().unwrap().expires_at);
    assert_eq!(
        store
            .renew_lease(
                &running.id,
                "other-worker",
                "lease-token",
                Duration::from_secs(120),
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
async fn lease_renewal_cannot_resurrect_a_terminal_projection() {
    let config = test_config(60);
    let store_a = connect(&config).await.investigations();
    let store_b = connect(&config).await.investigations();
    let created = store_a
        .create(make_investigation_create("renewal-terminal-race"))
        .await
        .unwrap();
    let mut running = created.record;
    running.status = InvestigationStatus::Running;
    running.lease = Some(InvestigationLease {
        owner: "worker".to_string(),
        token: "lease-token".to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::seconds(60),
    });
    let running = store_a
        .update(
            1,
            running,
            Some(NewInvestigationEvent::now(
                InvestigationActor::system("worker"),
                InvestigationEventData::Started {
                    attempt: 1,
                    worker_id: "worker".to_string(),
                },
            )),
        )
        .await
        .unwrap()
        .record;
    let mut completed = running;
    completed.status = InvestigationStatus::Completed;
    completed.lease = None;
    completed.completed_at = Some(chrono::Utc::now());

    let (renewal, completion) = tokio::join!(
        store_a.renew_lease(
            &completed.id,
            "worker",
            "lease-token",
            Duration::from_secs(120),
        ),
        store_b.update_owned(
            2,
            "worker",
            "lease-token",
            completed.clone(),
            Some(NewInvestigationEvent::now(
                InvestigationActor::system("worker"),
                InvestigationEventData::Completed {
                    report_id: "report".to_string(),
                    evidence_count: 0,
                    duration_ms: 1,
                },
            )),
        ),
    );
    completion.unwrap();
    assert!(matches!(
        renewal,
        Ok(()) | Err(InvestigationStoreError::LeaseLost)
    ));
    let final_record = store_a.get(&completed.id).await.unwrap().unwrap();
    assert_eq!(final_record.version, 3);
    assert_eq!(final_record.status, InvestigationStatus::Completed);
    assert!(final_record.lease.is_none());

    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    let lease_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(investigation_leases_key(&config))
        .arg(completed.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(lease_score.is_none());
}

#[tokio::test]
async fn create_wrong_type_preflight_leaves_no_partial_investigation() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let create = make_investigation_create("create-wrong-type");
    let id = create.record.id;
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("SET")
        .arg(investigation_queue_key(&config))
        .arg("wrong type")
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    assert!(store.create(create).await.is_err());
    let created_keys: usize = redis::cmd("EXISTS")
        .arg(investigation_record_key(&config, id))
        .arg(investigation_events_key(&config, id))
        .arg(investigation_dedupe_key(&config, "create-wrong-type"))
        .query_async(&mut raw)
        .await
        .unwrap();
    assert_eq!(created_keys, 0);
}

#[tokio::test]
async fn update_wrong_type_preflight_leaves_projection_and_timeline_unchanged() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let created = store
        .create(make_investigation_create("update-wrong-type"))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("SET")
        .arg(investigation_leases_key(&config))
        .arg("wrong type")
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let mut running = created.record.clone();
    running.status = InvestigationStatus::Running;
    running.lease = Some(InvestigationLease {
        owner: "worker".to_string(),
        token: "lease-token".to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::seconds(30),
    });
    assert!(
        store
            .update(
                1,
                running,
                Some(NewInvestigationEvent::now(
                    InvestigationActor::system("worker"),
                    InvestigationEventData::Started {
                        attempt: 1,
                        worker_id: "worker".to_string(),
                    },
                )),
            )
            .await
            .is_err()
    );

    let unchanged = store.get(&created.record.id).await.unwrap().unwrap();
    assert_eq!(unchanged.version, 1);
    assert_eq!(unchanged.status, InvestigationStatus::Queued);
    assert!(unchanged.lease.is_none());
    let events = store.events_after(&created.record.id, 0, 10).await.unwrap();
    assert_eq!(events.len(), 1);
}

#[tokio::test]
async fn missing_dedupe_metadata_cannot_partially_commit_an_update() {
    let config = test_config(60);
    let store = connect(&config).await.investigations();
    let created = store
        .create(make_investigation_create("missing-dedupe-field"))
        .await
        .unwrap();
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::cmd("HDEL")
        .arg(format!(
            "{}:investigation:{}",
            config.key_prefix, created.record.id
        ))
        .arg("dedupe_hash")
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let mut running = created.record.clone();
    running.status = InvestigationStatus::Running;
    running.started_at = Some(chrono::Utc::now());
    running.lease = Some(InvestigationLease {
        owner: "worker".to_string(),
        token: "lease-token".to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::seconds(30),
    });
    assert!(store.update(1, running, None).await.is_err());

    let unchanged_json: String = redis::cmd("HGET")
        .arg(investigation_record_key(&config, created.record.id))
        .arg("record")
        .query_async(&mut raw)
        .await
        .unwrap();
    let unchanged: InvestigationRecord = serde_json::from_str(&unchanged_json).unwrap();
    assert_eq!(unchanged.version, 1);
    assert_eq!(unchanged.status, InvestigationStatus::Queued);
    assert!(unchanged.lease.is_none());
    let queue_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(format!("{}:investigations:queue", config.key_prefix))
        .arg(created.record.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(queue_score.is_some());

    tokio::time::sleep(Duration::from_millis(2)).await;
    let healthy = store
        .create(make_investigation_create("healthy-after-missing-dedupe"))
        .await
        .unwrap();
    let queued = store.queued(10).await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, healthy.record.id);
    let queue_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(format!("{}:investigations:queue", config.key_prefix))
        .arg(created.record.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(queue_score.is_none());
}

#[tokio::test]
async fn investigation_idempotency_key_rejects_a_different_request() {
    let store = connect(&test_config(60)).await.investigations();
    store
        .create(make_investigation_create("reused-delivery"))
        .await
        .unwrap();
    let mut different = make_investigation_create("reused-delivery");
    different.request_fingerprint = "request-two".to_string();

    let error = store.create(different).await.unwrap_err();
    assert_eq!(error, InvestigationStoreError::IdempotencyConflict);
}

#[tokio::test]
async fn investigation_ttl_starts_only_after_terminal_status() {
    let config = test_config(1);
    let store = connect(&config).await.investigations();
    let created = store
        .create(make_investigation_create("terminal-ttl"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let mut cancelled = store.get(&created.record.id).await.unwrap().unwrap();
    cancelled.status = InvestigationStatus::Cancelled;
    cancelled.cancel_requested = true;
    cancelled.completed_at = Some(chrono::Utc::now());
    store
        .update(
            cancelled.version,
            cancelled,
            Some(NewInvestigationEvent::now(
                InvestigationActor::system("test"),
                InvestigationEventData::Cancelled { reason: None },
            )),
        )
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert!(store.get(&created.record.id).await.unwrap().is_none());
    let recreated = store
        .create(make_investigation_create("terminal-ttl"))
        .await
        .unwrap();
    assert!(recreated.created);
    assert_ne!(recreated.record.id, created.record.id);
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    let old_index_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(format!("{}:investigations", config.key_prefix))
        .arg(created.record.id.to_string())
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(old_index_score.is_none());
}

#[tokio::test]
async fn ping_succeeds() {
    let store = connect(&test_config(60)).await;
    store.ping().await.expect("ping failed");
    assert_eq!(store.backend(), SessionStoreBackend::Redis);
}

#[tokio::test]
async fn connect_to_unreachable_backend_fails_fast() {
    let config = RedisSessionStoreConfig {
        url: "redis://127.0.0.1:1".to_string(),
        connect_timeout: std::time::Duration::from_secs(1),
        ..test_config(60)
    };
    let started = std::time::Instant::now();
    let result = RedisSessionStore::connect(&config).await;
    assert!(result.is_err());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "connect did not fail fast: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn create_get_roundtrip_preserves_task() {
    let tasks = connect(&test_config(60)).await.tasks();

    let mut task = make_task("t1", "c1", TaskState::Submitted);
    task.history = Some(vec![
        Message::new(Role::User, vec![Part::text("hello")]),
        Message::new(Role::Agent, vec![Part::text("hi")]),
    ]);
    task.metadata = Some(std::collections::HashMap::from([(
        "k".to_string(),
        serde_json::json!("v"),
    )]));

    let version = tasks.create(task.clone()).await.unwrap();
    assert_eq!(version, 1);

    let got = tasks.get("t1").await.unwrap().expect("task not found");
    assert_eq!(got.id, "t1");
    assert_eq!(got.context_id, "c1");
    assert_eq!(got.status.state, TaskState::Submitted);
    assert_eq!(got.history.as_ref().unwrap().len(), 2);
    assert_eq!(
        got.metadata,
        Some(std::collections::HashMap::from([(
            "k".to_string(),
            serde_json::json!("v"),
        )]))
    );
}

#[tokio::test]
async fn duplicate_create_is_rejected() {
    let tasks = connect(&test_config(60)).await.tasks();
    let task = make_task("t1", "c1", TaskState::Submitted);
    tasks.create(task.clone()).await.unwrap();
    assert!(tasks.create(task).await.is_err());
}

#[tokio::test]
async fn update_bumps_version_and_replaces_task() {
    let tasks = connect(&test_config(60)).await.tasks();
    tasks
        .create(make_task("t1", "c1", TaskState::Submitted))
        .await
        .unwrap();

    let v2 = tasks
        .update(make_task("t1", "c1", TaskState::Working))
        .await
        .unwrap();
    assert_eq!(v2, 2);
    let v3 = tasks
        .update(make_task("t1", "c1", TaskState::Completed))
        .await
        .unwrap();
    assert_eq!(v3, 3);

    let got = tasks.get("t1").await.unwrap().unwrap();
    assert_eq!(got.status.state, TaskState::Completed);
}

#[tokio::test]
async fn update_of_unknown_task_is_not_found() {
    let tasks = connect(&test_config(60)).await.tasks();
    assert!(
        tasks
            .update(make_task("missing", "c1", TaskState::Working))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn get_of_unknown_task_is_none() {
    let tasks = connect(&test_config(60)).await.tasks();
    assert!(tasks.get("missing").await.unwrap().is_none());
}

#[tokio::test]
async fn list_filters_by_context_and_status() {
    let tasks = connect(&test_config(60)).await.tasks();
    tasks
        .create(make_task("t1", "c1", TaskState::Submitted))
        .await
        .unwrap();
    tasks
        .create(make_task("t2", "c2", TaskState::Working))
        .await
        .unwrap();
    tasks
        .create(make_task("t3", "c1", TaskState::Completed))
        .await
        .unwrap();

    let by_ctx = tasks
        .list(&ListTasksRequest {
            context_id: Some("c1".to_string()),
            ..list_req()
        })
        .await
        .unwrap();
    assert_eq!(by_ctx.total_size, 2);
    let ids: Vec<&str> = by_ctx.tasks.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, ["t1", "t3"]);

    let by_status = tasks
        .list(&ListTasksRequest {
            status: Some(TaskState::Working),
            ..list_req()
        })
        .await
        .unwrap();
    assert_eq!(by_status.total_size, 1);
    assert_eq!(by_status.tasks[0].id, "t2");

    let all = tasks.list(&list_req()).await.unwrap();
    assert_eq!(all.total_size, 3);
}

#[tokio::test]
async fn list_paginates_with_offset_tokens() {
    let tasks = connect(&test_config(60)).await.tasks();
    for i in 0..5 {
        tasks
            .create(make_task(&format!("t{i}"), "c1", TaskState::Submitted))
            .await
            .unwrap();
    }

    let page1 = tasks
        .list(&ListTasksRequest {
            page_size: Some(2),
            ..list_req()
        })
        .await
        .unwrap();
    assert_eq!(page1.tasks.len(), 2);
    assert_eq!(page1.total_size, 5);
    assert!(!page1.next_page_token.is_empty());

    let page2 = tasks
        .list(&ListTasksRequest {
            page_size: Some(2),
            page_token: Some(page1.next_page_token),
            ..list_req()
        })
        .await
        .unwrap();
    let ids: Vec<&str> = page2.tasks.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, ["t2", "t3"]);
}

#[tokio::test]
async fn list_truncates_history_to_newest() {
    let tasks = connect(&test_config(60)).await.tasks();
    let mut task = make_task("t1", "c1", TaskState::Working);
    task.history = Some(vec![
        Message::new(Role::User, vec![Part::text("1")]),
        Message::new(Role::Agent, vec![Part::text("2")]),
        Message::new(Role::User, vec![Part::text("3")]),
    ]);
    tasks.create(task).await.unwrap();

    let resp = tasks
        .list(&ListTasksRequest {
            history_length: Some(1),
            ..list_req()
        })
        .await
        .unwrap();
    assert_eq!(resp.tasks[0].history.as_ref().unwrap().len(), 1);
}

/// Cross-instance simulation (§12): two independent backend handles sharing one
/// Redis — a task created through "instance A" is visible to "instance B" by get, list,
/// and history-by-context, and B can update it.
#[tokio::test]
async fn task_created_on_one_instance_is_visible_and_updatable_on_another() {
    let config = test_config(60);
    let instance_a = connect(&config).await.tasks();
    let instance_b = connect(&config).await.tasks();

    let mut task = make_task("t1", "ctx-shared", TaskState::Working);
    task.history = Some(vec![Message::new(Role::User, vec![Part::text("q")])]);
    instance_a.create(task).await.unwrap();

    let got = instance_b
        .get("t1")
        .await
        .unwrap()
        .expect("instance B cannot see t1");
    assert_eq!(got.status.state, TaskState::Working);
    assert_eq!(got.history.as_ref().unwrap().len(), 1);

    let by_ctx = instance_b
        .list(&ListTasksRequest {
            context_id: Some("ctx-shared".to_string()),
            ..list_req()
        })
        .await
        .unwrap();
    assert_eq!(by_ctx.total_size, 1);

    let v2 = instance_b
        .update(make_task("t1", "ctx-shared", TaskState::Completed))
        .await
        .unwrap();
    assert_eq!(v2, 2);
    let got = instance_a.get("t1").await.unwrap().unwrap();
    assert_eq!(got.status.state, TaskState::Completed);
}

/// Expired tasks disappear from `get`, and `list` prunes their ids from the
/// index instead of erroring on the missing record.
#[tokio::test]
async fn expired_task_is_gone_and_pruned_from_list() {
    let tasks = connect(&test_config(1)).await.tasks();
    tasks
        .create(make_task("t1", "c1", TaskState::Submitted))
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(1600)).await;

    assert!(tasks.get("t1").await.unwrap().is_none());
    let resp = tasks.list(&list_req()).await.unwrap();
    assert_eq!(resp.total_size, 0);
}

// ---------------------------------------------------------------------------
// HITL approval store
// ---------------------------------------------------------------------------

fn make_parked(request_id: &str, ttl: Duration) -> ParkedApproval {
    let now = chrono::Utc::now();
    ParkedApproval {
        request: ApprovalRequest {
            version: PROTOCOL_VERSION,
            decision_id: DecisionId::generate(),
            request_id: request_id.to_string(),
            scope: AgentScope::Single { session_id: None },
            origin: ApprovalOrigin::ConfigGate {
                matched_pattern: "kubectl_*".to_string(),
            },
            items: vec![ApprovalItem {
                tool_name: "kubectl_delete".to_string(),
                arguments: serde_json::json!({"pod": "web-1"}),
                tool_call_intent: Some("restarting to pick up the config change".to_string()),
            }],
        },
        registered_at: now,
        expires_at: now + chrono::Duration::from_std(ttl).unwrap(),
    }
}

#[tokio::test]
async fn approval_register_get_roundtrip_preserves_record() {
    let config = test_config(60);
    let instance_a = connect(&config).await.approvals();
    let instance_b = connect(&config).await.approvals();

    let parked = make_parked("req-1", Duration::from_secs(60));
    let id = parked.request.decision_id;
    let expected = ParkedApprovalRecord::from(&parked);
    instance_a.register(parked).await.unwrap();

    let restored = instance_b
        .get(&id)
        .await
        .unwrap()
        .expect("instance B sees approval");
    assert_eq!(ParkedApprovalRecord::from(&restored), expected);
}

#[tokio::test]
async fn approval_resolve_is_at_most_once_across_instances() {
    let config = test_config(60);
    let instance_a = connect(&config).await.approvals();
    let instance_b = connect(&config).await.approvals();

    let parked = make_parked("req-2", Duration::from_secs(60));
    let id = parked.request.decision_id;
    instance_a.register(parked).await.unwrap();

    instance_b
        .resolve(&id, ApprovalDecision::Approved)
        .await
        .expect("first resolve wins");
    assert_eq!(
        instance_a.resolve(&id, ApprovalDecision::Approved).await,
        Err(ResolveError::NotFound)
    );
    assert!(instance_a.get(&id).await.unwrap().is_none());
}

#[tokio::test]
async fn approval_concurrent_resolves_have_exactly_one_winner() {
    let config = test_config(60);
    let instance_a = connect(&config).await.approvals();
    let instance_b = connect(&config).await.approvals();

    let parked = make_parked("req-3", Duration::from_secs(60));
    let id = parked.request.decision_id;
    instance_a.register(parked).await.unwrap();

    let (a, b) = tokio::join!(
        instance_a.resolve(&id, ApprovalDecision::Approved),
        instance_b.resolve(&id, ApprovalDecision::Approved),
    );
    assert_eq!(
        [a.is_ok(), b.is_ok()].iter().filter(|ok| **ok).count(),
        1,
        "exactly one resolver must win: {a:?} / {b:?}"
    );
}

#[tokio::test]
async fn approval_remove_makes_resolve_not_found() {
    let approvals = connect(&test_config(60)).await.approvals();
    let parked = make_parked("req-4", Duration::from_secs(60));
    let id = parked.request.decision_id;
    approvals.register(parked).await.unwrap();

    approvals.remove(&id).await.unwrap();

    assert_eq!(
        approvals.resolve(&id, ApprovalDecision::Approved).await,
        Err(ResolveError::NotFound)
    );
}

#[tokio::test]
async fn approval_cancel_request_removes_only_matching() {
    let approvals = connect(&test_config(60)).await.approvals();
    let cancel = make_parked("req-cancel", Duration::from_secs(60));
    let keep = make_parked("req-keep", Duration::from_secs(60));
    let cancel_id = cancel.request.decision_id;
    let keep_id = keep.request.decision_id;
    approvals.register(cancel).await.unwrap();
    approvals.register(keep).await.unwrap();

    approvals.cancel_request("req-cancel").await.unwrap();

    assert!(approvals.get(&cancel_id).await.unwrap().is_none());
    assert!(approvals.get(&keep_id).await.unwrap().is_some());
}

#[tokio::test]
async fn approval_expires_with_its_record_ttl() {
    let approvals = connect(&test_config(60)).await.approvals();
    let parked = make_parked("req-ttl", Duration::from_secs(1));
    let id = parked.request.decision_id;
    approvals.register(parked).await.unwrap();

    tokio::time::sleep(Duration::from_millis(1600)).await;

    assert!(approvals.get(&id).await.unwrap().is_none());
    assert_eq!(
        approvals.resolve(&id, ApprovalDecision::Approved).await,
        Err(ResolveError::NotFound)
    );
}

// ---------------------------------------------------------------------------
// Event bus
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bus_delivers_across_instances() {
    let config = test_config(60);
    let instance_a = connect(&config).await.bus();
    let instance_b = connect(&config).await.bus();

    let mut sub = instance_a.subscribe("topic-x").await.unwrap();
    instance_b
        .publish("topic-x", Bytes::from_static(b"hello"))
        .await
        .unwrap();

    let payload = tokio::time::timeout(Duration::from_secs(5), sub.next())
        .await
        .expect("delivery within 5s")
        .expect("stream open");
    assert_eq!(payload, Bytes::from_static(b"hello"));
}

#[tokio::test]
async fn bus_fans_out_to_all_subscribers() {
    let config = test_config(60);
    let bus = connect(&config).await.bus();

    let mut sub_a = bus.subscribe("topic-fan").await.unwrap();
    let mut sub_b = bus.subscribe("topic-fan").await.unwrap();
    bus.publish("topic-fan", Bytes::from_static(b"payload"))
        .await
        .unwrap();

    for sub in [&mut sub_a, &mut sub_b] {
        let payload = tokio::time::timeout(Duration::from_secs(5), sub.next())
            .await
            .expect("delivery within 5s")
            .expect("stream open");
        assert_eq!(payload, Bytes::from_static(b"payload"));
    }
}

#[tokio::test]
async fn bus_topics_are_independent() {
    let config = test_config(60);
    let bus = connect(&config).await.bus();

    let mut sub_a = bus.subscribe("topic-a").await.unwrap();
    let mut sub_b = bus.subscribe("topic-b").await.unwrap();
    bus.publish("topic-a", Bytes::from_static(b"for-a"))
        .await
        .unwrap();
    bus.publish("topic-b", Bytes::from_static(b"for-b"))
        .await
        .unwrap();

    let a = tokio::time::timeout(Duration::from_secs(5), sub_a.next())
        .await
        .unwrap()
        .unwrap();
    let b = tokio::time::timeout(Duration::from_secs(5), sub_b.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a, Bytes::from_static(b"for-a"));
    assert_eq!(b, Bytes::from_static(b"for-b"));
}

#[tokio::test]
async fn bus_publish_without_subscribers_is_ok() {
    let bus = connect(&test_config(60)).await.bus();
    bus.publish("nobody-home", Bytes::from_static(b"x"))
        .await
        .unwrap();
}

/// Deployments with different key prefixes sharing one Redis must not hear
/// each other's topics.
#[tokio::test]
async fn bus_prefixes_isolate_deployments() {
    let config_a = test_config(60);
    let config_b = test_config(60);
    let instance_a = connect(&config_a).await.bus();
    let instance_b = connect(&config_b).await.bus();

    let mut sub = instance_a.subscribe("topic-shared").await.unwrap();
    instance_b
        .publish("topic-shared", Bytes::from_static(b"other-deployment"))
        .await
        .unwrap();
    instance_a
        .publish("topic-shared", Bytes::from_static(b"same-deployment"))
        .await
        .unwrap();

    let payload = tokio::time::timeout(Duration::from_secs(5), sub.next())
        .await
        .expect("delivery within 5s")
        .expect("stream open");
    assert_eq!(payload, Bytes::from_static(b"same-deployment"));
}

// ---------------------------------------------------------------------------
// Cross-instance approval wake (full stack: §6.1)
// ---------------------------------------------------------------------------

/// The §6.1 flow over live Redis: an approval parked through one instance's
/// registry is resolved through another instance's registry, and the parking instance's
/// suspended await wakes with the decision.
#[tokio::test]
async fn approval_parked_on_one_instance_wakes_when_resolved_on_another() {
    let config = test_config(60);
    let store_a = connect(&config).await;
    let store_b = connect(&config).await;
    let instance_a = PendingApprovals::with_backend(store_a.approvals(), store_a.bus());
    let instance_b = PendingApprovals::with_backend(store_b.approvals(), store_b.bus());
    let cancel = RequestCancelToken::unbound();

    let parked = make_parked("req-cross", Duration::from_secs(30));
    let request = parked.request;
    let id = request.decision_id;
    let handle = instance_a.register(request, Duration::from_secs(30)).await;

    instance_b
        .resolve(&id, ApprovalDecision::Approved)
        .await
        .expect("resolve through the other instance succeeds");

    let outcome = tokio::time::timeout(Duration::from_secs(5), handle.outcome(&cancel))
        .await
        .expect("wake must arrive well before the approval timeout");
    assert_eq!(
        outcome,
        ApprovalOutcome::Decided(ApprovalDecision::Approved)
    );
}

// ---------------------------------------------------------------------------
// A2A streaming/cancel over the bus (full stack: §6.2)
// ---------------------------------------------------------------------------

mod a2a_bridge {
    use std::sync::{Arc, Mutex};

    use a2a::{
        A2AError, Artifact, CancelTaskRequest, Message, Part, Role, SendMessageRequest,
        StreamResponse, SubscribeToTaskRequest, TaskArtifactUpdateEvent, TaskState, TaskStatus,
        TaskStatusUpdateEvent,
    };
    use a2a_server::middleware::ServiceParams;
    use a2a_server::{AgentExecutor, ExecutorContext, RequestHandler};
    use aura_web_server::a2a::{AuraRequestHandler, BusBridgedExecutor, SharedTaskStore};
    use futures_util::StreamExt;
    use futures_util::stream::BoxStream;
    use tokio::sync::Notify;

    use super::{Duration, connect, test_config};

    /// Scripted stand-in for one instance's executor: `execute` emits
    /// `Working`, waits for `release` (or ends silently on `stop`, the
    /// routed-cancel shape), then emits an artifact and `Completed`.
    struct FakeExecutor {
        release: Arc<Notify>,
        stop: Arc<Notify>,
        cancelled: Arc<Mutex<Vec<String>>>,
    }

    struct Handles {
        release: Arc<Notify>,
        cancelled: Arc<Mutex<Vec<String>>>,
    }

    fn status(task_id: &str, context_id: &str, state: TaskState) -> StreamResponse {
        StreamResponse::StatusUpdate(TaskStatusUpdateEvent {
            task_id: task_id.to_string(),
            context_id: context_id.to_string(),
            status: TaskStatus {
                state,
                message: None,
                timestamp: Some(chrono::Utc::now()),
            },
            metadata: None,
        })
    }

    impl AgentExecutor for FakeExecutor {
        fn execute(
            &self,
            ctx: ExecutorContext,
        ) -> BoxStream<'static, Result<StreamResponse, A2AError>> {
            let release = self.release.clone();
            let stop = self.stop.clone();
            Box::pin(async_stream::stream! {
                yield Ok(status(&ctx.task_id, &ctx.context_id, TaskState::Working));
                tokio::select! {
                    _ = stop.notified() => return,
                    _ = release.notified() => {}
                }
                yield Ok(StreamResponse::ArtifactUpdate(TaskArtifactUpdateEvent {
                    task_id: ctx.task_id.clone(),
                    context_id: ctx.context_id.clone(),
                    artifact: Artifact {
                        artifact_id: "response".to_string(),
                        name: None,
                        description: None,
                        parts: vec![Part::text("out")],
                        metadata: None,
                        extensions: None,
                    },
                    append: Some(false),
                    last_chunk: Some(true),
                    metadata: None,
                }));
                yield Ok(status(&ctx.task_id, &ctx.context_id, TaskState::Completed));
            })
        }

        fn cancel(
            &self,
            ctx: ExecutorContext,
        ) -> BoxStream<'static, Result<StreamResponse, A2AError>> {
            self.cancelled.lock().unwrap().push(ctx.task_id.clone());
            self.stop.notify_one();
            Box::pin(futures_util::stream::once(async move {
                Ok(status(&ctx.task_id, &ctx.context_id, TaskState::Canceled))
            }))
        }
    }

    /// One simulated instance: its own Redis connection, wrapped executor,
    /// and request handler.
    async fn instance(
        config: &aura_config::RedisSessionStoreConfig,
    ) -> (AuraRequestHandler, Handles) {
        let session_store = connect(config).await;
        let release = Arc::new(Notify::new());
        let stop = Arc::new(Notify::new());
        let cancelled = Arc::new(Mutex::new(Vec::new()));
        let executor = FakeExecutor {
            release: release.clone(),
            stop,
            cancelled: cancelled.clone(),
        };
        use aura_web_server::session_store::SessionStore;
        let task_store = SharedTaskStore::from_store(session_store.tasks());
        let handler = AuraRequestHandler::new(
            BusBridgedExecutor::new(executor, session_store.bus()),
            task_store,
            session_store.bus(),
        );
        (handler, Handles { release, cancelled })
    }

    fn send_request(task_id: &str, context_id: &str) -> SendMessageRequest {
        let mut message = Message::new(Role::User, vec![Part::text("hi")]);
        message.task_id = Some(task_id.to_string());
        message.context_id = Some(context_id.to_string());
        SendMessageRequest {
            message,
            configuration: None,
            metadata: None,
            tenant: None,
        }
    }

    #[tokio::test]
    async fn subscribe_on_other_instance_relays_execution_events() {
        let config = test_config(60);
        let (instance_a, handles_a) = instance(&config).await;
        let (instance_b, _handles_b) = instance(&config).await;
        let params = ServiceParams::new();

        instance_a
            .send_message(&params, send_request("t1", "c1"))
            .await
            .expect("send succeeds");

        let mut relay = instance_b
            .subscribe_to_task(
                &params,
                SubscribeToTaskRequest {
                    id: "t1".to_string(),
                    tenant: None,
                },
            )
            .await
            .expect("subscribe on the non-executing instance succeeds");

        let first = tokio::time::timeout(Duration::from_secs(5), relay.next())
            .await
            .expect("snapshot within 5s")
            .expect("stream open")
            .expect("frame ok");
        match first {
            StreamResponse::Task(task) => assert!(!task.status.state.is_terminal()),
            other => panic!("expected snapshot Task frame, got {other:?}"),
        }

        handles_a.release.notify_one();

        let mut saw_artifact = false;
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), relay.next())
                .await
                .expect("frame within 5s")
                .expect("stream open")
                .expect("frame ok");
            match frame {
                StreamResponse::ArtifactUpdate(_) => saw_artifact = true,
                StreamResponse::StatusUpdate(update)
                    if update.status.state == TaskState::Completed =>
                {
                    break;
                }
                _ => {}
            }
        }
        assert!(saw_artifact, "artifact frame must reach the relay");
    }

    #[tokio::test]
    async fn cancel_on_other_instance_stops_the_executing_instance() {
        let config = test_config(60);
        let (instance_a, handles_a) = instance(&config).await;
        let (instance_b, _handles_b) = instance(&config).await;
        let params = ServiceParams::new();

        instance_a
            .send_message(&params, send_request("t2", "c2"))
            .await
            .expect("send succeeds");

        let task = instance_b
            .cancel_task(
                &params,
                CancelTaskRequest {
                    id: "t2".to_string(),
                    metadata: None,
                    tenant: None,
                },
            )
            .await
            .expect("cancel on the non-executing instance succeeds");
        assert_eq!(task.status.state, TaskState::Canceled);

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if handles_a
                    .cancelled
                    .lock()
                    .unwrap()
                    .contains(&"t2".to_string())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("routed cancel reaches the executing instance");

        use aura_web_server::session_store::SessionStore as _;
        let stored = super::connect(&config)
            .await
            .tasks()
            .get("t2")
            .await
            .unwrap()
            .expect("task in store");
        assert_eq!(stored.status.state, TaskState::Canceled);
    }

    /// The executing instance's own subscribers must learn the outcome of a
    /// cancel driven from elsewhere: stopping the execution ends its stream
    /// with no terminal event, so without the routed cancel's status they see
    /// only a bare close and cannot tell a cancel from a dropped connection.
    #[tokio::test]
    async fn cancel_on_other_instance_terminates_subscribers_on_the_executing_one() {
        let config = test_config(60);
        let (instance_a, _handles_a) = instance(&config).await;
        let (instance_b, _handles_b) = instance(&config).await;
        let params = ServiceParams::new();

        instance_a
            .send_message(&params, send_request("t3", "c3"))
            .await
            .expect("send succeeds");

        let mut local = instance_a
            .subscribe_to_task(
                &params,
                SubscribeToTaskRequest {
                    id: "t3".to_string(),
                    tenant: None,
                },
            )
            .await
            .expect("subscribe on the executing instance succeeds");

        instance_b
            .cancel_task(
                &params,
                CancelTaskRequest {
                    id: "t3".to_string(),
                    metadata: None,
                    tenant: None,
                },
            )
            .await
            .expect("cancel on the non-executing instance succeeds");

        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), local.next())
                .await
                .expect("frame within 5s")
                .expect("stream stays open until a terminal frame")
                .expect("frame ok");
            match frame {
                StreamResponse::StatusUpdate(update) if update.status.state.is_terminal() => {
                    assert_eq!(update.status.state, TaskState::Canceled);
                    break;
                }
                StreamResponse::Task(task) => assert!(!task.status.state.is_terminal()),
                _ => {}
            }
        }
    }
}

/// Terminal states are immutable in the store: once a task is recorded
/// terminal, a racing writer (e.g. an execution completing after a routed
/// cancel recorded `Canceled`) cannot overwrite it.
#[tokio::test]
async fn update_of_terminal_task_is_rejected() {
    let tasks = connect(&test_config(60)).await.tasks();
    tasks
        .create(make_task("t1", "c1", TaskState::Submitted))
        .await
        .unwrap();
    tasks
        .update(make_task("t1", "c1", TaskState::Canceled))
        .await
        .unwrap();

    let err = tasks
        .update(make_task("t1", "c1", TaskState::Completed))
        .await
        .expect_err("terminal task must reject updates");
    assert!(err.to_string().contains("terminal"), "{err}");

    let got = tasks.get("t1").await.unwrap().unwrap();
    assert_eq!(got.status.state, TaskState::Canceled);
}

/// Immutability rejects a *different* terminal state, not a second write of
/// the one already recorded: both ends of a routed cancel record `Canceled`,
/// and neither may see its write fail.
#[tokio::test]
async fn rewriting_the_recorded_terminal_state_is_accepted() {
    let tasks = connect(&test_config(60)).await.tasks();
    tasks
        .create(make_task("t1", "c1", TaskState::Submitted))
        .await
        .unwrap();
    let version = tasks
        .update(make_task("t1", "c1", TaskState::Canceled))
        .await
        .unwrap();

    assert_eq!(
        tasks
            .update(make_task("t1", "c1", TaskState::Canceled))
            .await
            .expect("re-recording the stored terminal state must succeed"),
        version,
        "the record is left as it was written"
    );

    let got = tasks.get("t1").await.unwrap().unwrap();
    assert_eq!(got.status.state, TaskState::Canceled);
}

/// One undecodable stored record must not fail `list` for everyone.
#[tokio::test]
async fn corrupt_record_is_skipped_from_list() {
    let config = test_config(60);
    let tasks = connect(&config).await.tasks();
    tasks
        .create(make_task("t1", "c1", TaskState::Submitted))
        .await
        .unwrap();

    // Plant a record whose task payload no instance can deserialize.
    let client = redis::Client::open(redis_url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    redis::pipe()
        .hset_multiple(
            format!("{}:a2a:task:corrupt", config.key_prefix),
            &[("version", "1"), ("task", "not json"), ("terminal", "0")],
        )
        .sadd(format!("{}:a2a:tasks", config.key_prefix), "corrupt")
        .query_async::<()>(&mut raw)
        .await
        .unwrap();

    let resp = tasks.list(&list_req()).await.unwrap();
    assert_eq!(
        resp.tasks.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
        ["t1"]
    );
}
