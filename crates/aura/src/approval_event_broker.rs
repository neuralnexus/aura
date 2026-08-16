//! Request-scoped HITL approval event broker.
//!
//! This routes approval lifecycle events to the active SSE response and an
//! optional request-scoped durable sink. It is not the approval parking
//! registry: it stores no decisions and has no resume semantics.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use aura_events::{ApprovalCompleted, ApprovalPending, ApprovalRequested};
use tokio::sync::{RwLock, mpsc};
use tracing::debug;

const EVENT_CHANNEL_CAPACITY: usize = 32;

/// HITL approval lifecycle events routed to one request stream.
#[derive(Clone, Debug)]
pub enum ApprovalLifecycleEvent {
    Requested(ApprovalRequested),
    Pending(ApprovalPending),
    Completed(ApprovalCompleted),
}

/// Durable approval lifecycle recorder.
#[async_trait::async_trait]
pub trait ApprovalLifecycleSink: Send + Sync {
    async fn record(&self, event: &ApprovalLifecycleEvent) -> Result<(), String>;
}

enum PublishOutcome {
    Delivered,
    Dropped,
    DurableFailure(String),
}

/// Request-scoped approval event broker.
pub struct ApprovalEventBroker {
    senders: RwLock<HashMap<String, mpsc::Sender<ApprovalLifecycleEvent>>>,
    durable_sinks: RwLock<HashMap<String, Arc<dyn ApprovalLifecycleSink>>>,
}

impl ApprovalEventBroker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            senders: RwLock::new(HashMap::new()),
            durable_sinks: RwLock::new(HashMap::new()),
        }
    }

    /// Attach a durable recorder to one request.
    pub async fn register_durable_sink(
        &self,
        request_id: &str,
        sink: Arc<dyn ApprovalLifecycleSink>,
    ) {
        self.durable_sinks
            .write()
            .await
            .insert(request_id.to_owned(), sink);
    }

    /// Subscribe to approval lifecycle events for one request.
    pub async fn subscribe(&self, request_id: &str) -> mpsc::Receiver<ApprovalLifecycleEvent> {
        let (tx, rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let mut senders = self.senders.write().await;
        senders.insert(request_id.to_owned(), tx);
        debug!(
            "Approval event subscription created for request '{}' (total active: {})",
            request_id,
            senders.len()
        );
        rx
    }

    /// Remove every event route attached to one request.
    pub async fn unsubscribe(&self, request_id: &str) {
        let mut senders = self.senders.write().await;
        if senders.remove(request_id).is_some() {
            debug!(
                "Approval event subscription removed for request '{}' (remaining: {})",
                request_id,
                senders.len()
            );
        }
        drop(senders);
        self.durable_sinks.write().await.remove(request_id);
    }

    async fn publish_outcome(
        &self,
        request_id: &str,
        event: ApprovalLifecycleEvent,
    ) -> PublishOutcome {
        let durable_sink = self.durable_sinks.read().await.get(request_id).cloned();
        let durable_completion =
            matches!(&event, ApprovalLifecycleEvent::Completed(_)) && durable_sink.is_some();
        let mut durable_recorded = false;
        if let Some(sink) = durable_sink {
            if let Err(error) = sink.record(&event).await {
                tracing::warn!(request_id, %error, "approval lifecycle durable sink failed");
                return PublishOutcome::DurableFailure(error);
            }
            durable_recorded = durable_completion;
        }
        let sender = {
            let senders = self.senders.read().await;
            senders.get(request_id).cloned()
        };

        let Some(sender) = sender else {
            if durable_completion {
                return PublishOutcome::Delivered;
            }
            debug!(
                "No approval event subscriber for request '{}' (event dropped)",
                request_id
            );
            return PublishOutcome::Dropped;
        };

        match sender.send(event).await {
            Ok(()) => {
                debug!("Approval event sent to request '{}'", request_id);
                PublishOutcome::Delivered
            }
            Err(_) => {
                let mut senders = self.senders.write().await;
                if senders
                    .get(request_id)
                    .is_some_and(|current| current.same_channel(&sender))
                {
                    senders.remove(request_id);
                }
                debug!(
                    "Approval event receiver dropped for request '{}' (cleaned up)",
                    request_id
                );
                if durable_recorded {
                    PublishOutcome::Delivered
                } else {
                    PublishOutcome::Dropped
                }
            }
        }
    }

    /// Publish an approval lifecycle event.
    ///
    /// Returns true after stream delivery, or after a terminal event is
    /// durably recorded when no stream is active.
    pub async fn publish(&self, request_id: &str, event: ApprovalLifecycleEvent) -> bool {
        matches!(
            self.publish_outcome(request_id, event).await,
            PublishOutcome::Delivered
        )
    }

    /// Publish while preserving durable-recorder failures for fail-closed callers.
    pub async fn publish_checked(
        &self,
        request_id: &str,
        event: ApprovalLifecycleEvent,
    ) -> Result<bool, String> {
        match self.publish_outcome(request_id, event).await {
            PublishOutcome::Delivered => Ok(true),
            PublishOutcome::Dropped => Ok(false),
            PublishOutcome::DurableFailure(error) => Err(error),
        }
    }

    #[cfg(test)]
    pub async fn active_subscriptions(&self) -> usize {
        self.senders.read().await.len()
    }
}

impl Default for ApprovalEventBroker {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL_BROKER: OnceLock<ApprovalEventBroker> = OnceLock::new();

pub fn global() -> &'static ApprovalEventBroker {
    GLOBAL_BROKER.get_or_init(ApprovalEventBroker::new)
}

pub async fn subscribe(request_id: &str) -> mpsc::Receiver<ApprovalLifecycleEvent> {
    global().subscribe(request_id).await
}

pub async fn unsubscribe(request_id: &str) {
    global().unsubscribe(request_id).await;
}

pub async fn register_durable_sink(request_id: &str, sink: Arc<dyn ApprovalLifecycleSink>) {
    global().register_durable_sink(request_id, sink).await;
}

pub async fn publish(request_id: &str, event: ApprovalLifecycleEvent) -> bool {
    global().publish(request_id, event).await
}

pub async fn publish_checked(
    request_id: &str,
    event: ApprovalLifecycleEvent,
) -> Result<bool, String> {
    global().publish_checked(request_id, event).await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aura_events::{AgentScopeWire, ApprovalOriginWire, ApprovalRequested};
    use tokio::sync::Notify;

    use super::*;

    fn requested(decision_id: &str) -> ApprovalLifecycleEvent {
        ApprovalLifecycleEvent::Requested(ApprovalRequested {
            decision_id: decision_id.to_owned(),
            tool_name: "dangerous_apply".to_owned(),
            origin: ApprovalOriginWire::ConfigGate {
                matched_pattern: "dangerous_*".to_owned(),
            },
            scope: AgentScopeWire::Single { session_id: None },
        })
    }

    struct BlockingSink {
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl ApprovalLifecycleSink for BlockingSink {
        async fn record(&self, _event: &ApprovalLifecycleEvent) -> Result<(), String> {
            self.started.notify_one();
            self.release.notified().await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn subscribe_publish_recv_roundtrip() {
        let broker = ApprovalEventBroker::new();
        let mut rx = broker.subscribe("req-1").await;

        assert!(broker.publish("req-1", requested("dec-1")).await);

        match rx.recv().await.expect("event") {
            ApprovalLifecycleEvent::Requested(event) => assert_eq!(event.decision_id, "dec-1"),
            other => panic!("expected requested, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn publish_without_subscriber_returns_false() {
        let broker = ApprovalEventBroker::new();

        assert!(!broker.publish("missing", requested("dec-1")).await);
    }

    #[tokio::test]
    async fn receiver_drop_cleans_stale_subscription() {
        let broker = ApprovalEventBroker::new();
        let rx = broker.subscribe("req-1").await;
        drop(rx);

        assert!(!broker.publish("req-1", requested("dec-1")).await);
        assert_eq!(broker.active_subscriptions().await, 0);
    }

    #[tokio::test]
    async fn events_are_isolated_by_request() {
        let broker = ApprovalEventBroker::new();
        let mut rx_a = broker.subscribe("req-a").await;
        let mut rx_b = broker.subscribe("req-b").await;

        assert!(broker.publish("req-b", requested("dec-b")).await);

        assert!(rx_a.try_recv().is_err());
        match rx_b.recv().await.expect("event") {
            ApprovalLifecycleEvent::Requested(event) => assert_eq!(event.decision_id, "dec-b"),
            other => panic!("expected requested, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn completed_publish_waits_for_durable_sink() {
        let broker = Arc::new(ApprovalEventBroker::new());
        let mut rx = broker.subscribe("req-1").await;
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        broker
            .register_durable_sink(
                "req-1",
                Arc::new(BlockingSink {
                    started: started.clone(),
                    release: release.clone(),
                }),
            )
            .await;
        let completed = ApprovalLifecycleEvent::Completed(ApprovalCompleted {
            decision_id: "dec-1".to_string(),
            outcome: aura_events::ApprovalOutcomeWire::Approved,
            duration_ms: 1,
            scope: AgentScopeWire::Single { session_id: None },
        });
        let publish = tokio::spawn({
            let broker = broker.clone();
            async move { broker.publish("req-1", completed).await }
        });

        started.notified().await;
        assert!(!publish.is_finished());
        assert!(rx.try_recv().is_err());
        release.notify_one();
        assert!(publish.await.unwrap());
        assert!(matches!(
            rx.recv().await,
            Some(ApprovalLifecycleEvent::Completed(_))
        ));
    }

    #[tokio::test]
    async fn durable_completion_succeeds_after_stream_receiver_closes() {
        struct Sink;
        #[async_trait::async_trait]
        impl ApprovalLifecycleSink for Sink {
            async fn record(&self, _event: &ApprovalLifecycleEvent) -> Result<(), String> {
                Ok(())
            }
        }

        let broker = ApprovalEventBroker::new();
        let rx = broker.subscribe("req-1").await;
        broker.register_durable_sink("req-1", Arc::new(Sink)).await;
        drop(rx);

        assert!(
            broker
                .publish(
                    "req-1",
                    ApprovalLifecycleEvent::Completed(ApprovalCompleted {
                        decision_id: "dec-1".to_string(),
                        outcome: aura_events::ApprovalOutcomeWire::Approved,
                        duration_ms: 1,
                        scope: AgentScopeWire::Single { session_id: None },
                    }),
                )
                .await
        );
    }

    #[tokio::test]
    async fn durable_sink_records_requested_pending_completed_in_order() {
        struct RecordingSink(Arc<tokio::sync::Mutex<Vec<&'static str>>>);
        #[async_trait::async_trait]
        impl ApprovalLifecycleSink for RecordingSink {
            async fn record(&self, event: &ApprovalLifecycleEvent) -> Result<(), String> {
                let name = match event {
                    ApprovalLifecycleEvent::Requested(_) => "requested",
                    ApprovalLifecycleEvent::Pending(_) => "pending",
                    ApprovalLifecycleEvent::Completed(_) => "completed",
                };
                self.0.lock().await.push(name);
                Ok(())
            }
        }

        let broker = ApprovalEventBroker::new();
        let _rx = broker.subscribe("req-1").await;
        let recorded = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        broker
            .register_durable_sink("req-1", Arc::new(RecordingSink(recorded.clone())))
            .await;

        assert!(broker.publish("req-1", requested("dec-1")).await);
        assert!(
            broker
                .publish(
                    "req-1",
                    ApprovalLifecycleEvent::Pending(ApprovalPending {
                        decision_id: "dec-1".to_string(),
                        tool_name: "dangerous_apply".to_string(),
                        arguments: serde_json::json!({}),
                        origin: ApprovalOriginWire::ConfigGate {
                            matched_pattern: "dangerous_*".to_string(),
                        },
                        scope: AgentScopeWire::Single { session_id: None },
                        expires_at: chrono::Utc::now().to_rfc3339(),
                    }),
                )
                .await
        );
        assert!(
            broker
                .publish(
                    "req-1",
                    ApprovalLifecycleEvent::Completed(ApprovalCompleted {
                        decision_id: "dec-1".to_string(),
                        outcome: aura_events::ApprovalOutcomeWire::Approved,
                        duration_ms: 1,
                        scope: AgentScopeWire::Single { session_id: None },
                    }),
                )
                .await
        );

        assert_eq!(
            *recorded.lock().await,
            ["requested", "pending", "completed"]
        );
    }

    #[tokio::test]
    async fn stale_sender_failure_does_not_remove_replacement_subscription_or_sink() {
        struct Sink;
        #[async_trait::async_trait]
        impl ApprovalLifecycleSink for Sink {
            async fn record(&self, _event: &ApprovalLifecycleEvent) -> Result<(), String> {
                Ok(())
            }
        }

        let broker = ApprovalEventBroker::new();
        let old_rx = broker.subscribe("req-1").await;
        for index in 0..EVENT_CHANNEL_CAPACITY {
            assert!(
                broker
                    .publish("req-1", requested(&format!("queued-{index}")))
                    .await
            );
        }
        let blocked = broker.publish("req-1", requested("blocked"));
        tokio::pin!(blocked);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), &mut blocked)
                .await
                .is_err()
        );

        let mut replacement_rx = broker.subscribe("req-1").await;
        broker.register_durable_sink("req-1", Arc::new(Sink)).await;
        drop(old_rx);
        assert!(!blocked.await);

        assert!(broker.publish("req-1", requested("fresh")).await);
        assert!(matches!(
            replacement_rx.recv().await,
            Some(ApprovalLifecycleEvent::Requested(event)) if event.decision_id == "fresh"
        ));
        assert!(broker.durable_sinks.read().await.contains_key("req-1"));
    }
}
