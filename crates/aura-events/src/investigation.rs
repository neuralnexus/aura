//! Shared wire types for the durable investigation timeline.

use serde::{Deserialize, Serialize};

/// Identity attached to an investigation timeline event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationActor {
    pub kind: InvestigationActorKind,
    pub id: String,
}

impl InvestigationActor {
    #[must_use]
    pub fn system(id: impl Into<String>) -> Self {
        Self {
            kind: InvestigationActorKind::System,
            id: id.into(),
        }
    }

    #[must_use]
    pub fn user(id: impl Into<String>) -> Self {
        Self {
            kind: InvestigationActorKind::User,
            id: id.into(),
        }
    }

    #[must_use]
    pub fn agent(id: impl Into<String>) -> Self {
        Self {
            kind: InvestigationActorKind::Agent,
            id: id.into(),
        }
    }

    #[must_use]
    pub fn webhook(id: impl Into<String>) -> Self {
        Self {
            kind: InvestigationActorKind::Webhook,
            id: id.into(),
        }
    }
}

/// Kind of actor recorded in the investigation audit trail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationActorKind {
    System,
    User,
    Agent,
    Webhook,
}

/// One ordered event in an investigation's durable timeline.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InvestigationEvent {
    pub investigation_id: String,
    pub sequence: u64,
    /// RFC3339 timestamp.
    pub occurred_at: String,
    pub actor: InvestigationActor,
    #[serde(flatten)]
    pub data: InvestigationEventData,
}

impl InvestigationEvent {
    /// Return the named SSE event for this timeline entry.
    #[must_use]
    pub fn event_name(&self) -> &'static str {
        self.data.event_name()
    }

    /// Serialize this event as replayable SSE with its timeline sequence as `id`.
    pub fn format_sse(&self) -> Result<String, serde_json::Error> {
        let json = serde_json::to_string(self)?;
        Ok(format!(
            "id: {}\nevent: {}\ndata: {}\n\n",
            self.sequence,
            self.event_name(),
            json
        ))
    }
}

/// Structured payload for an investigation timeline event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum InvestigationEventData {
    Created {
        mode: String,
        alert_source: String,
        external_alert_id: String,
    },
    Queued {
        attempt: u32,
    },
    Started {
        attempt: u32,
        worker_id: String,
    },
    RunRestarted {
        round: u32,
        reason: String,
    },
    McpStatus {
        connected: usize,
        failed: usize,
    },
    PlanCreated {
        goal: String,
        tasks: Vec<String>,
        routing_mode: String,
    },
    DirectAnswer {
        rationale: String,
    },
    ClarificationNeeded {
        question: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        options: Option<Vec<String>>,
    },
    TaskStarted {
        task_id: usize,
        description: String,
        worker_id: String,
    },
    TaskCompleted {
        task_id: usize,
        success: bool,
        duration_ms: u64,
        worker_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence_id: Option<String>,
    },
    ToolStarted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task_id: Option<usize>,
        tool_call_id: String,
        tool_name: String,
        worker_id: String,
    },
    ToolCompleted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task_id: Option<usize>,
        tool_call_id: String,
        tool_name: String,
        success: bool,
        duration_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence_id: Option<String>,
    },
    EvidenceAdded {
        evidence_id: String,
        evidence_kind: String,
        title: String,
    },
    HypothesisAdded {
        hypothesis_id: String,
        title: String,
    },
    HypothesisUpdated {
        hypothesis_id: String,
        status: String,
    },
    ApprovalRequested {
        decision_id: String,
        tool_name: String,
    },
    ApprovalPending {
        decision_id: String,
        tool_name: String,
        expires_at: String,
    },
    ApprovalCompleted {
        decision_id: String,
        outcome: String,
        duration_ms: u64,
    },
    SteeringReceived {
        steering_id: String,
        instruction: String,
    },
    CancelRequested {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    AwaitingInput {
        question: String,
    },
    Completed {
        report_id: String,
        evidence_count: usize,
        duration_ms: u64,
    },
    Failed {
        error: String,
        retryable: bool,
    },
    Cancelled {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Interrupted {
        reason: String,
    },
    Retried {
        previous_investigation_id: String,
        attempt: u32,
    },
    FeedbackRecorded {
        feedback_id: String,
        rating: String,
    },
}

impl InvestigationEventData {
    /// Return the stable SSE name for this event payload.
    #[must_use]
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::Created { .. } => "aura.investigation.created",
            Self::Queued { .. } => "aura.investigation.queued",
            Self::Started { .. } => "aura.investigation.started",
            Self::RunRestarted { .. } => "aura.investigation.run_restarted",
            Self::McpStatus { .. } => "aura.investigation.mcp_status",
            Self::PlanCreated { .. } => "aura.investigation.plan_created",
            Self::DirectAnswer { .. } => "aura.investigation.direct_answer",
            Self::ClarificationNeeded { .. } => "aura.investigation.clarification_needed",
            Self::TaskStarted { .. } => "aura.investigation.task_started",
            Self::TaskCompleted { .. } => "aura.investigation.task_completed",
            Self::ToolStarted { .. } => "aura.investigation.tool_started",
            Self::ToolCompleted { .. } => "aura.investigation.tool_completed",
            Self::EvidenceAdded { .. } => "aura.investigation.evidence_added",
            Self::HypothesisAdded { .. } => "aura.investigation.hypothesis_added",
            Self::HypothesisUpdated { .. } => "aura.investigation.hypothesis_updated",
            Self::ApprovalRequested { .. } => "aura.investigation.approval_requested",
            Self::ApprovalPending { .. } => "aura.investigation.approval_pending",
            Self::ApprovalCompleted { .. } => "aura.investigation.approval_completed",
            Self::SteeringReceived { .. } => "aura.investigation.steering_received",
            Self::CancelRequested { .. } => "aura.investigation.cancel_requested",
            Self::AwaitingInput { .. } => "aura.investigation.awaiting_input",
            Self::Completed { .. } => "aura.investigation.completed",
            Self::Failed { .. } => "aura.investigation.failed",
            Self::Cancelled { .. } => "aura.investigation.cancelled",
            Self::Interrupted { .. } => "aura.investigation.interrupted",
            Self::Retried { .. } => "aura.investigation.retried",
            Self::FeedbackRecorded { .. } => "aura.investigation.feedback_recorded",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replayable_sse_contains_id_name_and_data() {
        let event = InvestigationEvent {
            investigation_id: "0198-investigation".to_string(),
            sequence: 42,
            occurred_at: "2026-08-10T12:00:00Z".to_string(),
            actor: InvestigationActor::system("runner"),
            data: InvestigationEventData::Started {
                attempt: 1,
                worker_id: "worker-a".to_string(),
            },
        };

        let sse = event.format_sse().unwrap();
        assert!(sse.starts_with("id: 42\nevent: aura.investigation.started\n"));
        assert!(sse.contains("\"sequence\":42"));
        assert!(sse.ends_with("\n\n"));
    }

    #[test]
    fn event_roundtrips() {
        let event = InvestigationEvent {
            investigation_id: "inv".to_string(),
            sequence: 1,
            occurred_at: "2026-08-10T12:00:00Z".to_string(),
            actor: InvestigationActor::webhook("pagerduty"),
            data: InvestigationEventData::Created {
                mode: "adaptive".to_string(),
                alert_source: "pagerduty".to_string(),
                external_alert_id: "P123".to_string(),
            },
        };

        let json = serde_json::to_string(&event).unwrap();
        let decoded: InvestigationEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, event);
    }
}
