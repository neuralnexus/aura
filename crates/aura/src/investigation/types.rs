use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Identifier for one durable investigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InvestigationId(Uuid);

impl InvestigationId {
    #[must_use]
    pub fn generate() -> Self {
        Self(Uuid::now_v7())
    }
}

impl fmt::Display for InvestigationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for InvestigationId {
    type Err = uuid::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value).map(Self)
    }
}

/// Normalized alert accepted by the investigation intake API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedAlert {
    pub source: String,
    pub external_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, serde_json::Value>,
}

/// Investigation effort policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationMode {
    Triage,
    #[default]
    Adaptive,
    Deep,
}

impl fmt::Display for InvestigationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Triage => write!(f, "triage"),
            Self::Adaptive => write!(f, "adaptive"),
            Self::Deep => write!(f, "deep"),
        }
    }
}

/// Execution state of an investigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationStatus {
    Queued,
    Running,
    AwaitingInput,
    Completed,
    Failed,
    Cancelled,
    Interrupted,
}

impl InvestigationStatus {
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::Interrupted
        )
    }

    /// Validate the investigation lifecycle while allowing metadata updates in
    /// the same state, including feedback on a terminal record.
    pub fn validate_transition(self, next: Self) -> Result<(), String> {
        if self == next {
            return Ok(());
        }
        let allowed = matches!(
            (self, next),
            (Self::Queued, Self::Running | Self::Cancelled)
                | (
                    Self::Running,
                    Self::AwaitingInput
                        | Self::Completed
                        | Self::Failed
                        | Self::Cancelled
                        | Self::Interrupted
                )
                | (Self::AwaitingInput, Self::Queued | Self::Cancelled)
        );
        if allowed {
            Ok(())
        } else {
            Err(format!(
                "invalid investigation transition from {self} to {next}"
            ))
        }
    }
}

impl fmt::Display for InvestigationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::AwaitingInput => "awaiting_input",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        };
        write!(f, "{value}")
    }
}

/// Ownership lease for one running investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationLease {
    pub owner: String,
    pub token: String,
    pub expires_at: DateTime<Utc>,
}

/// Aggregate model-token usage for an investigation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
}

/// Kind of evidence retained in an investigation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Alert,
    TaskFinding,
    ToolObservation,
    UserProvided,
}

impl fmt::Display for EvidenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Alert => "alert",
            Self::TaskFinding => "task_finding",
            Self::ToolObservation => "tool_observation",
            Self::UserProvided => "user_provided",
        };
        write!(f, "{value}")
    }
}

/// Evidence reference retained by an investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub kind: EvidenceKind,
    pub title: String,
    pub summary: String,
    pub content_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success: Option<bool>,
    #[serde(default)]
    pub production_observation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<DateTime<Utc>>,
    pub collected_at: DateTime<Utc>,
}

impl Evidence {
    #[must_use]
    pub fn new(kind: EvidenceKind, title: impl Into<String>, summary: impl Into<String>) -> Self {
        let summary = summary.into();
        Self {
            id: format!("ev_{}", Uuid::now_v7().simple()),
            kind,
            title: title.into(),
            content_hash: super::idempotency_hash(summary.as_bytes()),
            summary,
            source: None,
            source_url: None,
            tool_name: None,
            task_id: None,
            worker_id: None,
            success: None,
            production_observation: false,
            observed_at: None,
            collected_at: Utc::now(),
        }
    }
}

/// Verification state of an investigation hypothesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Proposed,
    Investigating,
    Supported,
    Refuted,
    Inconclusive,
}

impl fmt::Display for VerificationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Proposed => "proposed",
            Self::Investigating => "investigating",
            Self::Supported => "supported",
            Self::Refuted => "refuted",
            Self::Inconclusive => "inconclusive",
        };
        write!(f, "{value}")
    }
}

/// Competing causal hypothesis tracked by an investigation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: String,
    pub title: String,
    pub statement: String,
    pub status: VerificationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supporting_evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contradicting_evidence: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// State of a governed production action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Requested,
    Pending,
    Approved,
    Denied,
    TimedOut,
    Cancelled,
    Errored,
}

/// Governed production action raised during an investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionProposal {
    pub decision_id: String,
    pub tool_name: String,
    pub status: ActionStatus,
    pub requested_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

/// Operator steering instruction attached to an investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringInput {
    pub id: String,
    pub instruction: String,
    pub actor: String,
    pub created_at: DateTime<Utc>,
}

/// Operator assessment of an investigation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackRating {
    Correct,
    PartiallyCorrect,
    Incorrect,
    NotUseful,
}

impl fmt::Display for FeedbackRating {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Correct => "correct",
            Self::PartiallyCorrect => "partially_correct",
            Self::Incorrect => "incorrect",
            Self::NotUseful => "not_useful",
        };
        write!(f, "{value}")
    }
}

/// Human feedback retained for evaluation and replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationFeedback {
    pub id: String,
    pub rating: FeedbackRating,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub actor: String,
    pub created_at: DateTime<Utc>,
}

/// Immutable evidence-cited report generated for an investigation run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvestigationReport {
    pub id: String,
    pub title: String,
    pub analysis: String,
    pub markdown: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cause: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hypothesis_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
    pub based_on_sequence: u64,
    pub generated_at: DateTime<Utc>,
}

/// Durable projection of an alert investigation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvestigationRecord {
    pub id: InvestigationId,
    pub version: u64,
    pub last_event_sequence: u64,
    pub status: InvestigationStatus,
    pub mode: InvestigationMode,
    pub agent_id: String,
    pub objective: String,
    pub alert: NormalizedAlert,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_of: Option<InvestigationId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<InvestigationLease>,
    #[serde(default)]
    pub cancel_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub usage: InvestigationUsage,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steering: Vec<SteeringInput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hypotheses: Vec<Hypothesis>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ActionProposal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reports: Vec<InvestigationReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feedback: Vec<InvestigationFeedback>,
}

impl InvestigationRecord {
    #[must_use]
    pub fn new(
        alert: NormalizedAlert,
        mode: InvestigationMode,
        agent_id: impl Into<String>,
        objective: impl Into<String>,
        team: Option<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: InvestigationId::generate(),
            version: 0,
            last_event_sequence: 0,
            status: InvestigationStatus::Queued,
            mode,
            agent_id: agent_id.into(),
            objective: objective.into(),
            alert,
            team,
            attempt: 1,
            retry_of: None,
            created_at: now,
            updated_at: now,
            started_at: None,
            completed_at: None,
            lease: None,
            cancel_requested: false,
            error: None,
            usage: InvestigationUsage::default(),
            steering: Vec::new(),
            evidence: Vec::new(),
            hypotheses: Vec::new(),
            actions: Vec::new(),
            reports: Vec::new(),
            feedback: Vec::new(),
        }
    }

    /// Verify lifecycle invariants shared by every storage backend.
    pub fn validate_update(&self, next: &Self) -> Result<(), String> {
        if self.id != next.id {
            return Err("investigation id cannot change".to_string());
        }
        self.status.validate_transition(next.status)?;
        if next.attempt != self.attempt {
            return Err("investigation attempt cannot change in place".to_string());
        }
        match (next.status, next.lease.as_ref()) {
            (InvestigationStatus::Running, Some(lease))
                if !lease.owner.trim().is_empty() && !lease.token.trim().is_empty() => {}
            (InvestigationStatus::Running, _) => {
                return Err("running investigation requires an execution lease".to_string());
            }
            (_, Some(_)) => {
                return Err(
                    "only a running investigation may retain an execution lease".to_string()
                );
            }
            (_, None) => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_statuses_are_terminal() {
        for status in [
            InvestigationStatus::Completed,
            InvestigationStatus::Failed,
            InvestigationStatus::Cancelled,
            InvestigationStatus::Interrupted,
        ] {
            assert!(status.is_terminal());
        }
        assert!(!InvestigationStatus::Running.is_terminal());
    }

    #[test]
    fn lifecycle_rejects_terminal_rewrite() {
        assert!(
            InvestigationStatus::Running
                .validate_transition(InvestigationStatus::Completed)
                .is_ok()
        );
        assert!(
            InvestigationStatus::Completed
                .validate_transition(InvestigationStatus::Running)
                .is_err()
        );
        assert!(
            InvestigationStatus::Completed
                .validate_transition(InvestigationStatus::Completed)
                .is_ok()
        );
    }
}
