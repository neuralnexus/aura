use std::collections::BTreeMap;

use aura::investigation::{
    EvidenceKind, FeedbackRating, InvestigationId, InvestigationMode, InvestigationRecord,
    InvestigationStatus, InvestigationUsage, NormalizedAlert, VerificationStatus,
};
use serde::{Deserialize, Serialize};

fn default_objective() -> String {
    "Determine impact, establish a timeline, identify the most likely root cause, and recommend safe next actions with supporting evidence."
        .to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInvestigationRequest {
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub mode: InvestigationMode,
    #[serde(default = "default_objective")]
    pub objective: String,
    #[serde(default)]
    pub team: Option<String>,
    pub alert: NormalizedAlert,
}

#[derive(Debug, Serialize)]
pub struct CreateInvestigationResponse {
    pub created: bool,
    pub investigation: InvestigationRecord,
    pub links: InvestigationLinks,
}

#[derive(Debug, Serialize)]
pub struct InvestigationLinks {
    pub self_url: String,
    pub events: String,
    pub timeline: String,
    pub report: String,
}

impl InvestigationLinks {
    #[must_use]
    pub fn new(id: impl std::fmt::Display) -> Self {
        let base = format!("/aura/v1/investigations/{id}");
        Self {
            self_url: base.clone(),
            events: format!("{base}/events"),
            timeline: format!("{base}/timeline"),
            report: format!("{base}/report"),
        }
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct InvestigationListParams {
    pub status: Option<InvestigationStatus>,
    pub source: Option<String>,
    pub agent: Option<String>,
    pub team: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_size")]
    pub limit: usize,
}

fn default_page_size() -> usize {
    50
}

#[derive(Debug, Serialize)]
pub struct InvestigationListResponse {
    pub data: Vec<InvestigationSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct InvestigationSummary {
    pub id: InvestigationId,
    pub status: InvestigationStatus,
    pub mode: InvestigationMode,
    pub agent_id: String,
    pub alert_source: String,
    pub alert_title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    pub attempt: u32,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub usage: InvestigationUsage,
    pub evidence_count: usize,
    pub hypothesis_count: usize,
    pub action_count: usize,
    pub report_count: usize,
    pub links: InvestigationLinks,
}

impl From<InvestigationRecord> for InvestigationSummary {
    fn from(record: InvestigationRecord) -> Self {
        Self {
            id: record.id,
            status: record.status,
            mode: record.mode,
            agent_id: record.agent_id,
            alert_source: record.alert.source,
            alert_title: record.alert.title,
            severity: record.alert.severity,
            team: record.team,
            attempt: record.attempt,
            created_at: record.created_at,
            updated_at: record.updated_at,
            started_at: record.started_at,
            completed_at: record.completed_at,
            usage: record.usage,
            evidence_count: record.evidence.len(),
            hypothesis_count: record.hypotheses.len(),
            action_count: record.actions.len(),
            report_count: record.reports.len(),
            links: InvestigationLinks::new(record.id),
        }
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CancelInvestigationRequest {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteerInvestigationRequest {
    pub instruction: String,
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RetryInvestigationRequest {
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub mode: Option<InvestigationMode>,
    #[serde(default)]
    pub objective: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddEvidenceRequest {
    #[serde(default = "default_evidence_kind")]
    pub kind: EvidenceKind,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub observed_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub actor: Option<String>,
}

fn default_evidence_kind() -> EvidenceKind {
    EvidenceKind::UserProvided
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddHypothesisRequest {
    pub title: String,
    pub statement: String,
    #[serde(default)]
    pub confidence: Option<f32>,
    #[serde(default)]
    pub supporting_evidence: Vec<String>,
    #[serde(default)]
    pub contradicting_evidence: Vec<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateHypothesisRequest {
    pub status: VerificationStatus,
    #[serde(default)]
    pub confidence: Option<f32>,
    #[serde(default)]
    pub supporting_evidence: Option<Vec<String>>,
    #[serde(default)]
    pub contradicting_evidence: Option<Vec<String>>,
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvestigationFeedbackRequest {
    pub rating: FeedbackRating,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

/// Generic webhook body with a source-independent normalized alert shape.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvestigationWebhookRequest {
    pub external_id: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub occurred_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub mode: InvestigationMode,
    #[serde(default = "default_objective")]
    pub objective: String,
    #[serde(default)]
    pub team: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct InvestigationErrorResponse {
    pub error: InvestigationErrorDetail,
}

#[derive(Debug, Serialize)]
pub struct InvestigationErrorDetail {
    pub message: String,
    #[serde(rename = "type")]
    pub error_type: String,
}
