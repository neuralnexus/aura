//! Structured worker output via the `submit_result` tool.
//!
//! Workers call `submit_result` as their final action to provide structured
//! output with a summary, full result, and confidence level. Uses the same
//! first-write-wins pattern as coordinator routing tools.

use rig::completion::ToolDefinition;
use rig::tool::Tool;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Worker-reported confidence level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Confidence::High => write!(f, "high"),
            Confidence::Medium => write!(f, "medium"),
            Confidence::Low => write!(f, "low"),
        }
    }
}

/// Structured output from a worker's `submit_result` call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitResultOutput {
    pub summary: String,
    pub result: String,
    pub confidence: Confidence,
    pub evidence_ids: Vec<String>,
}

/// Shared state for capturing a worker's structured result.
/// First-write-wins: subsequent calls are rejected.
pub type SubmitResultDecision = Arc<Mutex<Option<SubmitResultOutput>>>;

/// Tool that workers call to submit structured output.
#[derive(Clone)]
pub struct SubmitResultTool {
    decision: SubmitResultDecision,
}

impl SubmitResultTool {
    pub fn new(decision: SubmitResultDecision) -> Self {
        Self { decision }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SubmitResultArgs {
    /// Concise summary of findings (1-3 sentences). Shown to the coordinator
    /// and stored in session history.
    pub summary: String,
    /// Complete findings and analysis.
    pub result: String,
    /// Confidence in the result: "high", "medium", or "low".
    pub confidence: String,
    /// Evidence marker IDs from tool observations supporting the findings.
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum SubmitResultError {
    #[error("evidence_ids must contain at most 100 unique aura evidence IDs")]
    InvalidEvidenceIds,
}

#[derive(Debug, Serialize)]
pub struct SubmitResultToolOutput {
    pub status: String,
}

impl std::fmt::Display for SubmitResultToolOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.status)
    }
}

impl Tool for SubmitResultTool {
    const NAME: &'static str = "submit_result";

    type Error = SubmitResultError;
    type Args = SubmitResultArgs;
    type Output = SubmitResultToolOutput;

    async fn definition(&self, _prompt: String) -> ToolDefinition {
        ToolDefinition {
            name: Self::NAME.to_string(),
            description: "Submit your structured result. Call this once when you have \
                your final answer. Provide a concise summary for the coordinator, \
                your complete findings, confidence level, and the exact aura.evidence IDs from supporting tool observations."
                .to_string(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "summary": {
                        "type": "string",
                        "description": "Concise summary of findings (1-3 sentences). This becomes the preview shown to the coordinator and stored in session history."
                    },
                    "result": {
                        "type": "string",
                        "description": "Complete findings and analysis."
                    },
                    "confidence": {
                        "type": "string",
                        "enum": ["high", "medium", "low"],
                        "description": "Confidence in the result. 'low' if key data was unavailable or ambiguous."
                    },
                    "evidence_ids": {
                        "type": "array",
                        "maxItems": 100,
                        "uniqueItems": true,
                        "items": {
                            "type": "string",
                            "pattern": "^ev_[0-9a-fA-F]{32}$"
                        },
                        "description": "Exact IDs from [aura.evidence id=...] markers that support this result. Use [] when no tool evidence was used."
                    }
                },
                "required": ["summary", "result", "confidence", "evidence_ids"]
            }),
        }
    }

    async fn call(&self, args: Self::Args) -> Result<Self::Output, Self::Error> {
        let unique_ids = args
            .evidence_ids
            .iter()
            .collect::<std::collections::HashSet<_>>();
        if args.evidence_ids.len() > 100
            || unique_ids.len() != args.evidence_ids.len()
            || args.evidence_ids.iter().any(|id| {
                id.strip_prefix("ev_").is_none_or(|suffix| {
                    suffix.len() != 32 || !suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            })
        {
            return Err(SubmitResultError::InvalidEvidenceIds);
        }
        let mut guard = self.decision.lock().await;
        if guard.is_some() {
            tracing::warn!(
                summary = %args.summary,
                "submit_result called again (duplicate, first submission kept)"
            );
            return Ok(SubmitResultToolOutput {
                status: "Result already submitted (first submission kept).".to_string(),
            });
        }

        tracing::info!(
            summary = %args.summary,
            confidence = %args.confidence,
            result_len = args.result.len(),
            "submit_result called (first submission accepted)"
        );

        let confidence = match args.confidence.to_lowercase().as_str() {
            "high" => Confidence::High,
            "medium" => Confidence::Medium,
            "low" => Confidence::Low,
            _ => Confidence::Medium, // default for unexpected values
        };

        *guard = Some(SubmitResultOutput {
            summary: args.summary,
            result: args.result,
            confidence,
            evidence_ids: args.evidence_ids,
        });

        Ok(SubmitResultToolOutput {
            status: "Result submitted.".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rig::tool::Tool;

    #[tokio::test]
    async fn test_first_write_wins() {
        let decision: SubmitResultDecision = Arc::new(Mutex::new(None));
        let tool = SubmitResultTool::new(decision.clone());

        let result = tool
            .call(SubmitResultArgs {
                summary: "Found 42 errors".to_string(),
                result: "Full analysis...".to_string(),
                confidence: "high".to_string(),
                evidence_ids: vec!["ev_019c3fd6ca457ef2a05f7567b6872a13".to_string()],
            })
            .await
            .unwrap();
        assert_eq!(result.status, "Result submitted.");

        let stored = decision.lock().await;
        assert!(stored.is_some());
        let output = stored.as_ref().unwrap();
        assert_eq!(output.summary, "Found 42 errors");
        assert_eq!(output.result, "Full analysis...");
        assert_eq!(output.confidence, Confidence::High);
        assert_eq!(output.evidence_ids.len(), 1);
    }

    #[tokio::test]
    async fn test_second_call_rejected() {
        let decision: SubmitResultDecision = Arc::new(Mutex::new(None));
        let tool = SubmitResultTool::new(decision.clone());

        tool.call(SubmitResultArgs {
            summary: "First".to_string(),
            result: "First result".to_string(),
            confidence: "high".to_string(),
            evidence_ids: Vec::new(),
        })
        .await
        .unwrap();

        let result = tool
            .call(SubmitResultArgs {
                summary: "Second".to_string(),
                result: "Second result".to_string(),
                confidence: "low".to_string(),
                evidence_ids: Vec::new(),
            })
            .await
            .unwrap();
        assert!(result.status.contains("already submitted"));

        let stored = decision.lock().await;
        let output = stored.as_ref().unwrap();
        assert_eq!(output.summary, "First");
    }

    #[tokio::test]
    async fn invalid_evidence_ids_do_not_commit_a_result() {
        let decision: SubmitResultDecision = Arc::new(Mutex::new(None));
        let tool = SubmitResultTool::new(decision.clone());

        let error = tool
            .call(SubmitResultArgs {
                summary: "Finding".to_string(),
                result: "Analysis".to_string(),
                confidence: "high".to_string(),
                evidence_ids: vec!["invented".to_string()],
            })
            .await
            .unwrap_err();

        assert!(matches!(error, SubmitResultError::InvalidEvidenceIds));
        assert!(decision.lock().await.is_none());
    }
}
