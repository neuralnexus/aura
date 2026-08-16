//! The config-gate surface: a [`ToolWrapper`] that enforces the configured
//! approval-pattern policy through the deployment's [`DecisionRoute`].
//!
//! Composed first in the MCP wrapper chain. The native `request_approval` tool
//! is registered separately and never enters this wrapper.

use std::sync::Arc;

use async_trait::async_trait;
use aura_config::GlobPattern;
use rig::tool::ToolError;
use serde_json::Value;

use super::decision::{AgentScope, ApprovalDecision, ApprovalOrigin, ApprovalOutcome, DecisionId};
use super::protocol::{ApprovalItem, ApprovalRequest, PROTOCOL_VERSION};
use super::route::{ApprovalError, DecisionRoute};
use crate::tool_wrapper::{PreCallOutcome, ToolCallContext, ToolWrapper};

/// Enforces configured approval patterns for tool calls.
pub struct HitlApprovalWrapper {
    /// Compiled globs whose match raises a [`ApprovalOrigin::ConfigGate`].
    ///
    /// [`ApprovalOrigin::ConfigGate`]: super::decision::ApprovalOrigin::ConfigGate
    patterns: Arc<[GlobPattern]>,
    /// Shared across single-agent and orchestration; held by `Arc` because the
    /// gate and the agent tool both reference one route.
    route: Arc<DecisionRoute>,
    /// Who this wrapper speaks for, stamped onto every request it raises.
    scope: AgentScope,
    /// Global request id, for SSE event routing.
    request_id: String,
    strict_tool_matching: bool,
}

impl HitlApprovalWrapper {
    #[must_use]
    pub fn new(
        patterns: Arc<[GlobPattern]>,
        route: Arc<DecisionRoute>,
        scope: AgentScope,
        request_id: String,
    ) -> Self {
        Self {
            patterns,
            route,
            scope,
            request_id,
            strict_tool_matching: false,
        }
    }

    #[must_use]
    pub fn with_strict_tool_matching(mut self) -> Self {
        self.strict_tool_matching = true;
        self
    }

    /// First configured glob that matches `tool_name`. Any match gates the
    /// call; the returned pattern is only the reported origin, so pattern
    /// order has no effect on gating.
    fn matched_pattern(&self, tool_name: &str) -> Option<&str> {
        self.patterns
            .iter()
            .find(|p| p.matches(tool_name))
            .map(|p| p.as_str())
    }
}

#[async_trait]
impl ToolWrapper for HitlApprovalWrapper {
    async fn pre_call(
        &self,
        args: &Value,
        ctx: &ToolCallContext,
    ) -> Result<PreCallOutcome, ToolError> {
        let Some(matched) = self.matched_pattern(&ctx.tool_name) else {
            if self.strict_tool_matching {
                return Err(ToolError::ToolCallError(
                    format!(
                        "tool call blocked: '{}' does not match a configured HITL approval pattern",
                        ctx.tool_name
                    )
                    .into(),
                ));
            }
            return Ok(PreCallOutcome::Proceed);
        };
        let request = ApprovalRequest {
            version: PROTOCOL_VERSION,
            decision_id: DecisionId::generate(),
            request_id: self.request_id.clone(),
            scope: self.scope.clone(),
            origin: ApprovalOrigin::ConfigGate {
                matched_pattern: matched.to_string(),
            },
            items: vec![ApprovalItem {
                tool_name: ctx.tool_name.clone(),
                arguments: args.clone(),
                tool_call_intent: ctx.tool_call_intent.clone(),
            }],
        };
        let cancel =
            crate::request_cancellation::RequestCancellation::token_for_id(&self.request_id)
                .unwrap_or_else(crate::request_cancellation::RequestCancelToken::unbound);
        approval_result_to_pre_call(self.route.decide(request, &cancel).await)
    }
}

fn approval_result_to_pre_call(
    result: Result<ApprovalOutcome, ApprovalError>,
) -> Result<PreCallOutcome, ToolError> {
    match result {
        Ok(ApprovalOutcome::Decided(ApprovalDecision::Approved)) => Ok(PreCallOutcome::Proceed),
        Ok(ApprovalOutcome::Decided(ApprovalDecision::Denied { reason })) => {
            Ok(PreCallOutcome::ShortCircuit {
                output: format!(
                    "Tool call blocked by human approval denial: {}. Do not execute this action.",
                    reason.unwrap_or_else(|| "no reason provided".to_string())
                ),
            })
        }
        Ok(ApprovalOutcome::TimedOut { .. }) => Err(ToolError::ToolCallError(
            "tool call denied: approval timed out".to_string().into(),
        )),
        Ok(ApprovalOutcome::Cancelled(_)) => Err(ToolError::ToolCallError(
            "tool call denied: approval cancelled".to_string().into(),
        )),
        Err(e) => Err(ToolError::ToolCallError(
            format!("tool call blocked: approval channel error: {e}").into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use aura_config::WebhookUrl;

    use super::super::decision::CancelReason;
    use super::super::route::{WebhookClient, build_webhook_client};
    use super::*;

    #[test]
    fn matched_pattern_selects_first_matching_glob() {
        let wrapper = HitlApprovalWrapper::new(
            Arc::from([GlobPattern::new("kubectl_*").unwrap()]),
            Arc::new(DecisionRoute::Webhook {
                client: WebhookClient::new(
                    build_webhook_client(),
                    WebhookUrl::new("http://localhost:9").unwrap(),
                ),
                timeout: Duration::from_secs(1),
            }),
            AgentScope::Single { session_id: None },
            "t".into(),
        );
        assert_eq!(wrapper.matched_pattern("kubectl_apply"), Some("kubectl_*"));
        assert_eq!(wrapper.matched_pattern("request_approval"), None);
        assert_eq!(wrapper.matched_pattern("ls"), None);
    }

    /// A matching tool whose approval channel is unreachable must fail closed
    /// (the call is blocked), while a non-matching tool stays transparent and
    /// never touches the route. Any channel result — connection refused
    /// (transport) or timeout — maps to a denial here.
    #[tokio::test]
    async fn matching_tool_fails_closed_when_webhook_unreachable() {
        let wrapper = HitlApprovalWrapper::new(
            Arc::from([GlobPattern::new("kubectl_*").unwrap()]),
            Arc::new(DecisionRoute::Webhook {
                client: WebhookClient::new(
                    build_webhook_client(),
                    // Discard port: nothing listens, so the POST fails closed.
                    WebhookUrl::new("http://127.0.0.1:9").unwrap(),
                ),
                timeout: Duration::from_secs(2),
            }),
            AgentScope::Single { session_id: None },
            "req-test".into(),
        );
        let args = serde_json::json!({});

        let gated = ToolCallContext::new("kubectl_apply");
        assert!(
            wrapper.pre_call(&args, &gated).await.is_err(),
            "gated tool must be blocked when the approval channel is down",
        );

        let ungated = ToolCallContext::new("ls");
        assert!(
            wrapper.pre_call(&args, &ungated).await.is_ok(),
            "non-matching tool must pass through without consulting the route",
        );
    }

    #[tokio::test]
    async fn strict_matching_rejects_unmatched_tools_but_preserves_approval_route() {
        let wrapper = HitlApprovalWrapper::new(
            Arc::from([GlobPattern::new("kubectl_*").unwrap()]),
            Arc::new(DecisionRoute::Webhook {
                client: WebhookClient::new(
                    build_webhook_client(),
                    WebhookUrl::new("http://127.0.0.1:9").unwrap(),
                ),
                timeout: Duration::from_secs(2),
            }),
            AgentScope::Single { session_id: None },
            "req-strict".into(),
        )
        .with_strict_tool_matching();
        let args = serde_json::json!({});

        let error = wrapper
            .pre_call(&args, &ToolCallContext::new("ls"))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not match a configured HITL approval pattern"));

        let reserved_name_error = wrapper
            .pre_call(&args, &ToolCallContext::new("request_approval"))
            .await
            .unwrap_err()
            .to_string();
        assert!(reserved_name_error.contains("does not match"));

        let matching_error = wrapper
            .pre_call(&args, &ToolCallContext::new("kubectl_apply"))
            .await
            .unwrap_err()
            .to_string();
        assert!(matching_error.contains("approval channel error"));
        assert!(!matching_error.contains("does not match"));
    }

    #[test]
    fn approval_result_mapping_proceeds_only_on_approval() {
        assert_eq!(
            approval_result_to_pre_call(Ok(ApprovalOutcome::Decided(ApprovalDecision::Approved)))
                .unwrap(),
            PreCallOutcome::Proceed
        );
    }

    #[test]
    fn approval_result_mapping_denial_is_feedback_not_error() {
        let outcome =
            approval_result_to_pre_call(Ok(ApprovalOutcome::Decided(ApprovalDecision::Denied {
                reason: Some("too risky".to_string()),
            })))
            .unwrap();

        assert_eq!(
            outcome,
            PreCallOutcome::ShortCircuit {
                output: "Tool call blocked by human approval denial: too risky. Do not execute this action."
                    .to_string()
            }
        );
    }

    #[test]
    fn approval_result_mapping_timeout_cancel_and_channel_fault_are_errors() {
        let timed_out = approval_result_to_pre_call(Ok(ApprovalOutcome::TimedOut {
            waited: Duration::from_secs(1),
        }))
        .unwrap_err()
        .to_string();
        assert!(timed_out.contains("approval timed out"));

        let cancelled = approval_result_to_pre_call(Ok(ApprovalOutcome::Cancelled(
            CancelReason::ClientDisconnected,
        )))
        .unwrap_err()
        .to_string();
        assert!(cancelled.contains("approval cancelled"));

        let sender_dropped = approval_result_to_pre_call(Ok(ApprovalOutcome::Cancelled(
            CancelReason::SenderDropped,
        )))
        .unwrap_err()
        .to_string();
        assert!(sender_dropped.contains("approval cancelled"));

        let channel_fault =
            approval_result_to_pre_call(Err(ApprovalError::BadStatus { status: 500 }))
                .unwrap_err()
                .to_string();
        assert!(channel_fault.contains("approval channel error"));
    }
}
