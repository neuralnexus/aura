//! Durable, alert-triggered investigation control plane.

mod handlers;
mod runner;
mod service;
mod types;

pub use handlers::router;
pub(crate) use handlers::{has_valid_api_key, is_investigation_approval_request};
pub use service::{
    InvestigationRuntime, InvestigationService, InvestigationServiceConfig,
    InvestigationServiceError, resolve_agent_selector, validate_investigation_agent_policy,
    validate_investigation_tool_coverage,
};
pub use types::*;
