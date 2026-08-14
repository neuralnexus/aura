//! Durable incident-investigation domain and storage contract.

mod store;
mod types;

pub use store::{
    InvestigationCreate, InvestigationCreateResult, InvestigationListQuery, InvestigationStore,
    InvestigationStoreError, InvestigationWrite, NewInvestigationEvent, idempotency_hash,
};
#[doc(hidden)]
pub use store::{prepare_create, prepare_update};
pub use types::{
    ActionProposal, ActionStatus, Evidence, EvidenceKind, FeedbackRating, Hypothesis,
    InvestigationFeedback, InvestigationId, InvestigationLease, InvestigationMode,
    InvestigationRecord, InvestigationReport, InvestigationStatus, InvestigationUsage,
    NormalizedAlert, SteeringInput, VerificationStatus,
};
