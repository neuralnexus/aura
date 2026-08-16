use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use aura::hitl::{PendingApprovals, WebhookHmac};
use aura::investigation::{
    ActionStatus, Evidence, EvidenceKind, FeedbackRating, Hypothesis, InvestigationCreate,
    InvestigationCreateResult, InvestigationFeedback, InvestigationId, InvestigationLease,
    InvestigationListQuery, InvestigationMode, InvestigationRecord, InvestigationReport,
    InvestigationStatus, InvestigationStore, InvestigationStoreError, NewInvestigationEvent,
    NormalizedAlert, SteeringInput, VerificationStatus, idempotency_hash,
};
use aura::session_store::EventBus;
use aura_events::investigation::{InvestigationActor, InvestigationEvent, InvestigationEventData};
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::types::{ActiveRequestGuard, ActiveRequestTracker};

pub(crate) const QUEUE_TOPIC: &str = "investigation:queue";
const MAX_STEERING_INPUTS: usize = 100;
const MAX_HYPOTHESES: usize = 100;
const MAX_FEEDBACK_ENTRIES: usize = 100;

pub(crate) fn timeline_topic(id: &InvestigationId) -> String {
    format!("investigation:{id}:timeline")
}

pub(crate) fn control_topic(id: &InvestigationId) -> String {
    format!("investigation:{id}:control")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(crate) enum InvestigationControl {
    Cancel,
    Steer { steering_id: String },
}

#[derive(Clone)]
pub struct InvestigationRuntime {
    pub configs: Arc<Vec<aura_config::Config>>,
    pub default_agent: Option<String>,
    pub pending_approvals: PendingApprovals,
    pub hitl_webhook_hmac: Option<WebhookHmac>,
    pub shutdown_token: CancellationToken,
    pub stream_shutdown_token: CancellationToken,
    pub active_requests: Arc<ActiveRequestTracker>,
}

impl InvestigationRuntime {
    pub(crate) fn resolve_agent(
        &self,
        requested: Option<&str>,
    ) -> Result<(String, aura_config::Config), InvestigationServiceError> {
        let selected = requested.or(self.default_agent.as_deref());
        match selected {
            Some(agent_id) => resolve_agent_selector(&self.configs, agent_id),
            None if self.configs.len() == 1 => Ok(self.configs[0].clone()),
            None => Err(InvestigationServiceError::Invalid(
                    "agent is required when multiple configurations are loaded and DEFAULT_AGENT is unset"
                        .to_string(),
                )),
        }
        .map(|config| (config.agent_id().to_string(), config))
    }
}

pub fn resolve_agent_selector(
    configs: &[aura_config::Config],
    selector: &str,
) -> Result<aura_config::Config, InvestigationServiceError> {
    if let Some(config) = configs.iter().find(|config| config.agent_id() == selector) {
        return Ok(config.clone());
    }
    let matches: Vec<_> = configs
        .iter()
        .filter(|config| config.agent.name == selector)
        .collect();
    match matches.as_slice() {
        [config] => Ok((*config).clone()),
        [] => Err(InvestigationServiceError::Invalid(format!(
            "agent '{selector}' is not configured"
        ))),
        _ => Err(InvestigationServiceError::Invalid(format!(
            "agent name '{selector}' is ambiguous; use one of these aliases: {}",
            matches
                .iter()
                .map(|config| config.agent_id())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

#[derive(Debug, Clone)]
pub struct InvestigationServiceConfig {
    pub concurrency: usize,
    pub timeout: Duration,
    pub lease_duration: Duration,
    pub poll_interval: Duration,
    pub persist_tool_output: bool,
    pub max_evidence: usize,
    pub api_key: Option<String>,
    pub allowed_agents: HashSet<String>,
    pub require_hitl: bool,
}

impl Default for InvestigationServiceConfig {
    fn default() -> Self {
        Self {
            concurrency: 2,
            timeout: Duration::from_secs(900),
            lease_duration: Duration::from_secs(45),
            poll_interval: Duration::from_millis(500),
            persist_tool_output: false,
            max_evidence: 100,
            api_key: None,
            allowed_agents: HashSet::new(),
            require_hitl: true,
        }
    }
}

pub struct InvestigationService {
    pub(crate) store: Arc<dyn InvestigationStore>,
    pub(crate) bus: Arc<dyn EventBus>,
    pub(crate) runtime: Option<InvestigationRuntime>,
    pub(crate) config: InvestigationServiceConfig,
    pub(crate) worker_id: String,
    runner_tasks: Arc<ActiveRequestTracker>,
}

#[derive(Debug, Clone)]
pub struct CreateInvestigationCommand {
    pub alert: NormalizedAlert,
    pub mode: InvestigationMode,
    pub agent: Option<String>,
    pub objective: String,
    pub team: Option<String>,
    pub idempotency_key: String,
    pub actor: InvestigationActor,
    pub retry_of: Option<InvestigationId>,
    pub attempt: u32,
}

#[derive(Debug, Clone)]
pub struct NewHypothesis {
    pub title: String,
    pub statement: String,
    pub confidence: Option<f32>,
    pub supporting_evidence: Vec<String>,
    pub contradicting_evidence: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct InvestigationReportContent {
    pub title: String,
    pub markdown: String,
    pub root_cause: Option<String>,
    pub root_cause_evidence_ids: Vec<String>,
    pub confidence: Option<f32>,
    pub recommended_actions: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum InvestigationServiceError {
    #[error("investigation {0} was not found")]
    NotFound(InvestigationId),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Conflict(String),
    #[error("investigation execution lease was lost")]
    LostLease,
    #[error("investigation cancellation was requested")]
    ExecutionCancelled,
    #[error("investigation round was superseded by operator steering")]
    Superseded,
    #[error(transparent)]
    Store(#[from] InvestigationStoreError),
}

pub fn validate_investigation_agent_policy(
    allowed_agents: &HashSet<String>,
    require_hitl: bool,
    agent_id: &str,
    config: &aura_config::Config,
) -> Result<(), InvestigationServiceError> {
    if !allowed_agents.is_empty() && !allowed_agents.contains(agent_id) {
        return Err(InvestigationServiceError::Invalid(format!(
            "agent '{agent_id}' is not enabled for autonomous investigations"
        )));
    }
    if require_hitl
        && config
            .mcp
            .as_ref()
            .is_some_and(|mcp| !mcp.servers.is_empty())
    {
        let Some(hitl) = config.hitl.as_ref() else {
            return Err(InvestigationServiceError::Invalid(format!(
                "agent '{agent_id}' has production tools but no active HITL approval patterns; configure [hitl].require_approval or explicitly disable AURA_INVESTIGATION_REQUIRE_HITL"
            )));
        };
        if hitl.require_approval.is_empty() {
            return Err(InvestigationServiceError::Invalid(format!(
                "agent '{agent_id}' has production tools but no active HITL approval patterns; configure [hitl].require_approval or explicitly disable AURA_INVESTIGATION_REQUIRE_HITL"
            )));
        }
    }
    if let Some(hitl) = config.hitl.as_ref()
        && let aura_config::DecisionRouteConfig::Webhook { url, .. } = &hitl.route
        && !url.is_https()
    {
        return Err(InvestigationServiceError::Invalid(format!(
            "agent '{agent_id}' uses an insecure HITL webhook; autonomous investigations require https:// approval URLs"
        )));
    }
    Ok(())
}

pub fn validate_investigation_tool_coverage(
    require_hitl: bool,
    agent_id: &str,
    config: &aura_config::Config,
    tool_names: &[String],
) -> Result<(), InvestigationServiceError> {
    if !require_hitl {
        return Ok(());
    }
    if config.mcp.as_ref().is_none_or(|mcp| mcp.servers.is_empty()) {
        return Ok(());
    }
    if tool_names.is_empty() {
        return Err(InvestigationServiceError::Invalid(format!(
            "agent '{agent_id}' has configured MCP servers but no tools were discovered"
        )));
    }
    let hitl = config.hitl.as_ref().ok_or_else(|| {
        InvestigationServiceError::Invalid(format!(
            "agent '{agent_id}' has production tools but no active HITL approval patterns"
        ))
    })?;
    let reachable = investigation_reachable_tools(config, tool_names);
    if reachable.is_empty() {
        return Ok(());
    }
    let mut uncovered: Vec<&str> = reachable
        .iter()
        .map(String::as_str)
        .filter(|tool_name| {
            !hitl
                .require_approval
                .iter()
                .any(|pattern| pattern.matches(tool_name))
        })
        .collect();
    uncovered.sort_unstable();
    uncovered.dedup();
    if uncovered.is_empty() {
        return Ok(());
    }
    Err(InvestigationServiceError::Invalid(format!(
        "agent '{agent_id}' has MCP tools not covered by [hitl].require_approval: {}",
        uncovered.join(", ")
    )))
}

fn investigation_reachable_tools(
    config: &aura_config::Config,
    tool_names: &[String],
) -> Vec<String> {
    let matches_filter = |tool_name: &str, filter: Option<&Vec<String>>| match filter {
        None => true,
        Some(patterns) => patterns
            .iter()
            .any(|pattern| aura_config::glob_match(pattern, tool_name)),
    };
    let mut reachable = HashSet::new();
    if let Some(orchestration) = config
        .orchestration
        .as_ref()
        .filter(|config| config.enabled)
    {
        if orchestration.workers.is_empty() {
            reachable.extend(
                tool_names
                    .iter()
                    .filter(|tool_name| matches_filter(tool_name, config.agent.mcp_filter.as_ref()))
                    .cloned(),
            );
        } else {
            for worker in orchestration.workers.values() {
                let filter = worker
                    .mcp_filter
                    .as_ref()
                    .or(config.agent.mcp_filter.as_ref());
                reachable.extend(
                    tool_names
                        .iter()
                        .filter(|tool_name| matches_filter(tool_name, filter))
                        .cloned(),
                );
            }
        }
    } else {
        reachable.extend(
            tool_names
                .iter()
                .filter(|tool_name| matches_filter(tool_name, config.agent.mcp_filter.as_ref()))
                .cloned(),
        );
    }
    let mut reachable: Vec<String> = reachable.into_iter().collect();
    reachable.sort();
    reachable
}

impl InvestigationService {
    #[must_use]
    pub fn new(
        store: Arc<dyn InvestigationStore>,
        bus: Arc<dyn EventBus>,
        runtime: Option<InvestigationRuntime>,
        config: InvestigationServiceConfig,
    ) -> Self {
        Self {
            store,
            bus,
            runtime,
            config,
            worker_id: format!("inv-worker-{}", uuid::Uuid::new_v4().simple()),
            runner_tasks: Arc::new(ActiveRequestTracker::new()),
        }
    }

    #[must_use]
    pub fn api_key(&self) -> Option<&str> {
        self.config.api_key.as_deref()
    }

    #[must_use]
    pub fn allowed_agents(&self) -> &HashSet<String> {
        &self.config.allowed_agents
    }

    #[must_use]
    pub fn requires_hitl(&self) -> bool {
        self.config.require_hitl
    }

    pub fn start(self: &Arc<Self>) {
        if self.runtime.is_none() {
            return;
        }
        for slot in 0..self.config.concurrency.max(1) {
            let service = Arc::clone(self);
            let active = ActiveRequestGuard::new(self.runner_tasks.clone());
            tokio::spawn(async move {
                let _active = active;
                service.worker_loop(slot).await;
            });
        }
        let service = Arc::clone(self);
        let active = ActiveRequestGuard::new(self.runner_tasks.clone());
        tokio::spawn(async move {
            let _active = active;
            service.reconcile_loop().await;
        });
    }

    pub async fn wait_for_runner_cleanup(&self) {
        self.runner_tasks.wait_for_drain().await;
    }

    pub async fn create(
        &self,
        mut command: CreateInvestigationCommand,
    ) -> Result<InvestigationCreateResult, InvestigationServiceError> {
        let runtime = self.runtime.as_ref().ok_or_else(|| {
            InvestigationServiceError::Invalid("investigation execution is disabled".to_string())
        })?;
        command.objective = command.objective.trim().to_string();
        command.agent = trim_optional_string(command.agent);
        command.team = trim_optional_string(command.team);
        command.alert.source = command.alert.source.trim().to_string();
        command.alert.external_id = command.alert.external_id.trim().to_string();
        command.alert.title = command.alert.title.trim().to_string();
        command.alert.description = trim_optional_string(command.alert.description);
        command.alert.severity = trim_optional_string(command.alert.severity);
        command.alert.url = trim_optional_string(command.alert.url);
        if command.objective.is_empty() || command.objective.chars().count() > 8_192 {
            return Err(InvestigationServiceError::Invalid(
                "objective must contain between 1 and 8192 characters".to_string(),
            ));
        }
        validate_bounded_text("alert source", &command.alert.source, 1, 128)?;
        validate_bounded_text("external alert id", &command.alert.external_id, 1, 512)?;
        validate_bounded_text("alert title", &command.alert.title, 1, 1_024)?;
        if let Some(agent) = &command.agent {
            validate_bounded_text("agent", agent, 1, 256)?;
        }
        if let Some(team) = &command.team {
            validate_bounded_text("team", team, 1, 256)?;
        }
        if let Some(description) = &command.alert.description {
            validate_bounded_text("alert description", description, 1, 32_768)?;
        }
        if let Some(severity) = &command.alert.severity {
            validate_bounded_text("alert severity", severity, 1, 128)?;
        }
        if command.alert.labels.len() > 64 {
            return Err(InvestigationServiceError::Invalid(
                "alert labels cannot contain more than 64 entries".to_string(),
            ));
        }
        let labels = std::mem::take(&mut command.alert.labels);
        for (key, value) in labels {
            let key = key.trim().to_string();
            let value = value.trim().to_string();
            validate_bounded_text("alert label key", &key, 1, 256)?;
            validate_bounded_text("alert label value", &value, 0, 1_024)?;
            if command.alert.labels.insert(key.clone(), value).is_some() {
                return Err(InvestigationServiceError::Invalid(format!(
                    "alert label key '{key}' is duplicated after trimming"
                )));
            }
        }
        let (agent_id, config) = runtime.resolve_agent(command.agent.as_deref())?;
        self.validate_agent_policy(&agent_id, &config)?;
        let mut record = InvestigationRecord::new(
            command.alert,
            command.mode,
            agent_id,
            command.objective,
            command.team,
        );
        record.retry_of = command.retry_of;
        record.attempt = command.attempt;
        let mut alert_evidence = Evidence::new(
            EvidenceKind::Alert,
            record.alert.title.clone(),
            record
                .alert
                .description
                .clone()
                .unwrap_or_else(|| record.alert.title.clone()),
        );
        alert_evidence.source = Some(record.alert.source.clone());
        alert_evidence.source_url = record.alert.url.clone();
        alert_evidence.observed_at = record.alert.occurred_at;
        record.evidence.push(alert_evidence);

        let event = match command.retry_of {
            Some(previous) => InvestigationEventData::Retried {
                previous_investigation_id: previous.to_string(),
                attempt: command.attempt,
            },
            None => InvestigationEventData::Created {
                mode: command.mode.to_string(),
                alert_source: record.alert.source.clone(),
                external_alert_id: record.alert.external_id.clone(),
            },
        };
        let request_fingerprint = idempotency_hash(
            serde_json::to_vec(&serde_json::json!({
                "alert": &record.alert,
                "mode": record.mode,
                "agent_id": &record.agent_id,
                "objective": &record.objective,
                "team": &record.team,
                "retry_of": record.retry_of,
                "attempt": record.attempt,
            }))
            .expect("investigation fingerprint serializes"),
        );
        let result = self
            .store
            .create(InvestigationCreate {
                idempotency_hash: idempotency_hash(command.idempotency_key),
                request_fingerprint,
                record,
                actor: command.actor,
                event,
            })
            .await
            .map_err(|error| match error {
                InvestigationStoreError::IdempotencyConflict => {
                    InvestigationServiceError::Conflict(
                        "Idempotency-Key was already used for a different investigation request"
                            .to_string(),
                    )
                }
                other => other.into(),
            })?;
        if result.created {
            self.publish_event(&result.event).await;
            self.publish(QUEUE_TOPIC, Bytes::from(result.record.id.to_string()))
                .await;
        }
        Ok(result)
    }

    pub fn validate_agent_policy(
        &self,
        agent_id: &str,
        config: &aura_config::Config,
    ) -> Result<(), InvestigationServiceError> {
        validate_investigation_agent_policy(
            &self.config.allowed_agents,
            self.config.require_hitl,
            agent_id,
            config,
        )
    }

    pub async fn get(
        &self,
        id: &InvestigationId,
    ) -> Result<InvestigationRecord, InvestigationServiceError> {
        self.store
            .get(id)
            .await?
            .ok_or(InvestigationServiceError::NotFound(*id))
    }

    pub async fn list(
        &self,
        query: &InvestigationListQuery,
    ) -> Result<Vec<InvestigationRecord>, InvestigationServiceError> {
        match self.store.list(query).await {
            Err(InvestigationStoreError::QueryScanLimit) => Err(InvestigationServiceError::Invalid(
                "investigation query scanned too many records; narrow the filters or use a smaller offset"
                    .to_string(),
            )),
            result => Ok(result?),
        }
    }

    pub async fn events_after(
        &self,
        id: &InvestigationId,
        sequence: u64,
        limit: usize,
    ) -> Result<Vec<InvestigationEvent>, InvestigationServiceError> {
        Ok(self.store.events_after(id, sequence, limit).await?)
    }

    pub(crate) async fn mutate<F>(
        &self,
        id: &InvestigationId,
        actor: InvestigationActor,
        mutation: F,
    ) -> Result<InvestigationRecord, InvestigationServiceError>
    where
        F: Fn(
            &mut InvestigationRecord,
        ) -> Result<Option<InvestigationEventData>, InvestigationServiceError>,
    {
        for _ in 0..8 {
            let current = self.get(id).await?;
            let mut next = current.clone();
            let event_data = mutation(&mut next)?;
            let event = event_data.map(|data| NewInvestigationEvent::now(actor.clone(), data));
            match self.store.update(current.version, next, event).await {
                Ok(write) => {
                    if let Some(event) = &write.event {
                        self.publish_event(event).await;
                    }
                    return Ok(write.record);
                }
                Err(InvestigationStoreError::Conflict { .. }) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(InvestigationServiceError::Conflict(format!(
            "investigation {id} changed too frequently; retry the operation"
        )))
    }

    pub(crate) async fn mutate_owned<F>(
        &self,
        id: &InvestigationId,
        lease_token: &str,
        actor: InvestigationActor,
        mutation: F,
    ) -> Result<InvestigationRecord, InvestigationServiceError>
    where
        F: Fn(
            &mut InvestigationRecord,
        ) -> Result<Option<InvestigationEventData>, InvestigationServiceError>,
    {
        self.mutate_fenced(id, lease_token, None, actor, mutation)
            .await
    }

    async fn mutate_fenced<F>(
        &self,
        id: &InvestigationId,
        lease_token: &str,
        applied_steering: Option<usize>,
        actor: InvestigationActor,
        mutation: F,
    ) -> Result<InvestigationRecord, InvestigationServiceError>
    where
        F: Fn(
            &mut InvestigationRecord,
        ) -> Result<Option<InvestigationEventData>, InvestigationServiceError>,
    {
        for _ in 0..8 {
            let current = self.get(id).await?;
            let owns_lease = current.status == InvestigationStatus::Running
                && current.lease.as_ref().is_some_and(|lease| {
                    lease.owner == self.worker_id && lease.token == lease_token
                });
            if !owns_lease {
                return Err(InvestigationServiceError::LostLease);
            }
            if let Some(applied_steering) = applied_steering {
                if current.cancel_requested {
                    return Err(InvestigationServiceError::ExecutionCancelled);
                }
                if current.steering.len() > applied_steering {
                    return Err(InvestigationServiceError::Superseded);
                }
            }
            let mut next = current.clone();
            let event_data = mutation(&mut next)?;
            let event = event_data.map(|data| NewInvestigationEvent::now(actor.clone(), data));
            let result = match applied_steering {
                Some(applied_steering) => {
                    self.store
                        .update_active(
                            current.version,
                            &self.worker_id,
                            lease_token,
                            applied_steering,
                            next,
                            event,
                        )
                        .await
                }
                None => {
                    self.store
                        .update_owned(current.version, &self.worker_id, lease_token, next, event)
                        .await
                }
            };
            match result {
                Ok(write) => {
                    if let Some(event) = &write.event {
                        self.publish_event(event).await;
                    }
                    return Ok(write.record);
                }
                Err(InvestigationStoreError::Conflict { .. }) => continue,
                Err(InvestigationStoreError::LeaseLost) => {
                    return Err(InvestigationServiceError::LostLease);
                }
                Err(InvestigationStoreError::ExecutionCancelled) => {
                    return Err(InvestigationServiceError::ExecutionCancelled);
                }
                Err(InvestigationStoreError::ExecutionSuperseded) => {
                    return Err(InvestigationServiceError::Superseded);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(InvestigationServiceError::Conflict(format!(
            "investigation {id} changed too frequently; retry the operation"
        )))
    }

    pub(crate) async fn mutate_active<F>(
        &self,
        id: &InvestigationId,
        lease_token: &str,
        applied_steering: usize,
        actor: InvestigationActor,
        mutation: F,
    ) -> Result<InvestigationRecord, InvestigationServiceError>
    where
        F: Fn(
            &mut InvestigationRecord,
        ) -> Result<Option<InvestigationEventData>, InvestigationServiceError>,
    {
        self.mutate_fenced(id, lease_token, Some(applied_steering), actor, mutation)
            .await
    }

    pub async fn cancel(
        &self,
        id: &InvestigationId,
        actor: String,
        reason: Option<String>,
    ) -> Result<InvestigationRecord, InvestigationServiceError> {
        let actor = normalized_service_actor(actor)?;
        let reason = normalized_optional_service_text("cancellation reason", reason, 4_096)?;
        let reason_for_update = reason.clone();
        let record = self
            .mutate(id, InvestigationActor::user(actor), move |record| {
                if record.status.is_terminal() {
                    return Err(InvestigationServiceError::Conflict(format!(
                        "investigation {} is already {}",
                        record.id, record.status
                    )));
                }
                record.cancel_requested = true;
                if matches!(
                    record.status,
                    InvestigationStatus::Queued | InvestigationStatus::AwaitingInput
                ) {
                    record.status = InvestigationStatus::Cancelled;
                    record.completed_at = Some(Utc::now());
                    record.lease = None;
                    Ok(Some(InvestigationEventData::Cancelled {
                        reason: reason_for_update.clone(),
                    }))
                } else {
                    Ok(Some(InvestigationEventData::CancelRequested {
                        reason: reason_for_update.clone(),
                    }))
                }
            })
            .await?;
        self.publish_control(id, InvestigationControl::Cancel).await;
        Ok(record)
    }

    pub async fn steer(
        &self,
        id: &InvestigationId,
        actor: String,
        instruction: String,
    ) -> Result<InvestigationRecord, InvestigationServiceError> {
        let actor = normalized_service_actor(actor)?;
        let instruction = instruction.trim().to_string();
        if instruction.is_empty() || instruction.chars().count() > 8_192 {
            return Err(InvestigationServiceError::Invalid(
                "instruction must contain between 1 and 8192 characters".to_string(),
            ));
        }
        let steering_id = format!("steer_{}", uuid::Uuid::now_v7().simple());
        let steering_id_for_update = steering_id.clone();
        let actor_for_update = actor.clone();
        let instruction_for_update = instruction.clone();
        let record = self
            .mutate(id, InvestigationActor::user(actor), move |record| {
                if record.status.is_terminal() {
                    return Err(InvestigationServiceError::Conflict(format!(
                        "investigation {} is already {}",
                        record.id, record.status
                    )));
                }
                if record.cancel_requested {
                    return Err(InvestigationServiceError::Conflict(
                        "investigation cancellation is already pending".to_string(),
                    ));
                }
                if record
                    .actions
                    .iter()
                    .any(|action| action.status == ActionStatus::Approved)
                {
                    return Err(InvestigationServiceError::Conflict(
                        "steering after an approved production action requires cancel and explicit retry"
                            .to_string(),
                    ));
                }
                if record.steering.len() >= MAX_STEERING_INPUTS {
                    return Err(InvestigationServiceError::Conflict(format!(
                        "investigation steering limit ({MAX_STEERING_INPUTS}) reached"
                    )));
                }
                if record.status == InvestigationStatus::AwaitingInput {
                    record.status = InvestigationStatus::Queued;
                }
                record.steering.push(SteeringInput {
                    id: steering_id_for_update.clone(),
                    instruction: instruction_for_update.clone(),
                    actor: actor_for_update.clone(),
                    created_at: Utc::now(),
                });
                Ok(Some(InvestigationEventData::SteeringReceived {
                    steering_id: steering_id_for_update.clone(),
                    instruction: instruction_for_update.clone(),
                }))
            })
            .await?;
        self.publish_control(
            id,
            InvestigationControl::Steer {
                steering_id: steering_id.clone(),
            },
        )
        .await;
        if record.status == InvestigationStatus::Queued {
            self.publish(QUEUE_TOPIC, Bytes::from(id.to_string())).await;
        }
        Ok(record)
    }

    pub async fn retry(
        &self,
        id: &InvestigationId,
        agent: Option<String>,
        mode: Option<InvestigationMode>,
        objective: Option<String>,
        actor: String,
        idempotency_key: String,
    ) -> Result<InvestigationCreateResult, InvestigationServiceError> {
        let actor = normalized_service_actor(actor)?;
        let previous = self.get(id).await?;
        if !previous.status.is_terminal() {
            return Err(InvestigationServiceError::Conflict(format!(
                "investigation {id} must be terminal before retry"
            )));
        }
        self.create(CreateInvestigationCommand {
            alert: previous.alert.clone(),
            mode: mode.unwrap_or(previous.mode),
            agent: agent.or_else(|| Some(previous.agent_id.clone())),
            objective: objective.unwrap_or(previous.objective),
            team: previous.team,
            idempotency_key,
            actor: InvestigationActor::user(actor),
            retry_of: Some(previous.id),
            attempt: previous.attempt + 1,
        })
        .await
    }

    pub async fn add_evidence(
        &self,
        id: &InvestigationId,
        actor: String,
        mut evidence: Evidence,
    ) -> Result<InvestigationRecord, InvestigationServiceError> {
        let actor = normalized_service_actor(actor)?;
        evidence.title = evidence.title.trim().to_string();
        evidence.summary = evidence.summary.trim().to_string();
        evidence.source = trim_optional_string(evidence.source);
        evidence.source_url = trim_optional_string(evidence.source_url);
        validate_bounded_text("evidence title", &evidence.title, 1, 512)?;
        validate_bounded_text("evidence summary", &evidence.summary, 1, 16_384)?;
        if let Some(source) = &evidence.source {
            validate_bounded_text("evidence source", source, 1, 256)?;
        }
        let event_id = evidence.id.clone();
        let event_kind = evidence.kind.to_string();
        let event_title = evidence.title.clone();
        self.mutate(id, InvestigationActor::user(actor), move |record| {
            if record.status.is_terminal() {
                return Err(InvestigationServiceError::Conflict(
                    "evidence cannot be added after an investigation finishes".to_string(),
                ));
            }
            if record.evidence.len() >= self.config.max_evidence {
                return Err(InvestigationServiceError::Conflict(format!(
                    "investigation evidence limit ({}) reached",
                    self.config.max_evidence
                )));
            }
            record.evidence.push(evidence.clone());
            Ok(Some(InvestigationEventData::EvidenceAdded {
                evidence_id: event_id.clone(),
                evidence_kind: event_kind.clone(),
                title: event_title.clone(),
            }))
        })
        .await
    }

    pub async fn add_hypothesis(
        &self,
        id: &InvestigationId,
        actor: String,
        mut input: NewHypothesis,
    ) -> Result<InvestigationRecord, InvestigationServiceError> {
        let actor = normalized_service_actor(actor)?;
        input.title = input.title.trim().to_string();
        input.statement = input.statement.trim().to_string();
        input
            .supporting_evidence
            .iter_mut()
            .for_each(|reference| *reference = reference.trim().to_string());
        input
            .contradicting_evidence
            .iter_mut()
            .for_each(|reference| *reference = reference.trim().to_string());
        validate_bounded_text("hypothesis title", &input.title, 1, 512)?;
        validate_bounded_text("hypothesis statement", &input.statement, 1, 16_384)?;
        validate_confidence(input.confidence)?;
        let hypothesis_id = format!("hyp_{}", uuid::Uuid::now_v7().simple());
        let title_for_event = input.title.clone();
        let hypothesis_id_for_update = hypothesis_id.clone();
        self.mutate(id, InvestigationActor::user(actor), move |record| {
            if record.status.is_terminal() {
                return Err(InvestigationServiceError::Conflict(
                    "hypotheses cannot be added after an investigation finishes".to_string(),
                ));
            }
            if record.hypotheses.len() >= MAX_HYPOTHESES {
                return Err(InvestigationServiceError::Conflict(format!(
                    "investigation hypothesis limit ({MAX_HYPOTHESES}) reached"
                )));
            }
            validate_evidence_refs(record, &input.supporting_evidence)?;
            validate_evidence_refs(record, &input.contradicting_evidence)?;
            let now = Utc::now();
            record.hypotheses.push(Hypothesis {
                id: hypothesis_id_for_update.clone(),
                title: input.title.clone(),
                statement: input.statement.clone(),
                status: VerificationStatus::Proposed,
                confidence: input.confidence,
                supporting_evidence: input.supporting_evidence.clone(),
                contradicting_evidence: input.contradicting_evidence.clone(),
                created_at: now,
                updated_at: now,
            });
            Ok(Some(InvestigationEventData::HypothesisAdded {
                hypothesis_id: hypothesis_id_for_update.clone(),
                title: title_for_event.clone(),
            }))
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_hypothesis(
        &self,
        id: &InvestigationId,
        hypothesis_id: String,
        actor: String,
        status: VerificationStatus,
        confidence: Option<f32>,
        mut supporting_evidence: Option<Vec<String>>,
        mut contradicting_evidence: Option<Vec<String>>,
    ) -> Result<InvestigationRecord, InvestigationServiceError> {
        let actor = normalized_service_actor(actor)?;
        supporting_evidence
            .iter_mut()
            .flatten()
            .for_each(|reference| *reference = reference.trim().to_string());
        contradicting_evidence
            .iter_mut()
            .flatten()
            .for_each(|reference| *reference = reference.trim().to_string());
        validate_confidence(confidence)?;
        let hypothesis_id_for_update = hypothesis_id.clone();
        self.mutate(id, InvestigationActor::user(actor), move |record| {
            if record.status.is_terminal() {
                return Err(InvestigationServiceError::Conflict(
                    "hypotheses cannot be updated after an investigation finishes".to_string(),
                ));
            }
            if let Some(ref refs) = supporting_evidence {
                validate_evidence_refs(record, refs)?;
            }
            if let Some(ref refs) = contradicting_evidence {
                validate_evidence_refs(record, refs)?;
            }
            let hypothesis = record
                .hypotheses
                .iter_mut()
                .find(|hypothesis| hypothesis.id == hypothesis_id_for_update)
                .ok_or_else(|| {
                    InvestigationServiceError::Invalid(format!(
                        "hypothesis '{}' was not found",
                        hypothesis_id_for_update
                    ))
                })?;
            hypothesis.status = status;
            hypothesis.confidence = confidence;
            if let Some(ref refs) = supporting_evidence {
                hypothesis.supporting_evidence = refs.clone();
            }
            if let Some(ref refs) = contradicting_evidence {
                hypothesis.contradicting_evidence = refs.clone();
            }
            hypothesis.updated_at = Utc::now();
            Ok(Some(InvestigationEventData::HypothesisUpdated {
                hypothesis_id: hypothesis_id_for_update.clone(),
                status: status.to_string(),
            }))
        })
        .await
    }

    pub async fn add_feedback(
        &self,
        id: &InvestigationId,
        actor: String,
        rating: FeedbackRating,
        notes: Option<String>,
    ) -> Result<InvestigationRecord, InvestigationServiceError> {
        let actor = normalized_service_actor(actor)?;
        let notes = normalized_optional_service_text("feedback notes", notes, 16_384)?;
        let feedback_id = format!("fb_{}", uuid::Uuid::now_v7().simple());
        let feedback_id_for_update = feedback_id.clone();
        self.mutate(id, InvestigationActor::user(actor.clone()), move |record| {
            if !record.status.is_terminal() {
                return Err(InvestigationServiceError::Conflict(
                    "feedback can only be recorded after an investigation finishes".to_string(),
                ));
            }
            if record.feedback.len() >= MAX_FEEDBACK_ENTRIES {
                return Err(InvestigationServiceError::Conflict(format!(
                    "investigation feedback limit ({MAX_FEEDBACK_ENTRIES}) reached"
                )));
            }
            record.feedback.push(InvestigationFeedback {
                id: feedback_id_for_update.clone(),
                rating,
                notes: notes.clone(),
                actor: actor.clone(),
                created_at: Utc::now(),
            });
            Ok(Some(InvestigationEventData::FeedbackRecorded {
                feedback_id: feedback_id_for_update.clone(),
                rating: rating.to_string(),
            }))
        })
        .await
    }

    pub(crate) async fn publish_control(
        &self,
        id: &InvestigationId,
        control: InvestigationControl,
    ) {
        match serde_json::to_vec(&control) {
            Ok(payload) => self.publish(&control_topic(id), Bytes::from(payload)).await,
            Err(error) => tracing::error!(%error, "failed to encode investigation control"),
        }
    }

    async fn publish_event(&self, event: &InvestigationEvent) {
        self.publish(
            &timeline_topic(
                &event
                    .investigation_id
                    .parse()
                    .expect("stored investigation id"),
            ),
            Bytes::from(event.sequence.to_string()),
        )
        .await;
    }

    async fn publish(&self, topic: &str, payload: Bytes) {
        if let Err(error) = self.bus.publish(topic, payload).await {
            tracing::warn!(%error, %topic, "investigation bus publish failed");
        }
    }

    pub(crate) fn build_report(
        record: &InvestigationRecord,
        content: InvestigationReportContent,
    ) -> InvestigationReport {
        let report_id = format!("report_{}", uuid::Uuid::now_v7().simple());
        let mut markdown = format!(
            "# {}\n\n## Alert\n\n- Source: {}\n- External ID: {}\n- Severity: {}\n- Status: {}\n\n## Analysis\n\n{}\n",
            content.title,
            record.alert.source,
            record.alert.external_id,
            record.alert.severity.as_deref().unwrap_or("unknown"),
            record.status,
            content.markdown,
        );
        if let Some(root_cause) = &content.root_cause {
            markdown.push_str("\n## Root Cause\n\n");
            markdown.push_str(root_cause);
            if let Some(confidence) = content.confidence {
                markdown.push_str(&format!("\n\nConfidence: {:.0}%\n", confidence * 100.0));
            }
        }
        markdown.push_str("\n## Recommended Actions\n\n");
        for action in &content.recommended_actions {
            markdown.push_str(&format!("- {action}\n"));
        }
        if !content.limitations.is_empty() {
            markdown.push_str("\n## Limitations\n\n");
            for limitation in &content.limitations {
                markdown.push_str(&format!("- {limitation}\n"));
            }
        }
        if !record.evidence.is_empty() {
            markdown.push_str("\n## Evidence\n\n");
            for evidence in &record.evidence {
                let supports_root_cause = content
                    .root_cause_evidence_ids
                    .iter()
                    .any(|evidence_id| evidence_id == &evidence.id);
                markdown.push_str(&format!(
                    "- {}**{}** (`{}`): {}\n",
                    if supports_root_cause {
                        "[root cause] "
                    } else {
                        ""
                    },
                    evidence.title,
                    evidence.id,
                    evidence.summary
                ));
            }
        }
        if !record.hypotheses.is_empty() {
            markdown.push_str("\n## Hypotheses\n\n");
            for hypothesis in &record.hypotheses {
                markdown.push_str(&format!(
                    "- **{}** ({}): {}\n",
                    hypothesis.title, hypothesis.status, hypothesis.statement
                ));
            }
        }
        InvestigationReport {
            id: report_id,
            title: content.title,
            analysis: content.markdown,
            markdown,
            root_cause: content.root_cause,
            confidence: content.confidence,
            recommended_actions: content.recommended_actions,
            evidence_ids: content.root_cause_evidence_ids,
            hypothesis_ids: record
                .hypotheses
                .iter()
                .map(|hypothesis| hypothesis.id.clone())
                .collect(),
            limitations: content.limitations,
            based_on_sequence: record.last_event_sequence + 1,
            generated_at: Utc::now(),
        }
    }

    pub(crate) fn lease_expires_at(&self) -> chrono::DateTime<Utc> {
        Utc::now()
            + ChronoDuration::from_std(self.config.lease_duration)
                .unwrap_or_else(|_| ChronoDuration::seconds(45))
    }

    pub(crate) async fn claim_next(
        &self,
    ) -> Result<Option<InvestigationRecord>, InvestigationServiceError> {
        for candidate in self.store.queued(16).await? {
            let worker_id = self.worker_id.clone();
            let lease_token = uuid::Uuid::new_v4().simple().to_string();
            let lease_expires_at = self.lease_expires_at();
            match self
                .mutate(
                    &candidate.id,
                    InvestigationActor::system(worker_id.clone()),
                    move |record| {
                        if record.status != InvestigationStatus::Queued || record.cancel_requested {
                            return Err(InvestigationServiceError::Conflict(
                                "investigation is no longer claimable".to_string(),
                            ));
                        }
                        let now = Utc::now();
                        record.status = InvestigationStatus::Running;
                        record.started_at.get_or_insert(now);
                        record.lease = Some(InvestigationLease {
                            owner: worker_id.clone(),
                            token: lease_token.clone(),
                            expires_at: lease_expires_at,
                        });
                        Ok(Some(InvestigationEventData::Started {
                            attempt: record.attempt,
                            worker_id: worker_id.clone(),
                        }))
                    },
                )
                .await
            {
                Ok(record) => return Ok(Some(record)),
                Err(InvestigationServiceError::Conflict(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    pub(crate) async fn interrupt_expired(&self) {
        loop {
            let Ok(records) = self.store.expired_leases(Utc::now(), 500).await else {
                return;
            };
            if records.is_empty() {
                return;
            }
            let count = records.len();
            let mut updated = 0_usize;
            for record in records {
                let Some(expired_token) = record.lease.as_ref().map(|lease| lease.token.clone())
                else {
                    continue;
                };
                let mut next = record.clone();
                next.completed_at = Some(Utc::now());
                next.lease = None;
                let pending_decisions = close_open_actions_after_expiry(&mut next);
                let data = if next.cancel_requested {
                    next.status = InvestigationStatus::Cancelled;
                    InvestigationEventData::Cancelled { reason: None }
                } else {
                    next.status = InvestigationStatus::Interrupted;
                    next.error = Some("execution lease expired".to_string());
                    InvestigationEventData::Interrupted {
                        reason: "execution lease expired; explicit retry required".to_string(),
                    }
                };
                let event = NewInvestigationEvent::now(
                    InvestigationActor::system(self.worker_id.clone()),
                    data,
                );
                match self
                    .store
                    .update_expired(record.version, &expired_token, next, Some(event))
                    .await
                {
                    Ok(write) => {
                        updated += 1;
                        if let Some(event) = &write.event {
                            self.publish_event(event).await;
                        }
                        self.remove_parked_approvals(&pending_decisions).await;
                    }
                    Err(
                        InvestigationStoreError::Conflict { .. }
                        | InvestigationStoreError::LeaseLost
                        | InvestigationStoreError::LeaseNotExpired,
                    ) => {}
                    Err(error) => {
                        tracing::warn!(%error, investigation_id = %record.id, "failed to reconcile expired investigation lease");
                    }
                }
            }
            if count < 500 || updated == 0 {
                return;
            }
        }
    }

    async fn remove_parked_approvals(&self, decision_ids: &[String]) {
        let Some(runtime) = &self.runtime else {
            return;
        };
        for decision_id in decision_ids {
            match aura::hitl::DecisionId::parse(decision_id) {
                Ok(decision_id) => runtime.pending_approvals.remove(&decision_id).await,
                Err(error) => tracing::warn!(
                    %error,
                    %decision_id,
                    "invalid decision id prevented parked approval cleanup"
                ),
            }
        }
    }
}

fn close_open_actions_after_expiry(record: &mut InvestigationRecord) -> Vec<String> {
    let now = Utc::now();
    let mut pending = Vec::new();
    for action in &mut record.actions {
        if matches!(
            action.status,
            ActionStatus::Requested | ActionStatus::Pending
        ) {
            pending.push(action.decision_id.clone());
            action.status = ActionStatus::Cancelled;
            action.completed_at = Some(now);
            action.outcome = Some("cancelled: investigation execution lease expired".to_string());
        }
    }
    pending
}

fn normalized_service_actor(actor: String) -> Result<String, InvestigationServiceError> {
    let actor = actor.trim();
    let actor = if actor.is_empty() { "api" } else { actor };
    if actor.chars().count() > 256 {
        return Err(InvestigationServiceError::Invalid(
            "actor must contain between 1 and 256 characters".to_string(),
        ));
    }
    Ok(actor.to_string())
}

fn normalized_optional_service_text(
    field: &str,
    value: Option<String>,
    max: usize,
) -> Result<Option<String>, InvestigationServiceError> {
    let value = trim_optional_string(value);
    if value
        .as_ref()
        .is_some_and(|value| value.chars().count() > max)
    {
        return Err(InvestigationServiceError::Invalid(format!(
            "{field} cannot exceed {max} characters"
        )));
    }
    Ok(value)
}

fn trim_optional_string(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn validate_bounded_text(
    field: &str,
    value: &str,
    min: usize,
    max: usize,
) -> Result<(), InvestigationServiceError> {
    let len = value.chars().count();
    if len < min || len > max {
        return Err(InvestigationServiceError::Invalid(format!(
            "{field} must contain between {min} and {max} characters"
        )));
    }
    Ok(())
}

fn validate_confidence(confidence: Option<f32>) -> Result<(), InvestigationServiceError> {
    if confidence.is_some_and(|value| !value.is_finite() || !(0.0..=1.0).contains(&value)) {
        return Err(InvestigationServiceError::Invalid(
            "confidence must be between 0 and 1".to_string(),
        ));
    }
    Ok(())
}

fn validate_evidence_refs(
    record: &InvestigationRecord,
    references: &[String],
) -> Result<(), InvestigationServiceError> {
    const MAX_REFERENCES: usize = 100;
    if references.len() > MAX_REFERENCES {
        return Err(InvestigationServiceError::Invalid(format!(
            "a hypothesis cannot reference more than {MAX_REFERENCES} evidence entries"
        )));
    }
    let unique: HashSet<&str> = references.iter().map(String::as_str).collect();
    if unique.len() != references.len() {
        return Err(InvestigationServiceError::Invalid(
            "hypothesis evidence references must not contain duplicates".to_string(),
        ));
    }
    let known: HashSet<&str> = record
        .evidence
        .iter()
        .map(|evidence| evidence.id.as_str())
        .collect();
    if let Some(unknown) = references
        .iter()
        .find(|reference| !known.contains(reference.as_str()))
    {
        return Err(InvestigationServiceError::Invalid(format!(
            "evidence '{}' was not found",
            unknown
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use aura::hitl::{
        AgentScope, ApprovalItem, ApprovalOrigin, ApprovalRequest, DecisionId, PROTOCOL_VERSION,
    };
    use aura::investigation::{ActionProposal, ActionStatus, FeedbackRating, InvestigationStatus};
    use aura::session_store::{InMemoryEventBus, InMemoryInvestigationStore};

    use super::*;

    fn service() -> InvestigationService {
        service_with_lease_duration(InvestigationServiceConfig::default().lease_duration)
    }

    fn service_with_lease_duration(lease_duration: Duration) -> InvestigationService {
        let mut config = aura_config::Config::default();
        config.agent.name = "sre".to_string();
        let runtime = InvestigationRuntime {
            configs: Arc::new(vec![config]),
            default_agent: None,
            pending_approvals: PendingApprovals::new(),
            hitl_webhook_hmac: None,
            shutdown_token: CancellationToken::new(),
            stream_shutdown_token: CancellationToken::new(),
            active_requests: Arc::new(ActiveRequestTracker::new()),
        };
        let service_config = InvestigationServiceConfig {
            lease_duration,
            ..InvestigationServiceConfig::default()
        };
        InvestigationService::new(
            Arc::new(InMemoryInvestigationStore::new()),
            Arc::new(InMemoryEventBus::new()),
            Some(runtime),
            service_config,
        )
    }

    fn command(key: &str) -> CreateInvestigationCommand {
        CreateInvestigationCommand {
            alert: NormalizedAlert {
                source: "pagerduty".to_string(),
                external_id: "P123".to_string(),
                title: "Checkout errors".to_string(),
                description: None,
                severity: Some("critical".to_string()),
                occurred_at: None,
                url: None,
                labels: BTreeMap::new(),
                metadata: BTreeMap::new(),
            },
            mode: InvestigationMode::Adaptive,
            agent: None,
            objective: "Find root cause".to_string(),
            team: Some("checkout".to_string()),
            idempotency_key: key.to_string(),
            actor: InvestigationActor::webhook("pagerduty"),
            retry_of: None,
            attempt: 1,
        }
    }

    #[tokio::test]
    async fn create_deduplicates_and_claims_once() {
        let service = service();
        let first = service.create(command("delivery-1")).await.unwrap();
        let duplicate = service.create(command("delivery-1")).await.unwrap();
        assert!(first.created);
        assert!(!duplicate.created);
        assert_eq!(first.record.id, duplicate.record.id);
        assert_eq!(first.record.evidence.len(), 1);

        let claimed = service.claim_next().await.unwrap().unwrap();
        assert_eq!(claimed.status, InvestigationStatus::Running);
        assert!(claimed.lease.is_some());
        assert!(service.claim_next().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn cancel_is_terminal_but_accepts_feedback() {
        let service = service();
        let created = service.create(command("delivery-2")).await.unwrap();
        let cancelled = service
            .cancel(
                &created.record.id,
                "on-call".to_string(),
                Some("false positive".to_string()),
            )
            .await
            .unwrap();
        assert_eq!(cancelled.status, InvestigationStatus::Cancelled);

        let error = service
            .steer(
                &cancelled.id,
                "on-call".to_string(),
                "check another service".to_string(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, InvestigationServiceError::Conflict(_)));

        let with_feedback = service
            .add_feedback(
                &cancelled.id,
                "on-call".to_string(),
                FeedbackRating::Incorrect,
                Some("alert mapping was wrong".to_string()),
            )
            .await
            .unwrap();
        assert_eq!(with_feedback.status, InvestigationStatus::Cancelled);
        assert_eq!(with_feedback.feedback.len(), 1);
    }

    #[tokio::test]
    async fn awaiting_input_steering_requeues_work() {
        let service = service();
        let created = service.create(command("delivery-3")).await.unwrap();
        let claimed = service.claim_next().await.unwrap().unwrap();
        let awaiting = service
            .mutate(
                &claimed.id,
                InvestigationActor::agent("coordinator"),
                |record| {
                    record.status = InvestigationStatus::AwaitingInput;
                    record.lease = None;
                    Ok(Some(InvestigationEventData::AwaitingInput {
                        question: "Which region?".to_string(),
                    }))
                },
            )
            .await
            .unwrap();
        assert_eq!(awaiting.status, InvestigationStatus::AwaitingInput);

        let steered = service
            .steer(
                &created.record.id,
                "on-call".to_string(),
                "Investigate us-east-1".to_string(),
            )
            .await
            .unwrap();
        assert_eq!(steered.status, InvestigationStatus::Queued);
        assert_eq!(steered.steering.len(), 1);
        assert!(service.claim_next().await.unwrap().is_some());
    }

    #[test]
    fn agent_policy_enforces_allowlist_and_hitl() {
        let mut service = service();
        let config = service.runtime.as_ref().unwrap().configs[0].clone();
        service.config.allowed_agents = HashSet::from(["other".to_string()]);
        assert!(matches!(
            service.validate_agent_policy("sre", &config),
            Err(InvestigationServiceError::Invalid(_))
        ));

        service.config.allowed_agents = HashSet::from(["sre".to_string()]);
        let mut config_with_tools = config;
        let mut mcp = aura_config::McpConfig::default();
        mcp.servers.insert(
            "production".to_string(),
            aura_config::McpServerConfig::Stdio {
                cmd: vec!["production-tool".to_string()],
                args: Vec::new(),
                env: std::collections::HashMap::new(),
                description: None,
                scratchpad: std::collections::HashMap::new(),
            },
        );
        config_with_tools.mcp = Some(mcp);
        assert!(matches!(
            service.validate_agent_policy("sre", &config_with_tools),
            Err(InvestigationServiceError::Invalid(_))
        ));
        config_with_tools.hitl = Some(aura_config::HitlConfig {
            require_approval: vec![aura_config::GlobPattern::new("*").unwrap()],
            route: aura_config::DecisionRouteConfig::Webhook {
                url: aura_config::WebhookUrl::new("http://approvals.example.com/aura").unwrap(),
                timeout_secs: 60,
                headers: std::collections::HashMap::new(),
                headers_from_request: std::collections::HashMap::new(),
            },
        });
        let error = service
            .validate_agent_policy("sre", &config_with_tools)
            .unwrap_err();
        assert!(error.to_string().contains("insecure HITL webhook"));
        service.config.require_hitl = false;
        assert!(
            service
                .validate_agent_policy("sre", &config_with_tools)
                .is_err()
        );
        config_with_tools.hitl.as_mut().unwrap().route =
            aura_config::DecisionRouteConfig::Webhook {
                url: aura_config::WebhookUrl::new("https://approvals.example.com/aura").unwrap(),
                timeout_secs: 60,
                headers: std::collections::HashMap::new(),
                headers_from_request: std::collections::HashMap::new(),
            };
        service
            .validate_agent_policy("sre", &config_with_tools)
            .unwrap();
    }

    #[test]
    fn hitl_policy_requires_coverage_of_every_reachable_mcp_tool() {
        let mut config = aura_config::Config::default();
        let mut mcp = aura_config::McpConfig::default();
        mcp.servers.insert(
            "production".to_string(),
            aura_config::McpServerConfig::Stdio {
                cmd: vec!["production-tool".to_string()],
                args: Vec::new(),
                env: std::collections::HashMap::new(),
                description: None,
                scratchpad: std::collections::HashMap::new(),
            },
        );
        config.mcp = Some(mcp);
        config.agent.mcp_filter = Some(vec!["prod_*".to_string()]);
        config.hitl = Some(aura_config::HitlConfig {
            require_approval: vec![aura_config::GlobPattern::new("prod_delete*").unwrap()],
            route: aura_config::DecisionRouteConfig::Conversational { timeout_secs: 30 },
        });
        let tools = vec![
            "prod_delete_service".to_string(),
            "prod_read_logs".to_string(),
            "unreachable_tool".to_string(),
        ];

        let error = validate_investigation_tool_coverage(true, "sre", &config, &tools)
            .unwrap_err()
            .to_string();
        assert!(error.contains("prod_read_logs"));
        assert!(!error.contains("unreachable_tool"));

        config.hitl.as_mut().unwrap().require_approval =
            vec![aura_config::GlobPattern::new("prod_*").unwrap()];
        validate_investigation_tool_coverage(true, "sre", &config, &tools).unwrap();
    }

    #[tokio::test]
    async fn expired_cancel_request_finishes_cancelled() {
        let service = service_with_lease_duration(Duration::from_millis(1));
        let created = service.create(command("cancel-expired")).await.unwrap();
        service.claim_next().await.unwrap().unwrap();
        service
            .cancel(&created.record.id, "on-call".to_string(), None)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;

        service.interrupt_expired().await;

        let record = service.get(&created.record.id).await.unwrap();
        assert_eq!(record.status, InvestigationStatus::Cancelled);
        let events = service.events_after(&record.id, 0, 10).await.unwrap();
        assert!(matches!(
            events.last().map(|event| &event.data),
            Some(InvestigationEventData::Cancelled { .. })
        ));
    }

    #[tokio::test]
    async fn expired_run_closes_actions_and_removes_parked_approval() {
        let service = service_with_lease_duration(Duration::from_millis(1));
        let pending = service.runtime.as_ref().unwrap().pending_approvals.clone();
        let created = service.create(command("approval-expired")).await.unwrap();
        let claimed = service.claim_next().await.unwrap().unwrap();
        let decision_id = DecisionId::generate();
        let request_id = format!("inv_{}_r1", created.record.id.to_string().replace('-', ""));
        let _awaiting = pending
            .register(
                ApprovalRequest {
                    version: PROTOCOL_VERSION,
                    decision_id,
                    request_id,
                    scope: AgentScope::Single {
                        session_id: Some(aura::config::SessionId::new(
                            created.record.id.to_string(),
                        )),
                    },
                    origin: ApprovalOrigin::ConfigGate {
                        matched_pattern: "*".to_string(),
                    },
                    items: vec![ApprovalItem {
                        tool_name: "deploy_service".to_string(),
                        arguments: serde_json::json!({}),
                        tool_call_intent: None,
                    }],
                },
                Duration::from_secs(60),
            )
            .await;
        service
            .mutate(&claimed.id, InvestigationActor::system("test"), |record| {
                record.actions.push(ActionProposal {
                    decision_id: decision_id.to_string(),
                    tool_name: "deploy_service".to_string(),
                    status: ActionStatus::Pending,
                    requested_at: Utc::now(),
                    completed_at: None,
                    outcome: None,
                });
                Ok(None)
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;

        service.interrupt_expired().await;

        let record = service.get(&created.record.id).await.unwrap();
        assert_eq!(record.status, InvestigationStatus::Interrupted);
        assert_eq!(record.actions[0].status, ActionStatus::Cancelled);
        assert!(record.actions[0].completed_at.is_some());
        assert!(pending.get(&decision_id).await.unwrap().is_none());
    }
}
