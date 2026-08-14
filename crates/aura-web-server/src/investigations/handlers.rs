use std::convert::Infallible;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use aura::investigation::{Evidence, InvestigationId, InvestigationListQuery, NormalizedAlert};
use aura_events::investigation::InvestigationActor;
use axum::Json;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Router, middleware};
use futures_util::StreamExt;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use super::service::{
    CreateInvestigationCommand, InvestigationService, InvestigationServiceError, NewHypothesis,
    timeline_topic,
};
use super::types::*;
use crate::types::AppState;

const MAX_LIST_PAGE_SIZE: usize = 100;
const MAX_LIST_OFFSET: usize = 900;
const MAX_ACTOR_CHARS: usize = 256;
const MAX_CANCELLATION_REASON_CHARS: usize = 4_096;

#[derive(Clone)]
struct InvestigationAuth {
    api_key: Option<Arc<str>>,
}

pub fn router(service: &Arc<InvestigationService>) -> Router<Arc<AppState>> {
    let auth = InvestigationAuth {
        api_key: service.api_key().map(Arc::from),
    };
    Router::new()
        .route(
            "/aura/v1/investigations",
            post(create_investigation).get(list_investigations),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}",
            get(get_investigation),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/events",
            get(stream_investigation_events),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/timeline",
            get(get_investigation_timeline),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/report",
            get(get_investigation_report),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/cancel",
            post(cancel_investigation),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/steer",
            post(steer_investigation),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/retry",
            post(retry_investigation),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/evidence",
            post(add_evidence),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/hypotheses",
            post(add_hypothesis),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/hypotheses/{hypothesis_id}",
            patch(update_hypothesis),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/feedback",
            post(add_feedback),
        )
        .route(
            "/aura/v1/investigations/{investigation_id}/approvals/{decision_id}",
            get(get_investigation_approval).post(resolve_investigation_approval),
        )
        .route(
            "/aura/v1/webhooks/investigations/{source}",
            post(intake_webhook),
        )
        .layer(middleware::from_fn_with_state(auth, authorize))
}

async fn authorize(
    State(auth): State<InvestigationAuth>,
    request: Request,
    next: Next,
) -> Response {
    let Some(expected) = auth.api_key else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "investigation API authentication is not configured",
            "configuration_error",
        );
    };
    if has_valid_api_key(request.headers(), &expected) {
        next.run(request).await
    } else {
        error_response(
            StatusCode::UNAUTHORIZED,
            "valid investigation API credentials are required",
            "authentication_error",
        )
    }
}

pub(crate) fn has_valid_api_key(headers: &HeaderMap, expected: &str) -> bool {
    let api_key = headers
        .get("x-aura-api-key")
        .and_then(|value| value.to_str().ok());
    let bearer = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, credential)| credential);
    [api_key, bearer].into_iter().flatten().any(|provided| {
        provided.len() == expected.len()
            && bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
    })
}

async fn create_investigation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(mut request): Json<CreateInvestigationRequest>,
) -> Response {
    if let Err(error) = normalize_create(&mut request) {
        return service_error(error);
    }
    let fallback = alert_idempotency_key(&request.alert.source, &request.alert.external_id);
    let idempotency_key = match idempotency_key(&headers, &fallback) {
        Ok(key) => key,
        Err(error) => return service_error(error),
    };
    let actor = match actor_header(&headers) {
        Ok(actor) => actor,
        Err(error) => return service_error(error),
    };
    let command = CreateInvestigationCommand {
        alert: request.alert,
        mode: request.mode,
        agent: request.agent,
        objective: request.objective,
        team: request.team,
        idempotency_key,
        actor: InvestigationActor::user(actor),
        retry_of: None,
        attempt: 1,
    };
    create_response(service(&state).create(command).await)
}

async fn intake_webhook(
    State(state): State<Arc<AppState>>,
    Path(source): Path<String>,
    headers: HeaderMap,
    Json(request): Json<InvestigationWebhookRequest>,
) -> Response {
    let source = source.trim().to_string();
    let alert = NormalizedAlert {
        source: source.clone(),
        external_id: request.external_id,
        title: request.title,
        description: request.description,
        severity: request.severity,
        occurred_at: request.occurred_at,
        url: request.url,
        labels: request.labels,
        metadata: request.metadata,
    };
    let mut create = CreateInvestigationRequest {
        agent: request.agent,
        mode: request.mode,
        objective: request.objective,
        team: request.team,
        alert: alert.clone(),
    };
    if let Err(error) = normalize_create(&mut create) {
        return service_error(error);
    }
    let alert = create.alert.clone();
    let fallback = alert_idempotency_key(&alert.source, &alert.external_id);
    let idempotency_key = match idempotency_key(&headers, &fallback) {
        Ok(key) => key,
        Err(error) => return service_error(error),
    };
    create_response(
        service(&state)
            .create(CreateInvestigationCommand {
                alert,
                mode: create.mode,
                agent: create.agent,
                objective: create.objective,
                team: create.team,
                idempotency_key,
                actor: InvestigationActor::webhook(source),
                retry_of: None,
                attempt: 1,
            })
            .await,
    )
}

fn create_response(
    result: Result<aura::investigation::InvestigationCreateResult, InvestigationServiceError>,
) -> Response {
    match result {
        Ok(result) => {
            let links = InvestigationLinks::new(result.record.id);
            (
                StatusCode::ACCEPTED,
                Json(CreateInvestigationResponse {
                    created: result.created,
                    investigation: external_record(result.record),
                    links,
                }),
            )
                .into_response()
        }
        Err(error) => service_error(error),
    }
}

async fn get_investigation(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    match service(&state).get(&id).await {
        Ok(record) => Json(external_record(record)).into_response(),
        Err(error) => service_error(error),
    }
}

async fn list_investigations(
    State(state): State<Arc<AppState>>,
    Query(mut params): Query<InvestigationListParams>,
) -> Response {
    if params.limit == 0 || params.limit > MAX_LIST_PAGE_SIZE {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!("limit must be between 1 and {MAX_LIST_PAGE_SIZE}"),
            "invalid_request_error",
        );
    }
    if params.offset > MAX_LIST_OFFSET {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!("offset cannot exceed {MAX_LIST_OFFSET}"),
            "invalid_request_error",
        );
    }
    params.source = trim_optional(params.source);
    params.agent = trim_optional(params.agent);
    params.team = trim_optional(params.team);
    for (field, value, max) in [
        ("source", params.source.as_deref(), 128),
        ("agent", params.agent.as_deref(), 256),
        ("team", params.team.as_deref(), 256),
    ] {
        if let Some(value) = value
            && let Err(error) = validate_text(field, value, 1, max)
        {
            return service_error(error);
        }
    }
    let query = InvestigationListQuery {
        status: params.status,
        source: params.source,
        agent_id: params.agent,
        team: params.team,
        offset: params.offset,
        limit: params.limit + 1,
        oldest_first: false,
    };
    match service(&state).list(&query).await {
        Ok(mut records) => {
            let has_more = records.len() > params.limit;
            records.truncate(params.limit);
            let next_offset = has_more.then_some(params.offset.saturating_add(records.len()));
            Json(InvestigationListResponse {
                data: records
                    .into_iter()
                    .map(InvestigationSummary::from)
                    .collect(),
                next_offset,
            })
            .into_response()
        }
        Err(error) => service_error(error),
    }
}

async fn cancel_investigation(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(mut request): Json<CancelInvestigationRequest>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    let actor = match normalize_actor(request.actor.take()) {
        Ok(actor) => actor,
        Err(error) => return service_error(error),
    };
    let reason = match normalize_optional_text(
        "reason",
        request.reason.take(),
        MAX_CANCELLATION_REASON_CHARS,
    ) {
        Ok(reason) => reason,
        Err(error) => return service_error(error),
    };
    match service(&state).cancel(&id, actor, reason).await {
        Ok(record) => (StatusCode::ACCEPTED, Json(external_record(record))).into_response(),
        Err(error) => service_error(error),
    }
}

async fn steer_investigation(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(mut request): Json<SteerInvestigationRequest>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    request.instruction = request.instruction.trim().to_string();
    if request.instruction.is_empty() || request.instruction.chars().count() > 8_192 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "instruction must contain between 1 and 8192 characters",
            "invalid_request_error",
        );
    }
    let actor = match normalize_actor(request.actor.take()) {
        Ok(actor) => actor,
        Err(error) => return service_error(error),
    };
    match service(&state).steer(&id, actor, request.instruction).await {
        Ok(record) => (StatusCode::ACCEPTED, Json(external_record(record))).into_response(),
        Err(error) => service_error(error),
    }
}

async fn retry_investigation(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(mut request): Json<RetryInvestigationRequest>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    request.agent = trim_optional(request.agent);
    request.objective = trim_optional(request.objective);
    if let Some(agent) = &request.agent
        && let Err(error) = validate_text("agent", agent, 1, 256)
    {
        return service_error(error);
    }
    if let Some(objective) = &request.objective
        && let Err(error) = validate_text("objective", objective, 1, 8_192)
    {
        return service_error(error);
    }
    let actor = match normalize_actor(request.actor.take()) {
        Ok(actor) => actor,
        Err(error) => return service_error(error),
    };
    let fallback = format!("retry:{id}:{}", uuid::Uuid::new_v4());
    let idempotency_key = match idempotency_key(&headers, &fallback) {
        Ok(key) => key,
        Err(error) => return service_error(error),
    };
    create_response(
        service(&state)
            .retry(
                &id,
                request.agent,
                request.mode,
                request.objective,
                actor,
                idempotency_key,
            )
            .await,
    )
}

async fn add_evidence(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(mut request): Json<AddEvidenceRequest>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    if request.kind != aura::investigation::EvidenceKind::UserProvided {
        return error_response(
            StatusCode::BAD_REQUEST,
            "API-submitted evidence must use kind 'user_provided'",
            "invalid_request_error",
        );
    }
    request.title = request.title.trim().to_string();
    request.summary = request.summary.trim().to_string();
    request.source = trim_optional(request.source);
    request.source_url = trim_optional(request.source_url);
    if request.title.is_empty()
        || request.title.chars().count() > 512
        || request.summary.is_empty()
        || request.summary.chars().count() > 16_384
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            "evidence title and summary are required and exceed their size limits",
            "invalid_request_error",
        );
    }
    let actor = match normalize_actor(request.actor.take()) {
        Ok(actor) => actor,
        Err(error) => return service_error(error),
    };
    if request
        .source
        .as_ref()
        .is_some_and(|source| validate_text("evidence.source", source, 1, 256).is_err())
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            "evidence.source must contain between 1 and 256 characters",
            "invalid_request_error",
        );
    }
    if let Some(source_url) = &request.source_url
        && let Err(error) = validate_http_url("evidence.source_url", source_url)
    {
        return service_error(error);
    }
    let mut evidence = Evidence::new(request.kind, request.title, request.summary);
    evidence.source = request.source;
    evidence.source_url = request.source_url;
    evidence.observed_at = request.observed_at;
    match service(&state).add_evidence(&id, actor, evidence).await {
        Ok(record) => (StatusCode::CREATED, Json(external_record(record))).into_response(),
        Err(error) => service_error(error),
    }
}

async fn add_hypothesis(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(mut request): Json<AddHypothesisRequest>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    request.title = request.title.trim().to_string();
    request.statement = request.statement.trim().to_string();
    request.supporting_evidence = normalize_reference_list(request.supporting_evidence);
    request.contradicting_evidence = normalize_reference_list(request.contradicting_evidence);
    if request.title.is_empty()
        || request.title.chars().count() > 512
        || request.statement.is_empty()
        || request.statement.chars().count() > 16_384
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            "hypothesis title and statement are required and exceed their size limits",
            "invalid_request_error",
        );
    }
    let actor = match normalize_actor(request.actor.take()) {
        Ok(actor) => actor,
        Err(error) => return service_error(error),
    };
    match service(&state)
        .add_hypothesis(
            &id,
            actor,
            NewHypothesis {
                title: request.title,
                statement: request.statement,
                confidence: request.confidence,
                supporting_evidence: request.supporting_evidence,
                contradicting_evidence: request.contradicting_evidence,
            },
        )
        .await
    {
        Ok(record) => (StatusCode::CREATED, Json(external_record(record))).into_response(),
        Err(error) => service_error(error),
    }
}

async fn update_hypothesis(
    State(state): State<Arc<AppState>>,
    Path((id, hypothesis_id)): Path<(String, String)>,
    Json(mut request): Json<UpdateHypothesisRequest>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    let actor = match normalize_actor(request.actor.take()) {
        Ok(actor) => actor,
        Err(error) => return service_error(error),
    };
    request.supporting_evidence = request.supporting_evidence.map(normalize_reference_list);
    request.contradicting_evidence = request.contradicting_evidence.map(normalize_reference_list);
    match service(&state)
        .update_hypothesis(
            &id,
            hypothesis_id,
            actor,
            request.status,
            request.confidence,
            request.supporting_evidence,
            request.contradicting_evidence,
        )
        .await
    {
        Ok(record) => Json(external_record(record)).into_response(),
        Err(error) => service_error(error),
    }
}

async fn add_feedback(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(mut request): Json<InvestigationFeedbackRequest>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    request.notes = match normalize_optional_text("feedback notes", request.notes, 16_384) {
        Ok(notes) => notes,
        Err(error) => return service_error(error),
    };
    let actor = match normalize_actor(request.actor.take()) {
        Ok(actor) => actor,
        Err(error) => return service_error(error),
    };
    match service(&state)
        .add_feedback(&id, actor, request.rating, request.notes)
        .await
    {
        Ok(record) => (StatusCode::CREATED, Json(external_record(record))).into_response(),
        Err(error) => service_error(error),
    }
}

#[derive(Debug, Deserialize, Default)]
struct EventQuery {
    after: Option<u64>,
}

async fn stream_investigation_events(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<EventQuery>,
    headers: HeaderMap,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    let service = Arc::clone(service(&state));
    let initial = match service.get(&id).await {
        Ok(record) => record,
        Err(error) => return service_error(error),
    };
    let mut cursor = query
        .after
        .or_else(|| {
            headers
                .get("last-event-id")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse().ok())
        })
        .unwrap_or(0);
    let mut subscription = service.bus.subscribe(&timeline_topic(&id)).await.ok();
    let stream = async_stream::stream! {
        let mut terminal = initial.status.is_terminal();
        loop {
            match service.events_after(&id, cursor, 500).await {
                Ok(events) => {
                    for timeline_event in events {
                        cursor = timeline_event.sequence;
                        let data = match serde_json::to_string(&timeline_event) {
                            Ok(data) => data,
                            Err(error) => {
                                tracing::error!(%error, "failed to serialize investigation event");
                                continue;
                            }
                        };
                        yield Ok::<Event, Infallible>(
                            Event::default()
                                .id(timeline_event.sequence.to_string())
                                .event(timeline_event.event_name())
                                .data(data)
                        );
                    }
                }
                Err(error) => {
                    tracing::error!(%error, investigation_id = %id, "timeline replay failed; closing stream");
                    break;
                }
            }
            match service.get(&id).await {
                Ok(record) => {
                    terminal = record.status.is_terminal();
                    if terminal && cursor >= record.last_event_sequence {
                        break;
                    }
                }
                Err(_) => break,
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {},
                message = async {
                    match subscription.as_mut() {
                        Some(subscription) => subscription.next().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if message.is_none() {
                        subscription = service.bus.subscribe(&timeline_topic(&id)).await.ok();
                    }
                }
            }
        }
        let _ = terminal;
    };
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("investigation heartbeat"),
        )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct TimelineQuery {
    #[serde(default)]
    after: u64,
    #[serde(default = "default_timeline_limit")]
    limit: usize,
}

fn default_timeline_limit() -> usize {
    500
}

async fn get_investigation_timeline(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<TimelineQuery>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    if query.limit == 0 || query.limit > 1000 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 1000",
            "invalid_request_error",
        );
    }
    match service(&state)
        .events_after(&id, query.after, query.limit)
        .await
    {
        Ok(events) => Json(serde_json::json!({ "data": events })).into_response(),
        Err(error) => service_error(error),
    }
}

async fn get_investigation_report(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    match service(&state).get(&id).await {
        Ok(record) => match record.reports.last() {
            Some(report) => Json(report).into_response(),
            None => error_response(
                StatusCode::NOT_FOUND,
                "the investigation does not have a completed report",
                "not_found",
            ),
        },
        Err(error) => service_error(error),
    }
}

async fn get_investigation_approval(
    State(state): State<Arc<AppState>>,
    Path((investigation_id, decision_id)): Path<(String, String)>,
) -> Response {
    let investigation_id = match parse_id(&investigation_id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    let decision_id = match aura::hitl::DecisionId::parse(&decision_id) {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid approval decision id",
                "invalid_request_error",
            );
        }
    };
    match pending_investigation_approval(&state, &investigation_id, &decision_id).await {
        Ok(approval) => {
            Json(aura::session_store::ParkedApprovalRecord::from(&approval)).into_response()
        }
        Err(response) => response,
    }
}

async fn resolve_investigation_approval(
    State(state): State<Arc<AppState>>,
    Path((investigation_id, decision_id)): Path<(String, String)>,
    Json(body): Json<aura::hitl::ApprovalDecisionWire>,
) -> Response {
    let investigation_id = match parse_id(&investigation_id) {
        Ok(id) => id,
        Err(error) => return service_error(error),
    };
    let decision_id = match aura::hitl::DecisionId::parse(&decision_id) {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid approval decision id",
                "invalid_request_error",
            );
        }
    };
    let body = match validate_investigation_approval_decision(body) {
        Ok(body) => body,
        Err(error) => return service_error(error),
    };
    let body = match crate::handlers::validate_approval_decision(body) {
        Ok(body) => body,
        Err(message) => {
            return error_response(StatusCode::BAD_REQUEST, message, "invalid_request_error");
        }
    };
    if let Err(response) =
        pending_investigation_approval(&state, &investigation_id, &decision_id).await
    {
        return response;
    }
    match state
        .pending_approvals
        .resolve(&decision_id, aura::hitl::ApprovalDecision::from(body))
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(aura::hitl::ResolveError::NotFound) => error_response(
            StatusCode::NOT_FOUND,
            "pending investigation approval was not found",
            "not_found",
        ),
        Err(aura::hitl::ResolveError::Store(error)) => {
            tracing::error!(%error, %decision_id, "failed to resolve investigation approval");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "investigation approval resolution failed",
                "internal_error",
            )
        }
        Err(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "investigation approval resolution failed",
            "internal_error",
        ),
    }
}

fn validate_investigation_approval_decision(
    mut decision: aura::hitl::ApprovalDecisionWire,
) -> Result<aura::hitl::ApprovalDecisionWire, InvestigationServiceError> {
    decision.reason = normalize_optional_text(
        "approval reason",
        decision.reason,
        MAX_CANCELLATION_REASON_CHARS,
    )?;
    Ok(decision)
}

async fn pending_investigation_approval(
    state: &AppState,
    investigation_id: &InvestigationId,
    decision_id: &aura::hitl::DecisionId,
) -> Result<aura::hitl::ParkedApproval, Response> {
    let investigation = service(state)
        .get(investigation_id)
        .await
        .map_err(service_error)?;
    let decision_id_string = decision_id.to_string();
    let pending_action = investigation.actions.iter().any(|action| {
        action.decision_id == decision_id_string
            && action.status == aura::investigation::ActionStatus::Pending
    });
    let active = investigation.status == aura::investigation::InvestigationStatus::Running
        && !investigation.cancel_requested
        && investigation
            .lease
            .as_ref()
            .is_some_and(|lease| lease.expires_at > chrono::Utc::now());
    if !active || !pending_action {
        return Err(error_response(
            StatusCode::NOT_FOUND,
            "pending investigation approval was not found",
            "not_found",
        ));
    }
    let approval = state
        .pending_approvals
        .get(decision_id)
        .await
        .map_err(|error| {
            tracing::error!(%error, %decision_id, "failed to read investigation approval");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "investigation approval lookup failed",
                "internal_error",
            )
        })?
        .ok_or_else(|| {
            error_response(
                StatusCode::NOT_FOUND,
                "pending investigation approval was not found",
                "not_found",
            )
        })?;
    if !is_investigation_approval_request(&approval.request, investigation_id) {
        return Err(error_response(
            StatusCode::NOT_FOUND,
            "pending investigation approval was not found",
            "not_found",
        ));
    }
    Ok(approval)
}

pub(crate) fn is_investigation_approval_request(
    request: &aura::hitl::ApprovalRequest,
    investigation_id: &InvestigationId,
) -> bool {
    let session_id = match &request.scope {
        aura::hitl::AgentScope::Single { session_id }
        | aura::hitl::AgentScope::Worker { session_id, .. } => {
            session_id.as_ref().map(|session_id| session_id.as_str())
        }
        aura::hitl::AgentScope::Coordinator { .. } => None,
    };
    let investigation_id = investigation_id.to_string();
    let request_prefix = format!("inv_{}_r", investigation_id.replace('-', ""));
    session_id == Some(investigation_id.as_str()) && request.request_id.starts_with(&request_prefix)
}

fn external_record(
    mut record: aura::investigation::InvestigationRecord,
) -> aura::investigation::InvestigationRecord {
    if let Some(lease) = record.lease.as_mut() {
        lease.owner.clear();
        lease.token.clear();
    }
    record
}

fn service(state: &AppState) -> &Arc<InvestigationService> {
    state
        .investigations
        .as_ref()
        .expect("investigation routes require enabled service")
}

fn parse_id(value: &str) -> Result<InvestigationId, InvestigationServiceError> {
    InvestigationId::from_str(value).map_err(|_| {
        InvestigationServiceError::Invalid(format!("invalid investigation id '{value}'"))
    })
}

fn idempotency_key(
    headers: &HeaderMap,
    fallback: &str,
) -> Result<String, InvestigationServiceError> {
    let value = headers
        .get("idempotency-key")
        .map(|value| {
            value.to_str().map_err(|_| {
                InvestigationServiceError::Invalid(
                    "Idempotency-Key must be valid UTF-8".to_string(),
                )
            })
        })
        .transpose()?
        .unwrap_or(fallback)
        .trim();
    if value.is_empty() || value.chars().count() > 256 {
        return Err(InvestigationServiceError::Invalid(
            "Idempotency-Key must contain between 1 and 256 characters".to_string(),
        ));
    }
    Ok(value.to_string())
}

fn alert_idempotency_key(source: &str, external_id: &str) -> String {
    let identity = serde_json::to_vec(&(source, external_id)).expect("alert identity serializes");
    format!("alert:{}", aura::investigation::idempotency_hash(identity))
}

fn actor_header(headers: &HeaderMap) -> Result<String, InvestigationServiceError> {
    let actor = headers
        .get("x-aura-actor")
        .map(|value| {
            value.to_str().map(str::to_string).map_err(|_| {
                InvestigationServiceError::Invalid("X-Aura-Actor must be valid UTF-8".to_string())
            })
        })
        .transpose()?;
    normalize_actor(actor)
}

fn normalize_create(
    request: &mut CreateInvestigationRequest,
) -> Result<(), InvestigationServiceError> {
    request.agent = trim_optional(request.agent.take());
    request.objective = request.objective.trim().to_string();
    request.team = trim_optional(request.team.take());
    request.alert.source = request.alert.source.trim().to_string();
    request.alert.external_id = request.alert.external_id.trim().to_string();
    request.alert.title = request.alert.title.trim().to_string();
    request.alert.description = trim_optional(request.alert.description.take());
    request.alert.severity = trim_optional(request.alert.severity.take());
    request.alert.url = trim_optional(request.alert.url.take());

    let labels = std::mem::take(&mut request.alert.labels);
    for (key, value) in labels {
        let key = key.trim().to_string();
        let value = value.trim().to_string();
        if request.alert.labels.insert(key.clone(), value).is_some() {
            return Err(InvestigationServiceError::Invalid(format!(
                "alert label key '{key}' is duplicated after trimming"
            )));
        }
    }

    validate_text("alert.source", &request.alert.source, 1, 128)?;
    validate_text("alert.external_id", &request.alert.external_id, 1, 512)?;
    validate_text("alert.title", &request.alert.title, 1, 1_024)?;
    validate_text("objective", &request.objective, 1, 8_192)?;
    if let Some(agent) = &request.agent {
        validate_text("agent", agent, 1, 256)?;
    }
    if let Some(team) = &request.team {
        validate_text("team", team, 1, 256)?;
    }
    if let Some(severity) = &request.alert.severity {
        validate_text("alert.severity", severity, 1, 128)?;
    }
    if let Some(url) = &request.alert.url {
        validate_http_url("alert.url", url)?;
    }
    if request
        .alert
        .description
        .as_ref()
        .is_some_and(|value| value.chars().count() > 32_768)
    {
        return Err(InvestigationServiceError::Invalid(
            "alert.description cannot exceed 32768 characters".to_string(),
        ));
    }
    if request.alert.labels.len() > 64 {
        return Err(InvestigationServiceError::Invalid(
            "alert.labels cannot contain more than 64 entries".to_string(),
        ));
    }
    for (key, value) in &request.alert.labels {
        validate_text("alert label key", key, 1, 256)?;
        validate_text("alert label value", value, 0, 1_024)?;
    }
    let metadata_size = serde_json::to_vec(&request.alert.metadata)
        .map_err(|error| InvestigationServiceError::Invalid(error.to_string()))?
        .len();
    if metadata_size > 65_536 {
        return Err(InvestigationServiceError::Invalid(
            "alert.metadata cannot exceed 65536 encoded bytes".to_string(),
        ));
    }
    Ok(())
}

fn normalize_actor(actor: Option<String>) -> Result<String, InvestigationServiceError> {
    let actor = actor.unwrap_or_else(|| "api".to_string());
    let actor = actor.trim();
    let actor = if actor.is_empty() { "api" } else { actor };
    validate_text("actor", actor, 1, MAX_ACTOR_CHARS)?;
    Ok(actor.to_string())
}

fn normalize_optional_text(
    field: &str,
    value: Option<String>,
    max: usize,
) -> Result<Option<String>, InvestigationServiceError> {
    let value = trim_optional(value);
    if let Some(value) = &value {
        validate_text(field, value, 1, max)?;
    }
    Ok(value)
}

fn trim_optional(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn normalize_reference_list(references: Vec<String>) -> Vec<String> {
    references
        .into_iter()
        .map(|reference| reference.trim().to_string())
        .collect()
}

fn validate_http_url(field: &str, value: &str) -> Result<(), InvestigationServiceError> {
    if value.chars().count() > 4_096
        || !(value.starts_with("https://") || value.starts_with("http://"))
        || value
            .parse::<axum::http::Uri>()
            .ok()
            .is_none_or(|url| url.authority().is_none())
    {
        return Err(InvestigationServiceError::Invalid(format!(
            "{field} must be a valid HTTP URL of at most 4096 characters"
        )));
    }
    Ok(())
}

fn validate_text(
    field: &str,
    value: &str,
    min: usize,
    max: usize,
) -> Result<(), InvestigationServiceError> {
    let len = value.trim().chars().count();
    if len < min || len > max {
        return Err(InvestigationServiceError::Invalid(format!(
            "{field} must contain between {min} and {max} characters"
        )));
    }
    Ok(())
}

fn service_error(error: InvestigationServiceError) -> Response {
    match error {
        InvestigationServiceError::NotFound(_) => {
            error_response(StatusCode::NOT_FOUND, error.to_string(), "not_found")
        }
        InvestigationServiceError::Invalid(_) => error_response(
            StatusCode::BAD_REQUEST,
            error.to_string(),
            "invalid_request_error",
        ),
        InvestigationServiceError::Conflict(_)
        | InvestigationServiceError::LostLease
        | InvestigationServiceError::ExecutionCancelled
        | InvestigationServiceError::Superseded => {
            error_response(StatusCode::CONFLICT, error.to_string(), "conflict")
        }
        InvestigationServiceError::Store(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "investigation storage operation failed",
            "internal_error",
        ),
    }
}

fn error_response(
    status: StatusCode,
    message: impl Into<String>,
    error_type: impl Into<String>,
) -> Response {
    (
        status,
        Json(InvestigationErrorResponse {
            error: InvestigationErrorDetail {
                message: message.into(),
                error_type: error_type.into(),
            },
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use aura::hitl::{
        AgentScope, ApprovalItem, ApprovalOrigin, ApprovalRequest, DecisionId, PROTOCOL_VERSION,
        PendingApprovals,
    };
    use aura::session_store::{InMemoryEventBus, InMemoryInvestigationStore};
    use aura_events::investigation::InvestigationEventData;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;
    use crate::investigations::{InvestigationRuntime, InvestigationServiceConfig};
    use crate::session_store::InMemorySessionStore;
    use crate::streaming::ToolResultMode;
    use crate::types::ActiveRequestTracker;

    fn test_app(api_key: Option<&str>) -> Router {
        test_app_with_pending(api_key).0
    }

    fn test_app_with_pending(
        api_key: Option<&str>,
    ) -> (Router, PendingApprovals, Arc<InvestigationService>) {
        let mut config = aura_config::Config::default();
        config.agent.name = "sre".to_string();
        let configs = Arc::new(vec![config]);
        let active_requests = Arc::new(ActiveRequestTracker::new());
        let pending_approvals = PendingApprovals::new();
        let runtime = InvestigationRuntime {
            configs: configs.clone(),
            default_agent: None,
            pending_approvals: pending_approvals.clone(),
            hitl_webhook_hmac: None,
            shutdown_token: tokio_util::sync::CancellationToken::new(),
            stream_shutdown_token: tokio_util::sync::CancellationToken::new(),
            active_requests: active_requests.clone(),
        };
        let investigations = Arc::new(InvestigationService::new(
            Arc::new(InMemoryInvestigationStore::new()),
            Arc::new(InMemoryEventBus::new()),
            Some(runtime),
            InvestigationServiceConfig {
                api_key: api_key.map(str::to_string),
                ..InvestigationServiceConfig::default()
            },
        ));
        let state = Arc::new(AppState {
            configs,
            tool_result_mode: ToolResultMode::None,
            tool_result_max_length: 0,
            streaming_buffer_size: 32,
            aura_custom_events: false,
            aura_emit_reasoning: false,
            debug_provider_errors: false,
            streaming_timeout_secs: 0,
            first_chunk_timeout_secs: 0,
            stream_inactivity_timeout_secs: 0,
            shutdown_token: tokio_util::sync::CancellationToken::new(),
            stream_shutdown_token: tokio_util::sync::CancellationToken::new(),
            active_requests,
            default_agent: None,
            additional_tools: Arc::new(Vec::new),
            pending_approvals: pending_approvals.clone(),
            hitl_webhook_hmac: None,
            session_store: Arc::new(InMemorySessionStore::new()),
            investigations: Some(investigations.clone()),
        });
        (
            router(&investigations).with_state(state),
            pending_approvals,
            investigations,
        )
    }

    fn create_body() -> String {
        serde_json::json!({
            "mode": "adaptive",
            "objective": "Find root cause",
            "alert": {
                "source": "pagerduty",
                "external_id": "P123",
                "title": "Checkout errors",
                "labels": BTreeMap::<String, String>::new()
            }
        })
        .to_string()
    }

    #[test]
    fn either_api_key_header_can_authorize() {
        let mut headers = HeaderMap::new();
        headers.insert("x-aura-api-key", "wrong".parse().unwrap());
        headers.insert("authorization", "bearer secret".parse().unwrap());
        assert!(has_valid_api_key(&headers, "secret"));
    }

    #[test]
    fn alert_idempotency_fallback_is_bounded_and_unambiguous() {
        let long = alert_idempotency_key(&"s".repeat(128), &"e".repeat(512));
        assert!(long.len() <= 256);
        assert_ne!(
            alert_idempotency_key("a:b", "c"),
            alert_idempotency_key("a", "b:c")
        );
    }

    #[tokio::test]
    async fn api_key_protects_every_route() {
        let app = test_app(Some("secret"));
        let investigation_id = InvestigationId::generate();
        let decision_id = DecisionId::generate();
        let routes = [
            ("POST", "/aura/v1/investigations".to_string()),
            ("GET", "/aura/v1/investigations".to_string()),
            ("GET", format!("/aura/v1/investigations/{investigation_id}")),
            (
                "GET",
                format!("/aura/v1/investigations/{investigation_id}/events"),
            ),
            (
                "GET",
                format!("/aura/v1/investigations/{investigation_id}/timeline"),
            ),
            (
                "GET",
                format!("/aura/v1/investigations/{investigation_id}/report"),
            ),
            (
                "POST",
                format!("/aura/v1/investigations/{investigation_id}/cancel"),
            ),
            (
                "POST",
                format!("/aura/v1/investigations/{investigation_id}/steer"),
            ),
            (
                "POST",
                format!("/aura/v1/investigations/{investigation_id}/retry"),
            ),
            (
                "POST",
                format!("/aura/v1/investigations/{investigation_id}/evidence"),
            ),
            (
                "POST",
                format!("/aura/v1/investigations/{investigation_id}/hypotheses"),
            ),
            (
                "PATCH",
                format!("/aura/v1/investigations/{investigation_id}/hypotheses/hypothesis"),
            ),
            (
                "POST",
                format!("/aura/v1/investigations/{investigation_id}/feedback"),
            ),
            (
                "GET",
                format!("/aura/v1/investigations/{investigation_id}/approvals/{decision_id}"),
            ),
            (
                "POST",
                format!("/aura/v1/investigations/{investigation_id}/approvals/{decision_id}"),
            ),
            (
                "POST",
                "/aura/v1/webhooks/investigations/pagerduty".to_string(),
            ),
        ];
        for (method, path) in routes {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(&path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
        }
    }

    #[tokio::test]
    async fn create_is_idempotent_and_timeline_replays_to_terminal() {
        let app = test_app(Some("secret"));
        let create = || {
            Request::post("/aura/v1/investigations")
                .header("content-type", "application/json")
                .header("authorization", "Bearer secret")
                .header("idempotency-key", "delivery-1")
                .body(Body::from(create_body()))
                .unwrap()
        };
        let response = app.clone().oneshot(create()).await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(created["created"], true);
        let id = created["investigation"]["id"].as_str().unwrap();

        let duplicate = app.clone().oneshot(create()).await.unwrap();
        let body = to_bytes(duplicate.into_body(), usize::MAX).await.unwrap();
        let duplicate: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(duplicate["created"], false);
        assert_eq!(duplicate["investigation"]["id"], id);

        let cancel = app
            .clone()
            .oneshot(
                Request::post(format!("/aura/v1/investigations/{id}/cancel"))
                    .header("content-type", "application/json")
                    .header("x-aura-api-key", "secret")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cancel.status(), StatusCode::ACCEPTED);

        let events = app
            .oneshot(
                Request::get(format!("/aura/v1/investigations/{id}/events"))
                    .header("x-aura-api-key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(events.status(), StatusCode::OK);
        let body = to_bytes(events.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("event: aura.investigation.created"));
        assert!(body.contains("event: aura.investigation.cancelled"));
        assert!(body.contains("id: 1"));
        assert!(body.contains("id: 2"));
    }

    #[tokio::test]
    async fn list_is_compact_paginated_and_bounded() {
        let app = test_app(Some("secret"));
        for delivery in 0..2 {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/aura/v1/investigations")
                        .header("content-type", "application/json")
                        .header("x-aura-api-key", "secret")
                        .header("idempotency-key", format!("list-{delivery}"))
                        .body(Body::from(create_body()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED);
        }

        let response = app
            .clone()
            .oneshot(
                Request::get("/aura/v1/investigations?limit=1")
                    .header("x-aura-api-key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(list["data"].as_array().unwrap().len(), 1);
        assert_eq!(list["next_offset"], 1);
        assert!(list["data"][0].get("alert_title").is_some());
        assert!(list["data"][0].get("evidence_count").is_some());
        assert!(list["data"][0].get("objective").is_none());
        assert!(list["data"][0].get("external_alert_id").is_none());
        assert!(list["data"][0].get("evidence").is_none());
        assert!(list["data"][0].get("reports").is_none());

        for query in ["limit=101", "offset=10001"] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("/aura/v1/investigations?{query}"))
                        .header("x-aura-api-key", "secret")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn trims_strings_before_persistence_and_bounds_actors_and_reasons() {
        let app = test_app(Some("secret"));
        let body = serde_json::json!({
            "objective": "  Find root cause  ",
            "team": "  checkout  ",
            "alert": {
                "source": "  pagerduty  ",
                "external_id": "  P123  ",
                "title": "  Checkout errors  ",
                "severity": "  critical  ",
                "labels": {"  service  ": "  checkout  "}
            }
        });
        let response = app
            .clone()
            .oneshot(
                Request::post("/aura/v1/investigations")
                    .header("content-type", "application/json")
                    .header("x-aura-api-key", "secret")
                    .header("x-aura-actor", "  on-call  ")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let id = created["investigation"]["id"].as_str().unwrap();
        assert_eq!(created["investigation"]["objective"], "Find root cause");
        assert_eq!(created["investigation"]["team"], "checkout");
        assert_eq!(created["investigation"]["alert"]["source"], "pagerduty");
        assert_eq!(
            created["investigation"]["alert"]["labels"]["service"],
            "checkout"
        );

        let cancelled = app
            .clone()
            .oneshot(
                Request::post(format!("/aura/v1/investigations/{id}/cancel"))
                    .header("content-type", "application/json")
                    .header("x-aura-api-key", "secret")
                    .body(Body::from(
                        r#"{"actor":"  on-call  ","reason":"  duplicate  "}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cancelled.status(), StatusCode::ACCEPTED);
        let timeline = app
            .clone()
            .oneshot(
                Request::get(format!("/aura/v1/investigations/{id}/timeline"))
                    .header("x-aura-api-key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(timeline.into_body(), usize::MAX).await.unwrap();
        let timeline: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(timeline["data"][0]["actor"]["id"], "on-call");
        assert_eq!(timeline["data"][1]["actor"]["id"], "on-call");
        assert_eq!(timeline["data"][1]["reason"], "duplicate");

        let oversized = app
            .oneshot(
                Request::post(format!("/aura/v1/investigations/{id}/feedback"))
                    .header("content-type", "application/json")
                    .header("x-aura-api-key", "secret")
                    .body(Body::from(
                        serde_json::json!({
                            "rating": "incorrect",
                            "actor": "x".repeat(MAX_ACTOR_CHARS + 1)
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized.status(), StatusCode::BAD_REQUEST);

        let app = test_app(Some("secret"));
        let response = app
            .clone()
            .oneshot(
                Request::post("/aura/v1/investigations")
                    .header("content-type", "application/json")
                    .header("x-aura-api-key", "secret")
                    .header("idempotency-key", "reason-bound")
                    .body(Body::from(create_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let id = created["investigation"]["id"].as_str().unwrap();
        let oversized_reason = app
            .oneshot(
                Request::post(format!("/aura/v1/investigations/{id}/cancel"))
                    .header("content-type", "application/json")
                    .header("x-aura-api-key", "secret")
                    .body(Body::from(
                        serde_json::json!({
                            "reason": "x".repeat(MAX_CANCELLATION_REASON_CHARS + 1)
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized_reason.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn scoped_approval_exposes_arguments_and_requires_api_key() {
        let (app, pending, service) = test_app_with_pending(Some("secret"));
        let create = Request::post("/aura/v1/investigations")
            .header("content-type", "application/json")
            .header("authorization", "Bearer secret")
            .body(Body::from(create_body()))
            .unwrap();
        let response = app.clone().oneshot(create).await.unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let investigation_id = created["investigation"]["id"].as_str().unwrap();

        let decision_id = DecisionId::generate();
        let _awaiting = pending
            .register(
                ApprovalRequest {
                    version: PROTOCOL_VERSION,
                    decision_id,
                    request_id: format!("inv_{}_r1", investigation_id.replace('-', "")),
                    scope: AgentScope::Single {
                        session_id: Some(aura::config::SessionId::new(
                            investigation_id.to_string(),
                        )),
                    },
                    origin: ApprovalOrigin::ConfigGate {
                        matched_pattern: "deploy_*".to_string(),
                    },
                    items: vec![ApprovalItem {
                        tool_name: "deploy_service".to_string(),
                        arguments: serde_json::json!({"service": "checkout"}),
                        tool_call_intent: Some("roll back a bad release".to_string()),
                    }],
                },
                Duration::from_secs(60),
            )
            .await;
        let path = format!("/aura/v1/investigations/{investigation_id}/approvals/{decision_id}");
        let unbound = app
            .clone()
            .oneshot(
                Request::get(&path)
                    .header("x-aura-api-key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unbound.status(), StatusCode::NOT_FOUND);
        let parsed_investigation_id = investigation_id.parse().unwrap();
        service
            .mutate(
                &parsed_investigation_id,
                InvestigationActor::system("hitl"),
                |record| {
                    record.actions.push(aura::investigation::ActionProposal {
                        decision_id: decision_id.to_string(),
                        tool_name: "deploy_service".to_string(),
                        status: aura::investigation::ActionStatus::Pending,
                        requested_at: chrono::Utc::now(),
                        completed_at: None,
                        outcome: None,
                    });
                    Ok(Some(InvestigationEventData::ApprovalPending {
                        decision_id: decision_id.to_string(),
                        tool_name: "deploy_service".to_string(),
                        expires_at: (chrono::Utc::now() + chrono::Duration::minutes(1))
                            .to_rfc3339(),
                    }))
                },
            )
            .await
            .unwrap();
        service.claim_next().await.unwrap().unwrap();

        let unauthorized = app
            .clone()
            .oneshot(Request::get(&path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

        let review = app
            .clone()
            .oneshot(
                Request::get(&path)
                    .header("x-aura-api-key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(review.status(), StatusCode::OK);
        let body = to_bytes(review.into_body(), usize::MAX).await.unwrap();
        let review: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(review["items"][0]["tool_name"], "deploy_service");
        assert_eq!(review["items"][0]["arguments"]["service"], "checkout");

        let resolved = app
            .clone()
            .oneshot(
                Request::post(&path)
                    .header("content-type", "application/json")
                    .header("x-aura-api-key", "secret")
                    .body(Body::from(r#"{"approved":false,"reason":"unsafe"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resolved.status(), StatusCode::NO_CONTENT);

        let missing = app
            .oneshot(
                Request::get(&path)
                    .header("x-aura-api-key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn approval_rejects_non_running_or_non_pending_actions() {
        let (app, pending, service) = test_app_with_pending(Some("secret"));
        let created = service.create(create_command_for_approval()).await;
        let created = created.unwrap();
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
            .mutate(
                &created.record.id,
                InvestigationActor::system("test"),
                |record| {
                    record.actions.push(aura::investigation::ActionProposal {
                        decision_id: decision_id.to_string(),
                        tool_name: "deploy_service".to_string(),
                        status: aura::investigation::ActionStatus::Pending,
                        requested_at: chrono::Utc::now(),
                        completed_at: None,
                        outcome: None,
                    });
                    Ok(None)
                },
            )
            .await
            .unwrap();
        let path = format!(
            "/aura/v1/investigations/{}/approvals/{decision_id}",
            created.record.id
        );
        let queued = app
            .clone()
            .oneshot(
                Request::get(&path)
                    .header("x-aura-api-key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(queued.status(), StatusCode::NOT_FOUND);

        service.claim_next().await.unwrap().unwrap();
        service
            .mutate(
                &created.record.id,
                InvestigationActor::system("test"),
                |record| {
                    record.actions[0].status = aura::investigation::ActionStatus::Requested;
                    Ok(None)
                },
            )
            .await
            .unwrap();
        let requested = app
            .oneshot(
                Request::get(&path)
                    .header("x-aura-api-key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(requested.status(), StatusCode::NOT_FOUND);
    }

    fn create_command_for_approval() -> CreateInvestigationCommand {
        CreateInvestigationCommand {
            alert: serde_json::from_str(
                r#"{"source":"pagerduty","external_id":"approval","title":"Approval","labels":{},"metadata":{}}"#,
            )
            .unwrap(),
            mode: aura::investigation::InvestigationMode::Adaptive,
            agent: None,
            objective: "Investigate".to_string(),
            team: None,
            idempotency_key: uuid::Uuid::new_v4().to_string(),
            actor: InvestigationActor::system("test"),
            retry_of: None,
            attempt: 1,
        }
    }
}
