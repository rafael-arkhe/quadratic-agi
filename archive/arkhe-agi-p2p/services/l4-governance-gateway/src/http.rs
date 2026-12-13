use crate::keystore::GatewayKeyProvider;
use crate::service::{GatewayError, IngestRsiRequest, IngestRsiResponse, L4GatewayService};
use arkhe_ann_spec::RsiEvidenceError;
use arkhe_crypto::GatewayTrustRoot;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use subtle::ConstantTimeEq;

pub struct HttpGatewayState<K: GatewayKeyProvider> {
    pub service: Arc<L4GatewayService<K>>,
    pub bearer_token: String,
}

impl<K: GatewayKeyProvider> Clone for HttpGatewayState<K> {
    fn clone(&self) -> Self {
        Self {
            service: Arc::clone(&self.service),
            bearer_token: self.bearer_token.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub gateway_id: String,
    pub verified_events: usize,
}

#[derive(Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// Builds the authenticated Axum router for the L4 Governance Gateway.
pub fn build_router<K: GatewayKeyProvider + 'static>(state: HttpGatewayState<K>) -> Router {
    Router::new()
        .route("/health", get(health_handler::<K>))
        .route("/v1/trust-root", get(trust_root_handler::<K>))
        .route("/v2/rsi/ingest", post(ingest_handler::<K>))
        .with_state(state)
}

async fn health_handler<K: GatewayKeyProvider>(
    State(state): State<HttpGatewayState<K>>,
) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        gateway_id: state.service.gateway_id().to_string(),
        verified_events: state.service.verified_event_count(),
    })
}

async fn trust_root_handler<K: GatewayKeyProvider>(
    State(state): State<HttpGatewayState<K>>,
) -> Json<GatewayTrustRoot> {
    Json(state.service.trust_root())
}

fn verify_bearer_token(headers: &HeaderMap, expected_token: &str) -> bool {
    if expected_token.is_empty() {
        return false;
    }
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(header_str) = raw.to_str() else {
        return false;
    };
    let Some(provided) = header_str.strip_prefix("Bearer ") else {
        return false;
    };
    provided.len() == expected_token.len()
        && bool::from(provided.as_bytes().ct_eq(expected_token.as_bytes()))
}

async fn ingest_handler<K: GatewayKeyProvider>(
    State(state): State<HttpGatewayState<K>>,
    headers: HeaderMap,
    Json(payload): Json<IngestRsiRequest>,
) -> Result<Json<IngestRsiResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !verify_bearer_token(&headers, &state.bearer_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "token de autenticação ausente ou inválido".to_string(),
            }),
        ));
    }

    match state.service.ingest_and_certify(payload) {
        Ok(resp) => Ok(Json(resp)),
        Err(err) => {
            let status = match &err {
                GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(msg))
                    if msg.contains("trusted") || msg.contains("allowlist") =>
                {
                    StatusCode::FORBIDDEN
                }
                GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(_)) => {
                    StatusCode::UNAUTHORIZED
                }
                GatewayError::Replay(_) => StatusCode::CONFLICT,
                GatewayError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
                GatewayError::Evidence(_) => StatusCode::UNPROCESSABLE_ENTITY,
                GatewayError::Crypto(_) | GatewayError::LockPoisoned => {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            };
            Err((
                status,
                Json(ErrorResponse {
                    error: err.to_string(),
                }),
            ))
        }
    }
}
