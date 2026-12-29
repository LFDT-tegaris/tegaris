//! Private owner transport plus end-to-end target signature. Neither the
//! transport bearer nor candidate metadata grants Fact semantic authority.
use super::*;
use base64ct::{Base64, Encoding};
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PtvCandidateRequest {
    candidate_cose_base64: String,
}
pub(super) async fn admit(
    State(state): State<RuntimeState>,
    headers: HeaderMap,
    payload: Result<Json<PtvCandidateRequest>, JsonRejection>,
) -> Response {
    if !authorized(&headers, &state.internal_token) {
        return problem(ProblemKind::Unauthenticated);
    }
    let Some((request_id, _)) = valid_owner_headers(
        &headers,
        state.scope(),
        DOWNSTREAM_ACTION_INTENT,
        Some(DOWNSTREAM_ACTION_DIGEST),
    ) else {
        return problem(ProblemKind::Hidden);
    };
    let Some(bridge) = &state.bridge else {
        return problem(ProblemKind::Unavailable);
    };
    if !bridge.ptv_configured() {
        return problem(ProblemKind::Unavailable);
    }
    let Ok(Json(input)) = payload else {
        return problem(ProblemKind::InvalidParams);
    };
    if input.candidate_cose_base64.len() > 1_398_104 {
        return problem(ProblemKind::InvalidParams);
    }
    let Ok(cose) = Base64::decode_vec(&input.candidate_cose_base64) else {
        return problem(ProblemKind::InvalidParams);
    };
    if Base64::encode_string(&cose) != input.candidate_cose_base64 {
        return problem(ProblemKind::InvalidParams);
    }
    match bridge
        .admit_ptv_candidate(&state.store, &state.signer, &cose)
        .await
    {
        Ok(result) => {
            eprintln!(
                "{}",
                serde_json::json!({"event":"ptv_fact_admission","operation":"admit","requestId":request_id,"outcome":result.outcome})
            );
            Json(result).into_response()
        }
        Err(error) => {
            eprintln!(
                "{}",
                serde_json::json!({"event":"ptv_fact_admission_failed","operation":"admit","requestId":request_id,
                "classification":error.classification(),"sqlState":error.sql_state(),"guard":error.guard_code()})
            );
            problem(ProblemKind::AdmissionRejected)
        }
    }
}
