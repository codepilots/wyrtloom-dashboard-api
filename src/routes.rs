//! Endpoint handlers and the typed, default-deny router.
//!
//! Every route is declared in [`route_table`] with its method, path, and
//! [`RequiredAuth`]. [`build_router`] consumes that single table to attach the
//! correct auth middleware to each route — there is no path that bypasses the
//! table, so the default is deny. [`assert_all_routes_gated`] (called at
//! startup and in tests) fails if any route is left without an explicit gate
//! other than the bootstrap enroll endpoint.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put, MethodRouter};
use axum::{Extension, Json, Router};

use serde::{Deserialize, Serialize};
use serde_json::json;

use wyrtloom_client::contract::*;
use wyrtloom_core::client_auth::EnrollmentRequest;
use wyrtloom_core::escalation::HumanResponse;
use wyrtloom_core::kanban::{
    BlockReason, BlockedBy, KanbanError, NewTask, Task, TaskQuery, TaskState,
};
use wyrtloom_core::settings::{Change, SettingsError};
use wyrtloom_core::router;
use wyrtloom_core::users::Role;
use wyrtloom_core::workspace::{self, Branch, MergeError, Project, Source, Workspace, WorkspaceError};

use crate::auth::{enforce, AuthContext, RequiredAuth};
use crate::session::{self, SessionPayload};
use crate::skills;
use crate::state::{now_unix, AppState, SESSION_TTL_SECS};

/// One row of the route table: method, path, required auth, and the bare
/// handler wrapped as a `MethodRouter`.
pub struct RouteSpec {
    pub method: &'static str,
    pub path: &'static str,
    pub auth: RequiredAuth,
    pub handler: MethodRouter<AppState>,
}

/// The single source of truth for every registered route and its auth gate.
pub fn route_table() -> Vec<RouteSpec> {
    vec![
        RouteSpec {
            method: "POST",
            path: "/api/enroll",
            auth: RequiredAuth::PublicBootstrap,
            handler: post(enroll),
        },
        RouteSpec {
            method: "POST",
            path: "/api/login",
            auth: RequiredAuth::ClientOnly,
            handler: post(login),
        },
        RouteSpec {
            method: "POST",
            path: "/api/logout",
            auth: RequiredAuth::Role(Role::Viewer),
            handler: post(logout),
        },
        RouteSpec {
            method: "GET",
            path: "/api/contract",
            auth: RequiredAuth::Role(Role::Viewer),
            handler: get(contract),
        },
        RouteSpec {
            method: "GET",
            path: "/api/board",
            auth: RequiredAuth::Role(Role::Viewer),
            handler: get(board),
        },
        RouteSpec {
            method: "GET",
            path: "/api/tasks/:id",
            auth: RequiredAuth::Role(Role::Viewer),
            handler: get(get_task),
        },
        RouteSpec {
            method: "POST",
            path: "/api/tasks",
            auth: RequiredAuth::Role(Role::Operator),
            handler: post(create_task),
        },
        RouteSpec {
            method: "POST",
            path: "/api/tasks/:id/transition",
            auth: RequiredAuth::Role(Role::Operator),
            handler: post(transition_task),
        },
        RouteSpec {
            method: "POST",
            path: "/api/tasks/:id/claim",
            auth: RequiredAuth::Role(Role::Operator),
            handler: post(claim_task),
        },
        RouteSpec {
            method: "POST",
            path: "/api/tasks/:id/block",
            auth: RequiredAuth::Role(Role::Operator),
            handler: post(block_task),
        },
        RouteSpec {
            method: "POST",
            path: "/api/tasks/:id/execute",
            auth: RequiredAuth::Role(Role::Operator),
            handler: post(execute_task),
        },
        RouteSpec {
            method: "POST",
            path: "/api/tasks/:id/answer",
            auth: RequiredAuth::Role(Role::Operator),
            handler: post(answer_task),
        },
        RouteSpec {
            method: "POST",
            path: "/api/tasks/:id/continue",
            auth: RequiredAuth::Role(Role::Operator),
            handler: post(continue_task),
        },
        RouteSpec {
            method: "POST",
            path: "/api/tasks/:id/cancel",
            auth: RequiredAuth::Role(Role::Operator),
            handler: post(cancel_task),
        },
        RouteSpec {
            method: "GET",
            path: "/api/tasks/:id/changes",
            auth: RequiredAuth::Role(Role::Viewer),
            handler: get(task_changes),
        },
        RouteSpec {
            method: "GET",
            path: "/api/tasks/:id/calls",
            auth: RequiredAuth::Role(Role::Operator),
            handler: get(task_calls),
        },
        RouteSpec {
            method: "POST",
            path: "/api/tasks/:id/merge",
            auth: RequiredAuth::Role(Role::Operator),
            handler: post(merge_task),
        },
        RouteSpec {
            method: "PUT",
            path: "/api/tasks/:id/provider",
            auth: RequiredAuth::Role(Role::Operator),
            handler: put(choose_provider),
        },
        RouteSpec {
            method: "PUT",
            path: "/api/tasks/:id/skills",
            auth: RequiredAuth::Role(Role::Operator),
            handler: put(skills::choose),
        },
        RouteSpec {
            method: "GET",
            path: "/api/skills",
            auth: RequiredAuth::Role(Role::Viewer),
            handler: get(skills::list),
        },
        RouteSpec {
            method: "POST",
            path: "/api/skills",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(skills::write),
        },
        RouteSpec {
            method: "GET",
            path: "/api/skills/:name",
            auth: RequiredAuth::Role(Role::Operator),
            handler: get(skills::get),
        },
        RouteSpec {
            method: "PATCH",
            path: "/api/skills/:name",
            auth: RequiredAuth::Role(Role::Admin),
            handler: patch(skills::change),
        },
        RouteSpec {
            method: "GET",
            path: "/api/skills/:name/record",
            auth: RequiredAuth::Role(Role::Operator),
            handler: get(skills::record),
        },
        RouteSpec {
            method: "GET",
            path: "/api/skills/:name/versions/:checksum",
            auth: RequiredAuth::Role(Role::Operator),
            handler: get(skills::contents),
        },
        RouteSpec {
            method: "POST",
            path: "/api/skills/:name/accept",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(skills::accept),
        },
        RouteSpec {
            method: "POST",
            path: "/api/skills/:name/refuse",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(skills::refuse),
        },
        RouteSpec {
            method: "POST",
            path: "/api/skills/:name/check",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(skills::check),
        },
        RouteSpec {
            method: "GET",
            path: "/api/skill-checks",
            auth: RequiredAuth::Role(Role::Operator),
            handler: get(skills::checks),
        },
        RouteSpec {
            method: "POST",
            path: "/api/skill-checks/test",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(skills::test_checks),
        },
        RouteSpec {
            method: "GET",
            path: "/api/skill-sources",
            auth: RequiredAuth::Role(Role::Operator),
            handler: get(skills::sources),
        },
        RouteSpec {
            method: "POST",
            path: "/api/skill-sources/:name/search",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(skills::search_online),
        },
        RouteSpec {
            method: "POST",
            path: "/api/skill-sources/:name/take-in",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(skills::download),
        },
        RouteSpec {
            method: "POST",
            path: "/api/skill-folders/look",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(skills::look),
        },
        RouteSpec {
            method: "POST",
            path: "/api/skill-folders/take-in",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(skills::take_in),
        },
        RouteSpec {
            method: "GET",
            path: "/api/providers",
            auth: RequiredAuth::Role(Role::Viewer),
            handler: get(providers),
        },
        RouteSpec {
            method: "POST",
            path: "/api/providers/offers",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(model_offers),
        },
        RouteSpec {
            method: "GET",
            path: "/api/projects",
            auth: RequiredAuth::Role(Role::Viewer),
            handler: get(projects),
        },
        RouteSpec {
            method: "POST",
            path: "/api/projects",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(add_project),
        },
        RouteSpec {
            method: "PUT",
            path: "/api/projects/:name",
            auth: RequiredAuth::Role(Role::Admin),
            handler: put(edit_project),
        },
        RouteSpec {
            method: "DELETE",
            path: "/api/projects/:name",
            auth: RequiredAuth::Role(Role::Admin),
            handler: delete(remove_project),
        },
        RouteSpec {
            method: "GET",
            path: "/api/workspace",
            auth: RequiredAuth::Role(Role::Admin),
            handler: get(get_workspace),
        },
        RouteSpec {
            method: "POST",
            path: "/api/workspace/enable",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(enable_workspace),
        },
        RouteSpec {
            method: "POST",
            path: "/api/workspace/offers",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(project_offers),
        },
        RouteSpec {
            method: "POST",
            path: "/api/workspace/look-again",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(look_again),
        },
        RouteSpec {
            method: "GET",
            path: "/api/projects/:name/waiting",
            auth: RequiredAuth::Role(Role::Admin),
            handler: get(project_waiting),
        },
        RouteSpec {
            method: "POST",
            path: "/api/projects/:name/take-over",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(take_over),
        },
        RouteSpec {
            method: "GET",
            path: "/api/config",
            auth: RequiredAuth::Role(Role::Admin),
            handler: get(get_config),
        },
        RouteSpec {
            method: "PUT",
            path: "/api/config",
            auth: RequiredAuth::Role(Role::Admin),
            handler: put(put_config),
        },
        RouteSpec {
            method: "GET",
            path: "/api/settings",
            auth: RequiredAuth::Role(Role::Viewer),
            handler: get(get_settings),
        },
        RouteSpec {
            method: "PATCH",
            path: "/api/settings",
            auth: RequiredAuth::Role(Role::Admin),
            handler: patch(change_settings),
        },
        RouteSpec {
            method: "POST",
            path: "/api/projects/:name/prepare",
            auth: RequiredAuth::Role(Role::Admin),
            handler: post(prepare_project),
        },
        RouteSpec {
            method: "GET",
            path: "/api/plugins",
            auth: RequiredAuth::Role(Role::Viewer),
            handler: get(plugins),
        },
        RouteSpec {
            method: "GET",
            path: "/api/logs",
            auth: RequiredAuth::Role(Role::Admin),
            handler: get(logs),
        },
        RouteSpec {
            method: "GET",
            path: "/api/audit",
            auth: RequiredAuth::Role(Role::Admin),
            handler: get(audit),
        },
    ]
}

/// Assert that every route carries an explicit auth gate and that the ONLY
/// route reachable without a verified client+session is the bootstrap enroll
/// endpoint. Panics on violation (called at startup; also exercised by a test).
pub fn assert_all_routes_gated(table: &[RouteSpec]) {
    for spec in table {
        match spec.auth {
            RequiredAuth::PublicBootstrap => {
                assert_eq!(
                    spec.path, "/api/enroll",
                    "only /api/enroll may be PublicBootstrap; {} {} is not",
                    spec.method, spec.path
                );
            }
            RequiredAuth::ClientOnly => {
                assert_eq!(
                    spec.path, "/api/login",
                    "only /api/login may be ClientOnly; {} {} is not",
                    spec.method, spec.path
                );
            }
            RequiredAuth::Role(_) => {
                // Role routes require both client + session auth — acceptable.
            }
        }
    }
}

/// Build the typed, default-deny router from the route table, attaching the
/// per-route auth middleware. Each path's routes are merged so axum sees a
/// single method-router per path.
pub fn build_router(state: AppState, table: Vec<RouteSpec>) -> Router {
    assert_all_routes_gated(&table);

    let mut router: Router<AppState> = Router::new();
    for spec in table {
        let auth = spec.auth;
        // Per-route middleware capturing this route's RequiredAuth.
        let gated = spec.handler.route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            move |st, headers, request, next| enforce(auth, st, headers, request, next),
        ));
        router = router.route(spec.path, gated);
    }
    router.with_state(state)
}

// ---------------------------------------------------------------------------
// Request/response DTOs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct BoardParams {
    /// Comma-separated state names, e.g. `Todo,Running`.
    pub states: Option<String>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn enroll(State(state): State<AppState>, Json(body): Json<EnrollBody>) -> Response {
    use base64::Engine;
    let public_key = match base64::engine::general_purpose::STANDARD.decode(&body.public_key_b64) {
        Ok(b) => b,
        Err(_) => return err(StatusCode::BAD_REQUEST, "public_key_b64 is not valid base64"),
    };
    let req = EnrollmentRequest {
        api_key: body.api_key,
        client_name: body.client_name,
        public_key,
    };
    match state.inner.clients.enroll(req) {
        Ok(cred) => (StatusCode::OK, Json(cred)).into_response(),
        // Do not leak which step failed (bad key vs. bad name vs. pin) beyond a
        // generic 401/400 — credential errors are 401.
        Err(_) => err(StatusCode::UNAUTHORIZED, "enrollment rejected"),
    }
}

async fn login(State(state): State<AppState>, Json(body): Json<LoginBody>) -> Response {
    // Cap concurrent argon2 work so a login burst cannot exhaust CPU.
    let _permit = state.inner.auth_semaphore.clone().acquire_owned().await;

    let users = state.inner.users.clone();
    let username = body.username.clone();
    let password = body.password.clone();
    // argon2 verify is blocking/CPU-bound — run it off the async reactor.
    let result =
        tokio::task::spawn_blocking(move || users.authenticate(&username, &password)).await;

    match result {
        Ok(Ok(user)) => {
            let nonce = mint_nonce();
            let exp_unix = now_unix() + SESSION_TTL_SECS;
            let payload = SessionPayload {
                user_id: user.id.clone(),
                roles: user.roles.clone(),
                exp_unix,
                nonce,
            };
            let token = session::mint(&state.inner.security, &payload);
            state
                .inner
                .security
                .record_decision(true, format!("login ok user={}", user.id));
            (StatusCode::OK, Json(json!({ "token": token, "exp_unix": exp_unix }))).into_response()
        }
        Ok(Err(_)) => {
            state
                .inner
                .security
                .record_decision(false, "login failed".to_string());
            err(StatusCode::UNAUTHORIZED, "invalid credentials")
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "auth task failed"),
    }
}

async fn logout(State(state): State<AppState>, Extension(ctx): Extension<AuthContext>) -> Response {
    // The middleware already verified the session and threaded the payload, so we
    // have the exact nonce + expiry to revoke. Adding the nonce to the durable
    // denylist makes the token unusable on every future request; we also
    // `invalidate` the stamp so the SecurityModule's in-process revocation set
    // short-circuits it too. The denylist record is pruned once `exp_unix`
    // passes, keeping the collection bounded.
    let (Some(payload), Some(payload_bytes)) = (ctx.session, ctx.session_bytes) else {
        return err(StatusCode::UNAUTHORIZED, "no session");
    };
    if state.revoke(&payload.nonce, payload.exp_unix).is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "revocation failed");
    }
    // Best-effort in-process belt-and-braces: invalidate the exact stamp using
    // the precise payload bytes the middleware verified (not a re-serialisation,
    // which could drift). The durable denylist above is the authoritative,
    // cross-restart revocation; this only short-circuits the in-process MAC path.
    let stamp = state.inner.security.stamp(&payload_bytes);
    state.inner.security.invalidate(stamp);
    (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
}

/// Which requests this server understands, for clients of another age.
async fn contract() -> Response {
    let body = Contract { contract: CONTRACT.into(), version: version() };
    (StatusCode::OK, Json(body)).into_response()
}

async fn board(
    State(state): State<AppState>,
    Query(params): Query<BoardParams>,
) -> Response {
    let states = match parse_states(params.states.as_deref()) {
        Ok(s) => s,
        Err(msg) => return err(StatusCode::BAD_REQUEST, &msg),
    };
    let query = TaskQuery {
        states,
        ..Default::default()
    };
    match state.inner.board.list(&query) {
        Ok(tasks) => {
            // Group by state for a frontend-agnostic board shape.
            let mut grouped: std::collections::BTreeMap<String, Vec<_>> = Default::default();
            for t in tasks {
                grouped.entry(t.state.to_string()).or_default().push(t);
            }
            (StatusCode::OK, Json(json!({ "columns": grouped }))).into_response()
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "board listing failed"),
    }
}

async fn get_task(State(state): State<AppState>, Path(id): Path<uuid::Uuid>) -> Response {
    match state.inner.board.get(id) {
        Ok(task) => (StatusCode::OK, Json(task)).into_response(),
        Err(_) => err(StatusCode::NOT_FOUND, "task not found"),
    }
}

async fn create_task(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<CreateTaskBody>,
) -> Response {
    let actor = actor_of(&ctx);
    if let Some(work) = &body.work {
        let projects = state.inner.workspace.as_ref().map_or(vec![], |w| w.projects());
        if !projects.contains(&work.project) {
            return err(StatusCode::BAD_REQUEST, "there is no such project");
        }
    }
    if !offers(&state, &body.provider) {
        return err(StatusCode::BAD_REQUEST, "there is no such provider");
    }
    if let Err(refused) = skills::may_choose(&state, &body.skills).await {
        return refused;
    }
    let new = NewTask {
        title: body.title,
        actor: actor.clone(),
        depends_on: body.depends_on,
        work: body.work,
    };
    let board = &state.inner.board;
    let choose = |id| match &body.provider {
        Some(_) => board.choose_provider(id, actor.clone(), body.provider.clone()).map(|()| id),
        None => Ok(id),
    };
    let give = |id| match &body.skills {
        Some(_) => board.choose_skills(id, actor.clone(), body.skills.clone()).map(|()| id),
        None => Ok(id),
    };
    match board.create(new).and_then(choose).and_then(give) {
        Ok(id) => (StatusCode::CREATED, Json(json!({ "id": id }))).into_response(),
        Err(KanbanError::InvalidWork(why)) => err(StatusCode::BAD_REQUEST, why),
        Err(_) => err(StatusCode::BAD_REQUEST, "task creation failed"),
    }
}

/// Whether the host has this provider. Every host has a usual one.
fn offers(state: &AppState, provider: &Option<String>) -> bool {
    provider.is_none() || state.inner.providers.iter().any(|p| p.id == *provider)
}

async fn providers(State(state): State<AppState>) -> Response {
    (StatusCode::OK, Json(json!({ "providers": state.inner.providers }))).into_response()
}

async fn choose_provider(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<ProviderBody>,
) -> Response {
    if !offers(&state, &body.provider) {
        return err(StatusCode::BAD_REQUEST, "there is no such provider");
    }
    match state.inner.board.choose_provider(id, actor_of(&ctx), body.provider) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(KanbanError::NotFound(_)) => err(StatusCode::NOT_FOUND, "task not found"),
        Err(KanbanError::InvalidAnswer(why)) => err(StatusCode::CONFLICT, why),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "the provider could not be changed"),
    }
}

async fn transition_task(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<TransitionBody>,
) -> Response {
    let actor = actor_of(&ctx);
    match state.inner.board.transition(id, body.to, actor, body.reason) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(_) => err(StatusCode::BAD_REQUEST, "transition rejected"),
    }
}

async fn claim_task(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let actor = actor_of(&ctx);
    match state.inner.board.claim(id, actor) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(_) => err(StatusCode::CONFLICT, "claim rejected"),
    }
}

async fn block_task(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<BlockBody>,
) -> Response {
    let actor = actor_of(&ctx);
    let reason = BlockReason {
        reason: body.reason,
        blocked_by: BlockedBy::Human(actor.clone()),
    };
    match state.inner.board.block(id, actor, reason) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(_) => err(StatusCode::BAD_REQUEST, "block rejected"),
    }
}

/// Ask the core to run a task. This records the request on the board and returns
/// at once; the host's worker runs it, and its progress, result or block reason
/// then appear on the task.
async fn execute_task(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<ExecuteTaskBody>,
) -> Response {
    let prompt = body.prompt.filter(|p| !p.trim().is_empty());
    let board = &state.inner.board;
    let requested = if body.when_ready {
        board.run_when_ready(id, actor_of(&ctx), prompt)
    } else {
        board.request_run(id, actor_of(&ctx), prompt)
    };
    match requested {
        Ok(()) => {
            // The task itself says which: a dependency may finish at any moment.
            let waiting = body.when_ready && board.get(id).is_ok_and(|t| t.run_when_ready);
            let status = if waiting { "waiting" } else { "queued" };
            (StatusCode::ACCEPTED, Json(json!({ "task_id": id, "status": status }))).into_response()
        }
        Err(KanbanError::NotFound(_)) => err(StatusCode::NOT_FOUND, "task not found"),
        Err(KanbanError::DependenciesNotDone) => {
            err(StatusCode::CONFLICT, "task dependencies are not all done")
        }
        Err(KanbanError::IllegalTransition { .. }) => {
            err(StatusCode::CONFLICT, "a running or finished task cannot be run")
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "run request failed"),
    }
}

/// Answer a blocked agent's open question. Like a run request, this only records
/// the answer on the board; the host's worker resumes the conversation.
async fn answer_task(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<AnswerTaskBody>,
) -> Response {
    let (answer, code, status) = match (body.action, body.text) {
        (AnswerAction::Guide, Some(text)) => {
            (HumanResponse::FreeText(text), StatusCode::ACCEPTED, "queued")
        }
        (AnswerAction::Retry, None) => {
            (HumanResponse::Chose("retry".into()), StatusCode::ACCEPTED, "queued")
        }
        (AnswerAction::Skip, None) => (HumanResponse::Chose("skip".into()), StatusCode::OK, "done"),
        (AnswerAction::Stop, None) => (HumanResponse::Stop, StatusCode::OK, "stopped"),
        (AnswerAction::Approve, None) => {
            (HumanResponse::Chose("approve".into()), StatusCode::ACCEPTED, "split")
        }
        _ => return err(StatusCode::BAD_REQUEST, "text is required for guide, and only for guide"),
    };
    match state.inner.board.answer(id, body.question_id, actor_of(&ctx), answer) {
        Ok(()) => (code, Json(json!({ "task_id": id, "status": status }))).into_response(),
        Err(KanbanError::NotFound(_)) => err(StatusCode::NOT_FOUND, "task not found"),
        Err(KanbanError::QuestionClosed) => {
            err(StatusCode::CONFLICT, "that question is no longer open")
        }
        Err(KanbanError::NoRetriesLeft) => err(StatusCode::CONFLICT, "the run has no retries left"),
        Err(KanbanError::DependenciesNotDone) => {
            err(StatusCode::CONFLICT, "task dependencies are not all done")
        }
        Err(e @ KanbanError::PlanRefused(_)) => err(StatusCode::CONFLICT, &e.to_string()),
        Err(KanbanError::InvalidAnswer(why)) => err(StatusCode::BAD_REQUEST, why),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "answer failed"),
    }
}

/// Let a task whose run has ended go on with the same conversation. Like a run
/// request, this only queues it.
async fn continue_task(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<ContinueTaskBody>,
) -> Response {
    let text = body.text.filter(|t| !t.trim().is_empty());
    match state.inner.board.continue_run(id, actor_of(&ctx), text) {
        Ok(()) => {
            (StatusCode::ACCEPTED, Json(json!({ "task_id": id, "status": "queued" }))).into_response()
        }
        Err(KanbanError::NotFound(_)) => err(StatusCode::NOT_FOUND, "task not found"),
        Err(KanbanError::NothingToContinue) => {
            err(StatusCode::CONFLICT, "there is nothing to continue; run the task instead")
        }
        Err(KanbanError::DependenciesNotDone) => {
            err(StatusCode::CONFLICT, "task dependencies are not all done")
        }
        Err(KanbanError::InvalidAnswer(why)) => err(StatusCode::BAD_REQUEST, why),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "continue failed"),
    }
}

/// Take back a run that has not started, or stop a task that waits for its parts,
/// with everything below it. A running task stops after its current model call.
async fn cancel_task(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    match state.inner.board.cancel(id, actor_of(&ctx)) {
        Ok(()) => {
            (StatusCode::OK, Json(json!({ "task_id": id, "status": "cancelled" }))).into_response()
        }
        Err(KanbanError::NotFound(_)) => err(StatusCode::NOT_FOUND, "task not found"),
        Err(KanbanError::NothingToCancel) => {
            err(StatusCode::CONFLICT, "there is nothing to cancel")
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "cancel failed"),
    }
}

async fn projects(State(state): State<AppState>) -> Response {
    let projects = state.inner.workspace.as_ref().map_or(vec![], |w| w.projects());
    (StatusCode::OK, Json(json!({ "projects": projects }))).into_response()
}

/// The projects as configured, with where they are, and how many cards use them.
async fn get_workspace(State(state): State<AppState>) -> Response {
    let Ok(cfg) = wyrtloom_config::load(&state.inner.config_path) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "config load failed");
    };
    let Ok(tasks) = state.inner.board.list(&TaskQuery::default()) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "board listing failed");
    };
    let router = state.inner.workspace.clone();
    let running = router.as_ref().map(|w| w.projects());
    // Reads files, which must not hold up other requests.
    let (asked, names) = (router.clone(), running.clone().unwrap_or_default());
    let waiting = tokio::task::spawn_blocking(move || {
        let count = |name: String| {
            let waiting = asked.as_ref()?.waiting(&name).ok()??;
            Some((name, waiting.files.len()))
        };
        names.into_iter().filter_map(count).collect::<std::collections::BTreeMap<_, _>>()
    });
    let waiting = waiting.await.unwrap_or_default();
    let keeper = |p: &Project| router.as_ref()?.keepers().iter().find(|k| k.name == router.as_ref().map_or("", |r| r.keeper_of(p)));
    let projects: Vec<_> = cfg
        .projects
        .iter()
        .map(|p| {
            let cards = || tasks.iter().filter(|t| works_on(t, &p.name));
            let open = |t: &&Task| !matches!(t.state, TaskState::Done | TaskState::Archived);
            let keeper = keeper(p);
            let described = keeper.map(|k| k.workspace.project_settings());
            json!({
                "name": p.name,
                "path": p.path,
                // For pages that only know Git.
                "base": p.settings.get("base").and_then(|b| b.as_str()).unwrap_or("main"),
                "workspace": keeper.map(|k| k.title.clone()).or(p.workspace.clone()),
                "settings": described.as_ref().map_or(p.settings.clone(), |d| d.filled(&p.settings, |_| false)),
                "schema": described.map(|d| d.schema()),
                // Why it cannot be used, if so.
                "off": router.as_ref().and_then(|r| r.off(&p.name)),
                // Files of merged work that are not in the folder yet.
                "waiting": waiting.get(&p.name).copied().unwrap_or(0),
                // Not if the file was edited since the host started.
                "active": running.as_ref().is_some_and(|names| names.contains(&p.name)),
                "open_cards": cards().filter(open).count(),
                "in_use": cards().any(in_use),
            })
        })
        .collect();
    let body = json!({
        "enabled": running.is_some(),
        // Whether a page can ask for offers.
        "offers": running.is_some(),
        "can_prepare": state.inner.settings.as_ref().is_some_and(|s| s.can_prepare()),
        "restart_needed": running.is_none() && wyrtloom_config::workspace_enabled(&cfg),
        "projects": projects,
    });
    (StatusCode::OK, Json(body)).into_response()
}

fn works_on(task: &Task, project: &str) -> bool {
    task.work.as_ref().is_some_and(|w| w.project == project)
}

/// Whether the card has work on a branch that it will go on from, or is about to.
fn in_use(task: &Task) -> bool {
    task.holds_files
        || task.run_requested
        || task.run_when_ready
        || task.state == TaskState::Running
}

/// Let cards work on projects from the next start on. Boot grants capabilities, so
/// this cannot take effect before.
async fn enable_workspace(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let _changing = lock_config(&state);
    let path = &state.inner.config_path;
    let Ok(text) = std::fs::read_to_string(path) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "config load failed");
    };
    let text = match wyrtloom_config::with_workspace(&text) {
        Ok(text) => text,
        Err(e) => return err(StatusCode::CONFLICT, &e.to_string()),
    };
    if wyrtloom_config::write(path, &text).is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "config save failed");
    }
    audit_change(&state, &ctx, "allowed Git and enabled projects in the config");
    (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
}

async fn add_project(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(new): Json<AddProjectBody>,
) -> Response {
    let (name, what) = match &new {
        AddProjectBody::Plain(p) => (p.name.clone(), format!("added project '{}' at {}", p.name, p.path)),
        AddProjectBody::Chosen(c) => {
            let did = if c.agreed.is_empty() { String::new() } else { format!(", having agreed to: {}", c.agreed.join(" ")) };
            (c.name.clone(), format!("added project '{}' at {} with {}{did}", c.name, c.source, c.workspace))
        }
    };
    change_projects(state, ctx, what, move |router, projects, _| {
        if projects.iter().any(|p| p.name == name) {
            return Err((StatusCode::CONFLICT, "there is already a project with that name".into()));
        }
        projects.push(match new {
            AddProjectBody::Plain(project) => project,
            AddProjectBody::Chosen(c) => {
                let refused = |why: String| (StatusCode::BAD_REQUEST, workspace::mark_invisible(&why));
                // Before anything is made for it.
                wyrtloom_config::check_project_name(&c.name).map_err(|e| refused(e.to_string()))?;
                let made = Source::parse(&c.source)
                    .and_then(|source| router.create(&c.workspace, &c.name, &source, &c.settings, &c.agreed));
                made.map_err(|e| refused(e.to_string()))?
            }
        });
        Ok(())
    })
    .await
}

/// What each plugin could do with a folder or an address. Changes nothing.
async fn project_offers(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<OffersBody>,
) -> Response {
    let Some(router) = state.inner.workspace.clone() else {
        return err(StatusCode::CONFLICT, "projects are turned off");
    };
    let source = match Source::parse(&body.source) {
        Ok(source) => source,
        Err(e) => return project_error(e),
    };
    // It tells what is on this computer. An address may hold a key, so it is not logged.
    let place = match &source {
        Source::Folder(path) => path,
        Source::Address(_) => "an address",
    };
    audit_change(&state, &ctx, &workspace::mark_invisible(&format!("looked at {place} for a project")));
    match tokio::task::spawn_blocking(move || router.offers(&source)).await {
        Ok(offers) => (StatusCode::OK, Json(json!({ "offers": offers }))).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "looking failed"),
    }
}

/// Switch projects on again that can be used now.
async fn look_again(State(state): State<AppState>) -> Response {
    let Some(router) = state.inner.workspace.clone() else {
        return err(StatusCode::CONFLICT, "projects are turned off");
    };
    let st = state.clone();
    let looked = tokio::task::spawn_blocking(move || {
        let _changing = lock_config(&st);
        router.look_again();
    });
    match looked.await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "looking failed"),
    }
}

/// Merged work that is not in the person's folder yet.
async fn project_waiting(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    let Some(router) = state.inner.workspace.clone() else {
        return err(StatusCode::CONFLICT, "projects are turned off");
    };
    match tokio::task::spawn_blocking(move || router.waiting(&name)).await {
        Ok(Ok(changes)) => {
            let changes = changes.map(|mut c| {
                c.diff = workspace::mark_invisible(&c.diff);
                c.files.iter_mut().for_each(|f| *f = workspace::mark_invisible(f));
                c
            });
            (StatusCode::OK, Json(json!({ "changes": changes }))).into_response()
        }
        Ok(Err(e)) => project_error(e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "looking failed"),
    }
}

async fn take_over(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
    Json(body): Json<TakeOverBody>,
) -> Response {
    let Some(router) = state.inner.workspace.clone() else {
        return err(StatusCode::CONFLICT, "projects are turned off");
    };
    // Before it happens, as some may be done when it fails.
    let what = format!("put merged work of project '{name}' into its folder, version {}", body.commit);
    audit_change(&state, &ctx, &workspace::mark_invisible(&what));
    match tokio::task::spawn_blocking(move || router.take_over(&name, &body.commit)).await {
        Ok(Ok(taken)) => {
            let marked = |files: Vec<String>| files.iter().map(|f| workspace::mark_invisible(f)).collect::<Vec<_>>();
            let body = json!({ "done": marked(taken.done), "left": marked(taken.left) });
            (StatusCode::OK, Json(body)).into_response()
        }
        Ok(Err(e)) => project_error(e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "taking over failed"),
    }
}

fn project_error(e: WorkspaceError) -> Response {
    let status = match e {
        WorkspaceError::NoProject(_) => StatusCode::NOT_FOUND,
        WorkspaceError::Moved | WorkspaceError::Off(..) => StatusCode::CONFLICT,
        WorkspaceError::Refused(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err(status, &workspace::mark_invisible(&e.to_string()))
}

async fn edit_project(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
    Json(body): Json<EditProjectBody>,
) -> Response {
    let settings = body.settings.clone().map(serde_json::Value::Object);
    let to = settings.map(|s| s.to_string()).or(body.base.clone()).unwrap_or_default();
    let what = format!("set project '{name}' to {to} at {}", body.path);
    change_projects(state, ctx, what, move |_, projects, tasks| {
        let at = idle_project(projects, tasks, &name)?;
        let project = &mut projects[at];
        project.path = body.path;
        if let Some(settings) = body.settings {
            project.settings = settings;
        }
        if let Some(base) = body.base {
            project.settings.insert("base".into(), base.into());
        }
        Ok(())
    })
    .await
}

/// Take a project off the list. The repository and its branches stay as they are.
async fn remove_project(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Response {
    change_projects(state, ctx, format!("removed project '{name}'"), move |_, projects, tasks| {
        let at = idle_project(projects, tasks, &name)?;
        projects.remove(at);
        Ok(())
    })
    .await
}

type Refusal = (StatusCode, String);

/// Where the project is, if no card is in the middle of working on it.
fn idle_project(projects: &[Project], tasks: &[Task], name: &str) -> Result<usize, Refusal> {
    let Some(at) = projects.iter().position(|p| p.name == name) else {
        return Err((StatusCode::NOT_FOUND, "there is no such project".into()));
    };
    match tasks.iter().find(|t| works_on(t, name) && in_use(t)) {
        Some(task) => Err((
            StatusCode::CONFLICT,
            format!("the card '{}' is using it; finish, cancel or stop that first", task.title),
        )),
        None => Ok(at),
    }
}

/// Change the list of projects, in the config file and for the running host.
async fn change_projects(
    state: AppState,
    ctx: AuthContext,
    what: String,
    change: impl FnOnce(&router::Router, &mut Vec<Project>, &[Task]) -> Result<(), Refusal> + Send + 'static,
) -> Response {
    let Some(workspace) = state.inner.workspace.clone() else {
        return err(StatusCode::CONFLICT, "projects are turned off");
    };
    let st = state.clone();
    // Runs Git, which must not hold up other requests.
    let changed = tokio::task::spawn_blocking(move || -> Result<(), Refusal> {
        let failed = |what: &str| (StatusCode::INTERNAL_SERVER_ERROR, what.to_string());
        let refused = |why: String| (StatusCode::BAD_REQUEST, workspace::mark_invisible(&why));
        let _changing = lock_config(&st);
        let path = &st.inner.config_path;
        let text = std::fs::read_to_string(path).map_err(|_| failed("config load failed"))?;
        let old = wyrtloom_config::from_str(&text).map_err(|_| failed("config load failed"))?;
        let tasks = st.inner.board.list(&TaskQuery::default());
        let tasks = tasks.map_err(|_| failed("board listing failed"))?;

        let mut projects = old.projects.clone();
        change(&workspace, &mut projects, &tasks)?;
        let text = wyrtloom_config::with_projects(&text, &projects)
            .map_err(|e| refused(e.to_string()))?;
        // First the host, which checks that the repositories can be used.
        workspace.set_projects(&projects).map_err(|e| refused(e.to_string()))?;
        if wyrtloom_config::write(path, &text).is_err() {
            let _ = workspace.set_projects(&old.projects);
            return Err(failed("config save failed"));
        }
        Ok(())
    })
    .await;
    match changed {
        Ok(Ok(())) => {
            audit_change(&state, &ctx, &what);
            (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
        }
        Ok(Err((status, why))) => err(status, &why),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "the change failed"),
    }
}

fn lock_config(state: &AppState) -> std::sync::MutexGuard<'_, ()> {
    state.inner.config_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn audit_change(state: &AppState, ctx: &AuthContext, what: &str) {
    state.inner.security.record_decision(true, format!("{} {what}", actor_of(ctx)));
}

/// What the task would change, while it waits for that to be merged.
async fn task_changes(State(state): State<AppState>, Path(id): Path<uuid::Uuid>) -> Response {
    let Ok(task) = state.inner.board.get(id) else {
        return err(StatusCode::NOT_FOUND, "task not found");
    };
    let proposal = task.question.and_then(|q| q.changes);
    let (Some(proposal), Some(work), Some(workspace)) =
        (proposal, task.work, state.inner.workspace.clone())
    else {
        return err(StatusCode::CONFLICT, "the task has no changes to show");
    };
    let branch = Branch { project: work.project, card: id, parent: None };
    // Runs Git, which must not hold up other requests.
    match tokio::task::spawn_blocking(move || workspace.changes(&branch)).await {
        Ok(Ok(Some(mut changes))) if changes.commit == proposal.commit => {
            // The diff is model output: a reader must see everything that is in it.
            changes.diff = workspace::mark_invisible(&changes.diff);
            for file in &mut changes.files {
                *file = workspace::mark_invisible(file);
            }
            (StatusCode::OK, Json(changes)).into_response()
        }
        Ok(Ok(_)) => err(StatusCode::CONFLICT, "the branch is no longer as the agent left it"),
        _ => err(StatusCode::INTERNAL_SERVER_ERROR, "the changes could not be read"),
    }
}

/// The model calls made for a task, with what the model replied.
async fn task_calls(State(state): State<AppState>, Path(id): Path<uuid::Uuid>) -> Response {
    match state.inner.calls.calls_for(id) {
        Ok(mut calls) => {
            for call in &mut calls {
                call.output = call.output.take().map(|o| workspace::mark_invisible(&o));
                for used in &mut call.tools {
                    used.target = workspace::mark_invisible(&used.target);
                    used.error = used.error.take().map(|e| workspace::mark_invisible(&e));
                }
            }
            (StatusCode::OK, Json(json!({ "calls": calls }))).into_response()
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "log read failed"),
    }
}

/// Merge the changes a task is waiting with, and mark it done.
async fn merge_task(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<MergeTaskBody>,
) -> Response {
    let Some(workspace) = state.inner.workspace.clone() else {
        return err(StatusCode::CONFLICT, "no projects are set up");
    };
    let (board, actor) = (state.inner.board.clone(), actor_of(&ctx));
    let recorder = state.inner.recorder.clone();
    let merged = tokio::task::spawn_blocking(move || {
        let recorder = recorder.as_deref();
        workspace::approve(&*board, &*workspace, recorder, id, body.question_id, actor, body.confirmed)
    })
    .await;
    match merged {
        Ok(Ok(())) => {
            (StatusCode::OK, Json(json!({ "task_id": id, "status": "merged" }))).into_response()
        }
        Ok(Err(MergeError::Board(KanbanError::NotFound(_)))) => {
            err(StatusCode::NOT_FOUND, "task not found")
        }
        Ok(Err(MergeError::Board(KanbanError::QuestionClosed))) => {
            err(StatusCode::CONFLICT, "that question is no longer open")
        }
        Ok(Err(MergeError::Board(KanbanError::InvalidAnswer(why)))) => {
            err(StatusCode::CONFLICT, why)
        }
        Ok(Err(e @ MergeError::Unconfirmed(_))) => err(StatusCode::CONFLICT, &e.to_string()),
        Ok(Err(MergeError::Workspace(
            e @ (WorkspaceError::Conflict(_)
            | WorkspaceError::Moved
            | WorkspaceError::Refused(_)
            | WorkspaceError::NoProject(_)),
        ))) => err(StatusCode::CONFLICT, &workspace::mark_invisible(&e.to_string())),
        _ => err(StatusCode::INTERNAL_SERVER_ERROR, "merge failed"),
    }
}

async fn get_config(State(state): State<AppState>) -> Response {
    // Server-config path only — never a caller-supplied path (no traversal).
    let Ok(text) = std::fs::read_to_string(&state.inner.config_path) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "config load failed");
    };
    match wyrtloom_config::from_str(&text).map(|cfg| config_to_json(text, &cfg)) {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        _ => err(StatusCode::INTERNAL_SERVER_ERROR, "config load failed"),
    }
}

async fn put_config(State(state): State<AppState>, body: String) -> Response {
    // Parse + validate the submitted TOML, then save to the fixed server path.
    // Internal parser/validator detail is logged server-side (audit log) but
    // never echoed to the client — the response stays generic.
    let cfg = match wyrtloom_config::from_str(&body) {
        Ok(c) => c,
        Err(e) => {
            state
                .inner
                .security
                .record_decision(false, format!("config parse rejected: {e}"));
            return err(StatusCode::BAD_REQUEST, "invalid configuration");
        }
    };
    if let Err(e) = wyrtloom_config::validate(&cfg) {
        state
            .inner
            .security
            .record_decision(false, format!("config validation rejected: {e}"));
        return err(StatusCode::BAD_REQUEST, "invalid configuration");
    }
    let _changing = lock_config(&state);
    // As it was sent, so that comments stay.
    match wyrtloom_config::write(&state.inner.config_path, &body) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "config save failed"),
    }
}

/// Every setting, with a description that a page can make a form from.
async fn get_settings(State(state): State<AppState>) -> Response {
    let Some(settings) = &state.inner.settings else { return no_settings() };
    match settings.overview() {
        Ok(overview) => (StatusCode::OK, Json(json!(overview))).into_response(),
        Err(e) => settings_error(e),
    }
}

/// Change some settings, for the next start of the host.
async fn change_settings(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(change): Json<Change>,
) -> Response {
    let Some(settings) = &state.inner.settings else { return no_settings() };
    let _changing = lock_config(&state);
    match settings.change(&change) {
        Ok(done) => {
            for what in &done {
                audit_change(&state, &ctx, what);
            }
            (StatusCode::OK, Json(json!({ "done": done }))).into_response()
        }
        Err(e) => settings_error(e),
    }
}

/// What each provider has at an address. The server connects to it.
async fn model_offers(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<ModelOffersBody>,
) -> Response {
    let Some(settings) = state.inner.settings.clone() else { return no_settings() };
    // Without the address if it is refused, as it may hold a password.
    let place = body.address.clone().unwrap_or_else(|| "all providers".into());
    let look = move || body.address.map_or_else(|| settings.models_known(), |a| settings.models_at(&a));
    match tokio::task::spawn_blocking(look).await {
        Ok(Ok(offers)) => {
            audit_change(&state, &ctx, &format!("looked for models at {}", workspace::mark_invisible(&place)));
            (StatusCode::OK, Json(json!({ "offers": offers }))).into_response()
        }
        Ok(Err(e)) => settings_error(e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "looking failed"),
    }
}

/// Fetch what checking a project needs. The answer comes when that is done.
async fn prepare_project(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Response {
    let Some(settings) = state.inner.settings.clone() else { return no_settings() };
    audit_change(&state, &ctx, &format!("asked to prepare project '{}'", workspace::mark_invisible(&name)));
    match tokio::task::spawn_blocking(move || settings.prepare(&name)).await {
        Ok(Ok(result)) => {
            (StatusCode::OK, Json(json!({ "result": workspace::mark_invisible(&result) }))).into_response()
        }
        Ok(Err(e)) => settings_error(e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "preparing failed"),
    }
}

fn no_settings() -> Response {
    err(StatusCode::NOT_FOUND, "this host offers no settings")
}

fn settings_error(e: SettingsError) -> Response {
    let why = workspace::mark_invisible(&e.to_string());
    match e {
        SettingsError::NeedsAgreement(questions) => {
            (StatusCode::CONFLICT, Json(json!({ "error": why, "needs_agreement": questions }))).into_response()
        }
        SettingsError::Refused(_) => err(StatusCode::BAD_REQUEST, &why),
        SettingsError::Failed(_) => err(StatusCode::INTERNAL_SERVER_ERROR, &why),
    }
}

async fn plugins(State(state): State<AppState>) -> Response {
    match wyrtloom_config::load(&state.inner.config_path) {
        Ok(cfg) => {
            let manifests: Vec<_> = cfg
                .plugins
                .iter()
                .map(|p| {
                    json!({
                        "name": p.manifest.name,
                        "version": p.manifest.version.to_string(),
                        "class": format!("{:?}", p.manifest.class),
                        "enabled": p.enabled,
                        "capabilities": format!("{:?}", p.manifest.capabilities),
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!({ "plugins": manifests }))).into_response()
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "config load failed"),
    }
}

async fn logs(State(state): State<AppState>) -> Response {
    match state.inner.calls.calls() {
        Ok(entries) => (StatusCode::OK, Json(json!({ "logs": entries }))).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "log read failed"),
    }
}

async fn audit(State(state): State<AppState>) -> Response {
    let snapshot = state.inner.security.audit_log_snapshot();
    let chain_ok = state.inner.security.verify_chain().is_ok();
    // False when no anchor is configured, the store has lost or cannot return
    // the record, or the anchor is out of step with the chain.
    let anchor_ok = state.inner.security.verify_anchor().is_ok();
    (
        StatusCode::OK,
        Json(json!({
            "chain_verified": chain_ok,
            "anchor_verified": anchor_ok,
            "entries": snapshot,
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ConfigView {
    file_read_prefixes: Vec<String>,
    file_write_prefixes: Vec<String>,
    network_allowlist: Vec<String>,
    allow_shell: bool,
    allow_git: bool,
    allow_sandboxed_run: bool,
}

/// The file as it is, so that the client can send it back through PUT, and a structured
/// security view.
fn config_to_json(
    toml: String,
    cfg: &wyrtloom_config::Config,
) -> Result<serde_json::Value, serde_json::Error> {
    let view = ConfigView {
        file_read_prefixes: cfg.security.file_read_prefixes.clone(),
        file_write_prefixes: cfg.security.file_write_prefixes.clone(),
        network_allowlist: cfg.security.network_allowlist.clone(),
        allow_shell: cfg.security.allow_shell,
        allow_git: cfg.security.allow_git,
        allow_sandboxed_run: cfg.security.allow_sandboxed_run,
    };
    Ok(json!({ "toml": toml, "security": serde_json::to_value(view)? }))
}

fn parse_states(raw: Option<&str>) -> Result<Option<Vec<TaskState>>, String> {
    let Some(raw) = raw else { return Ok(None) };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let mut out = Vec::new();
    for tok in raw.split(',') {
        let tok = tok.trim();
        let state = match tok {
            "Backlog" => TaskState::Backlog,
            "Todo" => TaskState::Todo,
            "Ready" => TaskState::Ready,
            "Running" => TaskState::Running,
            "Blocked" => TaskState::Blocked,
            "Done" => TaskState::Done,
            "Archived" => TaskState::Archived,
            other => return Err(format!("unknown state '{other}'")),
        };
        out.push(state);
    }
    Ok(Some(out))
}

/// Derive a kanban actor id from the verified user.
pub(crate) fn actor_of(ctx: &AuthContext) -> String {
    match &ctx.user {
        Some(u) => format!("human:{}", u.id),
        None => "human:unknown".to_string(),
    }
}

/// Generate a per-session nonce from the OS CSPRNG.
fn mint_nonce() -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(crate::state::random_bytes::<16>())
}

pub(crate) fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}
