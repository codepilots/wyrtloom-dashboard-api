//! Looking after skills. The host's store does the work; this decides who may.
//!
//! Operators may read skills and choose them for cards. What agents may be given at all is
//! for Admins, as a skill steers every card that gets it.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde_json::json;
use wyrtloom_client::contract::{AcceptSkillBody, CheckSkillBody, DownloadSkillBody, FoundSkills, OnlineSkills, RefuseSkillBody, SearchSkillsBody, SkillChecksInfo, SkillFiles, SkillRun, SkillRuns, SkillSourceInfo, SkillSources, Skills, SkillsBody, TakeInSkillBody, WriteSkillBody};
use wyrtloom_core::kanban::KanbanError;
use wyrtloom_core::record;
use wyrtloom_core::skill_source::{NamedSource, SourceError};
use wyrtloom_core::skill_watch::SkillChecks;
use wyrtloom_core::skills::{SkillChange, SkillError, SkillStore, MAX_CHOSEN};
use wyrtloom_core::workspace::mark_invisible;

use crate::auth::AuthContext;
use crate::routes::{actor_of, audit_change, err};
use crate::state::AppState;

/// Use the store away from other requests, as it reads many files.
async fn with_store<T: Send + 'static>(
    state: &AppState,
    job: impl FnOnce(&dyn SkillStore) -> Result<T, SkillError> + Send + 'static,
) -> Result<T, Response> {
    let Some(store) = state.inner.skills.clone() else {
        return Err(err(StatusCode::CONFLICT, "skills are turned off; an Admin can turn them on in Settings"));
    };
    let store: Arc<dyn SkillStore> = store;
    match tokio::task::spawn_blocking(move || job(&*store)).await {
        Ok(done) => done.map_err(refusal),
        Err(_) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, "the skills could not be read")),
    }
}

fn refusal(e: SkillError) -> Response {
    match &e {
        SkillError::NotFound => err(StatusCode::NOT_FOUND, &e.to_string()),
        SkillError::Refused(why) => err(StatusCode::BAD_REQUEST, why),
        SkillError::NeedsSecondYes(signs) => {
            (StatusCode::CONFLICT, Json(json!({ "error": e.to_string(), "signs": signs }))).into_response()
        }
        SkillError::Storage(why) => {
            eprintln!("[dashboard-api] skills: {why}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "the skills could not be read or written")
        }
    }
}

fn answer<T: serde::Serialize>(found: Result<T, Response>) -> Response {
    found.map_or_else(|refused| refused, |found| (StatusCode::OK, Json(found)).into_response())
}

/// `on` tells a host without skills from one that has none yet.
pub async fn list(State(state): State<AppState>) -> Response {
    if state.inner.skills.is_none() {
        return answer(Ok(Skills { on: false, skills: vec![] }));
    }
    answer(with_store(&state, |s| s.list()).await.map(|skills| Skills { on: true, skills }))
}

pub async fn get(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    answer(with_store(&state, move |s| s.get(&name)).await)
}

/// What is in a version, with characters spelt out that a reader would not see.
pub async fn contents(State(state): State<AppState>, Path((name, checksum)): Path<(String, String)>) -> Response {
    let read = with_store(&state, move |s| s.contents(&name, &checksum)).await;
    answer(read.map(|files| SkillFiles { files: files.into_iter().map(|(p, text)| (p, text.map(|t| mark_invisible(&t)))).collect() }))
}

/// Runs that are summed up, and those that are named one by one.
const MAX_RUNS: usize = 5000;
const MAX_NAMED: usize = 50;

/// How cards went whose agent had the skill. The board knows that, and not the store.
pub async fn record(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    let known = name.clone();
    if let Err(refused) = with_store(&state, move |s| s.get(&known).map(|_| ())).await {
        return refused;
    }
    let board = state.inner.board.clone();
    let read = tokio::task::spawn_blocking(move || {
        let all = board.records(MAX_RUNS)?;
        let record = record::of_skill(&all, &name);
        let with = all.into_iter().filter(|run| run.version_of(&name).is_some()).take(MAX_NAMED);
        let runs = with.map(|run| SkillRun { title: board.get(run.card).ok().map(|c| c.title), judgement: run.judgement(), run }).collect();
        Ok::<_, KanbanError>(SkillRuns { record, runs })
    });
    match read.await {
        Ok(Ok(found)) => answer(Ok(found)),
        _ => err(StatusCode::INTERNAL_SERVER_ERROR, "the record could not be read"),
    }
}

pub async fn look(State(state): State<AppState>) -> Response {
    answer(with_store(&state, |s| s.look()).await.map(|found| FoundSkills { found }))
}

pub async fn take_in(State(state): State<AppState>, Extension(ctx): Extension<AuthContext>, Json(body): Json<TakeInSkillBody>) -> Response {
    let by = actor_of(&ctx);
    let used = with_store(&state, move |s| s.take_in(&body.path, by)).await;
    if let Ok(used) = &used {
        audit_change(&state, &ctx, &format!("took in the skill {} ({})", used.name, used.checksum));
    }
    answer(used)
}

pub async fn sources(State(state): State<AppState>) -> Response {
    let sources = state.inner.skill_sources.iter().map(|s| SkillSourceInfo { name: s.name.clone(), title: s.title.clone() });
    answer(Ok(SkillSources { sources: sources.collect() }))
}

#[allow(clippy::result_large_err)]
fn source(state: &AppState, name: &str) -> Result<NamedSource, Response> {
    let found = state.inner.skill_sources.iter().find(|s| s.name == name);
    found.cloned().ok_or_else(|| err(StatusCode::NOT_FOUND, "there is no such place to look for skills"))
}

/// What is searched for may leave this computer, so it is recorded.
pub async fn search_online(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<SearchSkillsBody>,
) -> Response {
    let source = match source(&state, &name) {
        Ok(source) => source,
        Err(refused) => return refused,
    };
    let what = format!("looked for skills in {name} with {:?}", body.text.chars().take(200).collect::<String>());
    let found = match tokio::task::spawn_blocking(move || source.search(&body.text)).await {
        Ok(found) => found,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "the search failed"),
    };
    if !matches!(found, Err(SourceError::Refused(_))) {
        audit_change(&state, &ctx, &what);
    }
    match found {
        Ok(found) => answer(Ok(OnlineSkills { found })),
        Err(e @ SourceError::NotFound) => err(StatusCode::NOT_FOUND, &e.to_string()),
        Err(SourceError::Refused(why)) => err(StatusCode::BAD_REQUEST, &why),
        Err(e) => err(StatusCode::BAD_GATEWAY, &e.to_string()),
    }
}

pub async fn download(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<DownloadSkillBody>,
) -> Response {
    let source = match source(&state, &name) {
        Ok(source) => source,
        Err(refused) => return refused,
    };
    let (by, id) = (actor_of(&ctx), body.id.clone());
    let used = with_store(&state, move |store| source.take_in(store, &id, by)).await;
    if let Ok(used) = &used {
        audit_change(&state, &ctx, &format!("took in the skill {} ({}) from {name}: {:?}", used.name, used.checksum, body.id));
    }
    answer(used)
}

pub async fn write(State(state): State<AppState>, Extension(ctx): Extension<AuthContext>, Json(body): Json<WriteSkillBody>) -> Response {
    let by = actor_of(&ctx);
    let used = with_store(&state, move |s| s.write(&body.text, by)).await;
    if let Ok(used) = &used {
        audit_change(&state, &ctx, &format!("wrote the skill {} ({})", used.name, used.checksum));
    }
    answer(used)
}

/// Run `job`, and record `what` was done if it worked.
async fn decide(
    state: AppState,
    ctx: AuthContext,
    what: String,
    job: impl FnOnce(&dyn SkillStore, String) -> Result<(), SkillError> + Send + 'static,
) -> Response {
    let by = actor_of(&ctx);
    let done = with_store(&state, move |s| job(s, by)).await;
    if done.is_ok() {
        audit_change(&state, &ctx, &what);
    }
    answer(done.map(|()| json!({ "ok": true })))
}

pub async fn accept(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<AcceptSkillBody>,
) -> Response {
    let what = format!("accepted the skill {name} ({})", body.checksum);
    decide(state, ctx, what, move |s, by| s.accept(&name, &body.checksum, by, body.confirmed)).await
}

pub async fn refuse(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<RefuseSkillBody>,
) -> Response {
    let what = format!("refused the skill {name} ({})", body.checksum);
    decide(state, ctx, what, move |s, by| s.refuse(&name, &body.checksum, by)).await
}

pub async fn change(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<SkillChange>,
) -> Response {
    let what = format!("changed the skill {name}: on {:?}, projects {:?}", body.on, body.projects);
    decide(state, ctx, what, move |s, by| s.change(&name, &body, by)).await
}

/// Use what checks skills. It answers at once, as the work is done later.
async fn with_checks(
    state: AppState,
    ctx: AuthContext,
    what: String,
    job: impl FnOnce(&dyn SkillChecks, String) -> Result<(), SkillError> + Send + 'static,
) -> Response {
    let Some(checks) = state.inner.skill_checks.clone() else {
        return err(StatusCode::CONFLICT, "nothing checks skills here; an Admin can turn on a plugin for that in Settings");
    };
    let by = actor_of(&ctx);
    let done = match tokio::task::spawn_blocking(move || job(&*checks, by)).await {
        Ok(done) => done.map_err(refusal),
        Err(_) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, "the check could not be started")),
    };
    match done {
        Ok(()) => {
            audit_change(&state, &ctx, &what);
            (StatusCode::ACCEPTED, Json(json!({ "ok": true }))).into_response()
        }
        Err(refused) => refused,
    }
}

pub async fn checks(State(state): State<AppState>) -> Response {
    let checks = state.inner.skill_checks.as_ref();
    answer(Ok(SkillChecksInfo { on: checks.is_some(), status: checks.map(|c| c.status()).unwrap_or_default() }))
}

pub async fn test_checks(State(state): State<AppState>, Extension(ctx): Extension<AuthContext>) -> Response {
    with_checks(state, ctx, "started the test of what checks skills".into(), |c, by| c.test(by)).await
}

pub async fn check(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<CheckSkillBody>,
) -> Response {
    let what = format!("had the skill {name} ({}) checked", body.checksum);
    with_checks(state, ctx, what, move |c, _| c.check(&name, &body.checksum)).await
}

/// Whether a card may be given these. What can change until it runs is looked at then.
pub async fn may_choose(state: &AppState, names: &Option<Vec<String>>) -> Result<(), Response> {
    let Some(names) = names.clone().filter(|n| !n.is_empty()) else { return Ok(()) };
    if names.len() > MAX_CHOSEN {
        return Err(err(StatusCode::BAD_REQUEST, &format!("a card can have at most {MAX_CHOSEN} skills")));
    }
    if names.iter().enumerate().any(|(n, name)| names[..n].contains(name)) {
        return Err(err(StatusCode::BAD_REQUEST, "a skill is named twice"));
    }
    let known = with_store(state, |s| s.list()).await?;
    let usable = |name: &String| known.iter().any(|s| s.name == *name && s.on && s.current.is_some());
    if names.iter().all(usable) {
        Ok(())
    } else {
        Err(err(StatusCode::BAD_REQUEST, "there is no such skill that agents may be given"))
    }
}

pub async fn choose(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Extension(ctx): Extension<AuthContext>,
    Json(body): Json<SkillsBody>,
) -> Response {
    if let Err(refused) = may_choose(&state, &body.skills).await {
        return refused;
    }
    match state.inner.board.choose_skills(id, actor_of(&ctx), body.skills) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(KanbanError::NotFound(_)) => err(StatusCode::NOT_FOUND, "task not found"),
        Err(KanbanError::InvalidAnswer(why)) => err(StatusCode::CONFLICT, why),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "the skills could not be changed"),
    }
}
