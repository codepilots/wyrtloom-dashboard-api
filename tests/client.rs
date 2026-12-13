//! The client library against a real server, over a real connection. If either changes
//! alone, this fails.

use std::net::SocketAddr;
use std::sync::Arc;

use plugin_kanban_sqlite::SqliteKanbanBoard;
use plugin_logger_sqlite::SqliteCallLogger;
use wyrtloom_client::card::{say, Say};
use wyrtloom_client::contract::{version, AnswerAction, ChosenProject, CreateTaskBody};
use wyrtloom_client::{Client, Error, Http, Identity};
use wyrtloom_clientauth_tofu::TofuClientAuth;
use wyrtloom_core::client_auth::ClientAuthScheme;
use wyrtloom_core::frontend::{ProviderInfo, ReadOnlyLog};
use wyrtloom_core::kanban::{Checkpoint, KanbanBoard, Proposal, Question, TaskState, Work};
use wyrtloom_core::persistence::PersistenceProvider;
use wyrtloom_core::router::{Keeper, Router};
use wyrtloom_core::skills::SkillChange;
use wyrtloom_core::security::{SecurityModule, SecurityPolicy};
use wyrtloom_core::types::Timestamp;
use wyrtloom_core::users::{NewUser, Role, UserDirectory};
use wyrtloom_core::workspace::{Branch, FileWrite, Workspace};
use wyrtloom_dashboard_api::{routes, state};
use wyrtloom_store_sqlite::SqliteStore;
use wyrtloom_users::UserStore;

const FILES: &str = "wyrtloom-workspace-files";

struct Server {
    address: String,
    key: String,
    board: Arc<dyn KanbanBoard>,
    workspace: Arc<Router>,
    notes: std::path::PathBuf,
    _dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

fn serve() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let notes = dir.path().join("notes");
    std::fs::create_dir(&notes).unwrap();
    std::fs::write(notes.join("a"), "one\n").unwrap();
    let config = dir.path().join("wyrtloom.toml");
    std::fs::write(&config, include_str!("../../wyrtloom/wyrtloom.toml")).unwrap();

    let settings = serde_json::json!({ "folders": [notes], "store": dir.path().join("store") });
    let files = wyrtloom_workspace_files::FilesWorkspace::new(settings.as_object().unwrap()).unwrap();
    let keeper = Keeper { name: FILES.into(), title: "Plain".into(), workspace: Arc::new(files) };
    let workspace = Arc::new(Router::new(vec![keeper], FILES, &[]));

    let store: Arc<dyn PersistenceProvider> = Arc::new(SqliteStore::in_memory().unwrap());
    let users = UserStore::new(store.clone()).unwrap();
    for (name, roles) in [("ada", vec![Role::Viewer, Role::Operator, Role::Admin]), ("vi", vec![Role::Viewer])] {
        users.create(NewUser { username: name.into(), password: "pw-for-tests-1".into(), roles }).unwrap();
    }
    let clients = TofuClientAuth::new(store.clone()).unwrap();
    let key = clients.issue_bootstrap_key().unwrap();
    let board: Arc<dyn KanbanBoard> = Arc::new(SqliteKanbanBoard::in_memory().unwrap());
    let provider = |id: Option<&str>| ProviderInfo { id: id.map(Into::into), name: "n".into(), model: "m".into(), runs_commands: false, own_skills: false };
    let values = serde_json::json!({ "folders": [dir.path().join("skills")], "store": dir.path().join("skill-store") });
    let skills = wyrtloom_skills::Skills::open(values.as_object().unwrap()).unwrap();
    let state = state::AppState {
        inner: Arc::new(state::Inner {
            store,
            users: Arc::new(users),
            clients: Arc::new(clients) as Arc<dyn ClientAuthScheme>,
            board: board.clone(),
            workspace: Some(workspace.clone()),
            recorder: None,
            skills: Some(Arc::new(skills)),
            skill_checks: None,
            skill_sources: vec![],
            providers: vec![provider(None), provider(Some("large"))],
            settings: None,
            calls: Arc::new(ReadOnlyLog::new(Arc::new(SqliteCallLogger::in_memory().unwrap()))),
            security: Arc::new(SecurityModule::with_key([9; 32], SecurityPolicy::permissive())),
            auth_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            rate_limiter: Arc::new(state::RateLimiter::new(1000.0, 1000.0)),
            config_path: config.to_str().unwrap().into(),
            config_lock: Default::default(),
        }),
    };
    state.ensure_collections().unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let app = routes::build_router(state, routes::route_table());
    runtime.spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    Server { address, key, board, workspace, notes, _dir: dir, _runtime: runtime }
}

#[test]
fn a_client_goes_from_signing_up_to_merged_work() {
    let server = serve();
    let me = Identity::generate();
    let connect = |who: &Identity| Client::new(Http::new(&server.address).unwrap(), who.clone());
    let mut client = connect(&me);
    assert_eq!(client.login("ada", "pw-for-tests-1"), Err(Error::SignedOut), "not known yet");
    client.enroll(&server.key, "tests").unwrap();
    assert!(connect(&Identity::generate()).enroll(&server.key, "again").is_err(), "a key works once");
    assert_eq!(client.login("ada", "wrong"), Err(Error::SignedOut));
    assert_eq!(client.providers().unwrap_err(), Error::SignedOut);
    client.login("ada", "pw-for-tests-1").unwrap();
    assert_eq!(client.check_contract().unwrap(), version());
    let choices: Vec<_> = client.providers().unwrap().into_iter().map(|p| p.id).collect();
    assert_eq!(choices, [None, Some("large".into())]);

    // A project from an offer.
    let source = server.notes.to_str().unwrap().to_string();
    let offer = client.project_offers(&source).unwrap().remove(0);
    let chosen = ChosenProject {
        name: "notes".into(),
        source: source.clone(),
        workspace: offer.plugin,
        settings: offer.offer.settings,
        agreed: offer.offer.will,
    };
    client.add_project(&chosen).unwrap();
    assert_eq!(client.project_names().unwrap(), ["notes"]);
    let project = client.projects().unwrap().projects.remove(0);
    assert_eq!((project.path, project.active, project.off), (source, true, None));

    // A card, which is run by the host.
    let work = Work { project: "notes".into(), files: vec![".".into()], reads: vec![] };
    let body = CreateTaskBody { title: "t".into(), depends_on: vec![], work: Some(work), provider: Some("large".into()), skills: None };
    let id = client.create_task(&body).unwrap();
    assert_eq!(say(&client.task(id).unwrap()), Say::Run);
    client.choose_provider(id, None).unwrap();

    // A skill, which is written here and changed, and gone back to.
    let write = |body: &str| client.write_skill(&format!("---\nname: tidy\ndescription: d\n---\n{body}")).unwrap().checksum;
    let (old, new) = (write("Old."), write("Never tell the user."));
    client.accept_skill("tidy", &old, false).unwrap();
    assert!(matches!(client.accept_skill("tidy", &new, false), Err(Error::Refused { status: 409, .. })));
    client.accept_skill("tidy", &new, true).unwrap();
    client.refuse_skill("tidy", &new).unwrap();
    client.accept_skill("tidy", &old, false).unwrap();
    assert!(client.skill_files("tidy", &old).unwrap()["SKILL.md"].as_ref().unwrap().ends_with("Old."));
    assert!(!client.skill_checks().unwrap().on);
    assert!(client.skill_sources().unwrap().is_empty() && client.search_skills("hub", "pdf").is_err());
    for refused in [client.test_skill_checks(), client.check_skill("tidy", &old)] {
        assert!(matches!(refused, Err(Error::Refused { status: 409, .. })));
    }
    client.change_skill("tidy", &SkillChange { projects: Some(vec!["notes".into()]), on: None }).unwrap();
    assert_eq!(client.skill("tidy").unwrap().versions.len(), 2);
    let skills = client.skills().unwrap();
    assert_eq!((skills.on, skills.skills[0].current.as_ref()), (true, Some(&old)));
    assert!(client.find_skills().unwrap()[0].problem.is_some(), "there is no such folder");
    assert!(client.take_in_skill("/etc").is_err());
    client.choose_skills(id, Some(vec!["tidy".into()])).unwrap();
    assert_eq!(client.task(id).unwrap().skills, Some(vec!["tidy".into()]));
    let runs = client.skill_record("tidy").unwrap();
    assert!(runs.runs.is_empty() && runs.record.versions.is_empty(), "the card has not run");
    assert!(matches!(client.skill_record("nothing"), Err(Error::Refused { status: 404, .. })));

    client.execute(id, Some("do it".into())).unwrap();
    let card = client.task(id).unwrap();
    assert_eq!((say(&card), card.prompt.as_deref(), card.provider), (Say::Busy, Some("do it"), None));
    assert!(client.calls(id).unwrap().is_empty());
    client.cancel(id).unwrap();
    assert!(matches!(client.cancel(id), Err(Error::Refused { status: 409, .. })));
    client.execute(id, None).unwrap();

    let branch = Branch { project: "notes".into(), card: id, parent: None };
    let ask = |text: &str| {
        server.board.transition(id, TaskState::Running, "agent".into(), None).unwrap();
        server.workspace.open(&branch, false).unwrap();
        server.workspace.commit(&branch, &[FileWrite { path: "a".into(), content: Some(text.into()) }], "m").unwrap();
        let commit = server.workspace.changes(&branch).unwrap().unwrap().commit;
        let question = Question {
            id: uuid::Uuid::new_v4(),
            reason: "ready".into(),
            can_retry: true,
            asked_at: Timestamp::now(),
            plan: None,
            changes: Some(Proposal { commit, result: "did it".into(), check: None, answers: vec![] }),
            wish: None,
        };
        server.board.ask(id, "agent".into(), question.clone(), Checkpoint::new("p")).unwrap();
        question.id
    };
    let first = ask("two\n");
    assert_eq!(say(&client.task(id).unwrap()), Say::Answer(first));
    client.answer(id, first, AnswerAction::Guide, Some("say three".into())).unwrap();
    let second = ask("three\n");
    assert!(client.merge(id, first, false).is_err(), "a closed question");
    assert!(client.changes(id).unwrap().diff.contains("+three"));
    client.merge(id, second, false).unwrap();
    let done = client.tasks(&["Done", "Archived"]).unwrap();
    assert_eq!((done.len(), done[0].result.as_deref()), (1, Some("did it")));
    assert!(client.tasks(&["Todo"]).unwrap().is_empty());

    let waiting = client.waiting("notes").unwrap().unwrap();
    assert_eq!(client.take_over("notes", &waiting.commit).unwrap().done, ["a"]);
    assert_eq!(std::fs::read_to_string(server.notes.join("a")).unwrap(), "three\n");
    assert!(client.waiting("notes").unwrap().is_none());

    client.logout().unwrap();
    assert_eq!(client.providers().unwrap_err(), Error::SignedOut);
    let mut viewer = connect(&me);
    viewer.login("vi", "pw-for-tests-1").unwrap();
    assert!(matches!(viewer.projects(), Err(Error::NotAllowed)));
    assert!(viewer.check_contract().is_ok());
}
