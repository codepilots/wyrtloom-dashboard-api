use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde::de::DeserializeOwned;
use serde::Serialize;
use uuid::Uuid;
use wyrtloom_core::frontend::ProviderInfo;
use wyrtloom_core::kanban::Task;
use wyrtloom_core::logger::CallLog;
use wyrtloom_core::router::Offered;
use wyrtloom_core::skills::{Contents, FoundSkill, SkillChange, SkillDetail, UsedSkill};
use wyrtloom_core::types::SemVer;
use wyrtloom_core::workspace::{Changes, TakenOver};

use crate::contract::*;
use crate::{Identity, Request, Transport};

/// Why something did not work. The texts are for people, but come from the server: clean
/// them before showing them in a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// There was no answer, or none that makes sense.
    Lost(String),
    /// Not signed in, or no longer. From [`Client::login`]: a wrong name or password, or
    /// a server that does not know this client.
    SignedOut,
    /// The person lacks the role for it.
    NotAllowed,
    /// The server refused it and says why.
    Refused { status: u16, why: String },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lost(why) => f.write_str(why),
            Self::SignedOut => f.write_str("you are not signed in"),
            Self::NotAllowed => f.write_str("you lack the role for this"),
            Self::Refused { why, .. } => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

pub struct Client<T> {
    transport: T,
    identity: Identity,
    /// Kept in memory only.
    token: Option<String>,
}

type Result<A> = std::result::Result<A, Error>;

impl<T: Transport> Client<T> {
    pub fn new(transport: T, identity: Identity) -> Self {
        Self { transport, identity, token: None }
    }

    /// Make the server know this client. The key can be used once, and is not kept.
    pub fn enroll(&self, key: &str, client_name: &str) -> Result<()> {
        let body = EnrollBody {
            api_key: key.trim().into(),
            client_name: client_name.into(),
            public_key_b64: base64::engine::general_purpose::STANDARD.encode(self.identity.public_key()),
        };
        let body = to_json(&body)?;
        self.send(Request { method: "POST", path: "/api/enroll".into(), headers: vec![], body }).map(drop)
    }

    pub fn login(&mut self, username: &str, password: &str) -> Result<()> {
        self.token = None;
        let body = LoginBody { username: username.into(), password: password.into() };
        let session: Session = self.call("POST", "/api/login", Some(&body))?;
        self.token = Some(session.token);
        Ok(())
    }

    pub fn logout(&mut self) -> Result<()> {
        let left = self.act("POST", "/api/logout", NOTHING);
        self.token = None;
        left
    }

    /// What the server speaks, or why this client cannot talk to it.
    pub fn check_contract(&self) -> Result<SemVer> {
        let theirs = match self.call::<Contract>("GET", "/api/contract", NOTHING) {
            Ok(c) => c.version,
            // From before it could tell.
            Err(Error::Refused { status: 404, .. }) => return Ok(version()),
            Err(e) => return Err(e),
        };
        if theirs.is_compatible_with(&version()) {
            return Ok(theirs);
        }
        Err(Error::Lost(format!("the server speaks version {theirs} of its language and this program {}; update the older one", version())))
    }

    pub fn task(&self, id: Uuid) -> Result<Task> {
        self.call("GET", &format!("/api/tasks/{id}"), NOTHING)
    }

    /// Every card, or those in `states`.
    pub fn tasks(&self, states: &[&str]) -> Result<Vec<Task>> {
        let query = if states.is_empty() { String::new() } else { format!("?states={}", states.join("%2C")) };
        let board: Board = self.call("GET", &format!("/api/board{query}"), NOTHING)?;
        Ok(board.columns.into_values().flatten().collect())
    }

    pub fn create_task(&self, task: &CreateTaskBody) -> Result<Uuid> {
        self.call::<Created>("POST", "/api/tasks", Some(task)).map(|c| c.id)
    }

    pub fn execute(&self, id: Uuid, prompt: Option<String>) -> Result<()> {
        self.act("POST", &format!("/api/tasks/{id}/execute"), Some(&ExecuteTaskBody { prompt, when_ready: false }))
    }

    pub fn answer(&self, id: Uuid, question_id: Uuid, action: AnswerAction, text: Option<String>) -> Result<()> {
        self.act("POST", &format!("/api/tasks/{id}/answer"), Some(&AnswerTaskBody { question_id, action, text }))
    }

    pub fn continue_task(&self, id: Uuid, text: Option<String>) -> Result<()> {
        self.act("POST", &format!("/api/tasks/{id}/continue"), Some(&ContinueTaskBody { text }))
    }

    pub fn cancel(&self, id: Uuid) -> Result<()> {
        self.act("POST", &format!("/api/tasks/{id}/cancel"), NOTHING)
    }

    pub fn changes(&self, id: Uuid) -> Result<Changes> {
        self.call("GET", &format!("/api/tasks/{id}/changes"), NOTHING)
    }

    pub fn calls(&self, id: Uuid) -> Result<Vec<CallLog>> {
        self.call::<Calls>("GET", &format!("/api/tasks/{id}/calls"), NOTHING).map(|c| c.calls)
    }

    /// `confirmed`: the person knows what a check found and wants it all the same.
    pub fn merge(&self, id: Uuid, question_id: Uuid, confirmed: bool) -> Result<()> {
        self.act("POST", &format!("/api/tasks/{id}/merge"), Some(&MergeTaskBody { question_id, confirmed }))
    }

    /// The first is the usual one.
    pub fn providers(&self) -> Result<Vec<ProviderInfo>> {
        self.call::<Providers>("GET", "/api/providers", NOTHING).map(|p| p.providers)
    }

    pub fn choose_provider(&self, id: Uuid, provider: Option<String>) -> Result<()> {
        self.act("PUT", &format!("/api/tasks/{id}/provider"), Some(&ProviderBody { provider }))
    }

    /// Of what the host has, cards can be given those that are on and have a version in use.
    pub fn skills(&self) -> Result<Skills> {
        self.call("GET", "/api/skills", NOTHING)
    }

    pub fn skill(&self, name: &str) -> Result<SkillDetail> {
        self.call("GET", &format!("/api/skills/{}", encoded(name)), NOTHING)
    }

    pub fn skill_files(&self, name: &str, checksum: &str) -> Result<Contents> {
        let path = format!("/api/skills/{}/versions/{}", encoded(name), encoded(checksum));
        self.call::<SkillFiles>("GET", &path, NOTHING).map(|f| f.files)
    }

    /// How cards went with it.
    pub fn skill_record(&self, name: &str) -> Result<SkillRuns> {
        self.call("GET", &format!("/api/skills/{}/record", encoded(name)), NOTHING)
    }

    /// Needs the role Admin, as does all that follows but choosing.
    pub fn find_skills(&self) -> Result<Vec<FoundSkill>> {
        self.call::<FoundSkills>("POST", "/api/skill-folders/look", NOTHING).map(|f| f.found)
    }

    pub fn take_in_skill(&self, path: &str) -> Result<UsedSkill> {
        self.call("POST", "/api/skill-folders/take-in", Some(&TakeInSkillBody { path: path.into() }))
    }

    /// `text` is a whole `SKILL.md`. It then waits for a yes.
    pub fn write_skill(&self, text: &str) -> Result<UsedSkill> {
        self.call("POST", "/api/skills", Some(&WriteSkillBody { text: text.into() }))
    }

    /// Also to go back to an earlier version.
    pub fn accept_skill(&self, name: &str, checksum: &str, confirmed: bool) -> Result<()> {
        let body = AcceptSkillBody { checksum: checksum.into(), confirmed };
        self.act("POST", &format!("/api/skills/{}/accept", encoded(name)), Some(&body))
    }

    pub fn refuse_skill(&self, name: &str, checksum: &str) -> Result<()> {
        let body = RefuseSkillBody { checksum: checksum.into() };
        self.act("POST", &format!("/api/skills/{}/refuse", encoded(name)), Some(&body))
    }

    /// Where skills can be looked for on the web.
    pub fn skill_sources(&self) -> Result<Vec<SkillSourceInfo>> {
        self.call::<SkillSources>("GET", "/api/skill-sources", NOTHING).map(|s| s.sources)
    }

    /// Look for skills in one of them. `text` may be sent there.
    pub fn search_skills(&self, source: &str, text: &str) -> Result<Vec<wyrtloom_core::skill_source::OnlineSkill>> {
        let path = format!("/api/skill-sources/{}/search", encoded(source));
        self.call::<OnlineSkills>("POST", &path, Some(&SearchSkillsBody { text: text.into() })).map(|f| f.found)
    }

    /// Download a skill that was found. It then waits for a yes.
    pub fn download_skill(&self, source: &str, id: &str) -> Result<UsedSkill> {
        let path = format!("/api/skill-sources/{}/take-in", encoded(source));
        self.call("POST", &path, Some(&DownloadSkillBody { id: id.into() }))
    }

    /// What checks skills, and how it did in its test.
    pub fn skill_checks(&self) -> Result<SkillChecksInfo> {
        self.call("GET", "/api/skill-checks", NOTHING)
    }

    /// Start that test. It calls a model for each of its skills.
    pub fn test_skill_checks(&self) -> Result<()> {
        self.act("POST", "/api/skill-checks/test", NOTHING)
    }

    /// Have a version checked again soon.
    pub fn check_skill(&self, name: &str, checksum: &str) -> Result<()> {
        let body = CheckSkillBody { checksum: checksum.into() };
        self.act("POST", &format!("/api/skills/{}/check", encoded(name)), Some(&body))
    }

    pub fn change_skill(&self, name: &str, change: &SkillChange) -> Result<()> {
        self.act("PATCH", &format!("/api/skills/{}", encoded(name)), Some(change))
    }

    /// `None` leaves it open. An empty list: no skills.
    pub fn choose_skills(&self, id: Uuid, skills: Option<Vec<String>>) -> Result<()> {
        self.act("PUT", &format!("/api/tasks/{id}/skills"), Some(&SkillsBody { skills }))
    }

    pub fn project_names(&self) -> Result<Vec<String>> {
        self.call::<ProjectNames>("GET", "/api/projects", NOTHING).map(|p| p.projects)
    }

    /// With their folders. Needs the role Admin.
    pub fn projects(&self) -> Result<Workspaces> {
        self.call("GET", "/api/workspace", NOTHING)
    }

    /// What could be done with a folder, the best first. Changes nothing.
    pub fn project_offers(&self, source: &str) -> Result<Vec<Offered>> {
        self.call::<Offers>("POST", "/api/workspace/offers", Some(&OffersBody { source: source.into() })).map(|o| o.offers)
    }

    pub fn add_project(&self, project: &ChosenProject) -> Result<()> {
        self.act("POST", "/api/projects", Some(project))
    }

    /// Merged work that is not in the person's folder yet.
    pub fn waiting(&self, project: &str) -> Result<Option<Changes>> {
        self.call::<Waiting>("GET", &format!("/api/projects/{}/waiting", encoded(project)), NOTHING).map(|w| w.changes)
    }

    pub fn take_over(&self, project: &str, commit: &str) -> Result<TakenOver> {
        let body = TakeOverBody { commit: commit.into() };
        self.call("POST", &format!("/api/projects/{}/take-over", encoded(project)), Some(&body))
    }

    /// Any request. `path` starts with `/api/`, with its query encoded.
    pub fn call<A: DeserializeOwned>(&self, method: &'static str, path: &str, body: Option<&impl Serialize>) -> Result<A> {
        let answer = self.signed(method, path, body)?;
        serde_json::from_slice(&answer).map_err(|_| Error::Lost("the server's answer makes no sense to this program".into()))
    }

    fn act(&self, method: &'static str, path: &str, body: Option<&impl Serialize>) -> Result<()> {
        self.signed(method, path, body).map(drop)
    }

    fn signed(&self, method: &'static str, path: &str, body: Option<&impl Serialize>) -> Result<Vec<u8>> {
        let body = body.map_or(Ok(vec![]), to_json)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        let mut headers = self.identity.sign(method, path, &body, now);
        if let Some(token) = &self.token {
            headers.push(("authorization", format!("Bearer {token}")));
        }
        self.send(Request { method, path: path.into(), headers, body })
    }

    fn send(&self, request: Request) -> Result<Vec<u8>> {
        let answer = self.transport.send(request).map_err(Error::Lost)?;
        match answer.status {
            200..=299 => Ok(answer.body),
            401 => Err(Error::SignedOut),
            403 => Err(Error::NotAllowed),
            status => {
                let said: Option<serde_json::Value> = serde_json::from_slice(&answer.body).ok();
                let why = said.as_ref().and_then(|v| v["error"].as_str()).map(str::to_string);
                Err(Error::Refused { status, why: why.unwrap_or_else(|| format!("the server refused it ({status})")) })
            }
        }
    }
}

const NOTHING: Option<&()> = None;

fn to_json(body: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(body).map_err(|_| Error::Lost("this cannot be sent".into()))
}

/// A name as one step of a path.
fn encoded(name: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
    name.bytes().map(|b| if plain(b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;

    fn client(status: u16, body: &'static str) -> Client<impl Transport> {
        let answer = move |_: Request| Ok(Response { status, body: body.into() });
        Client::new(answer, Identity::generate())
    }

    #[test]
    fn errors_say_what_a_client_can_do_about_them() {
        assert_eq!(client(401, "").providers().unwrap_err(), Error::SignedOut);
        assert_eq!(client(403, "").providers().unwrap_err(), Error::NotAllowed);
        let said = client(409, r#"{"error":"no"}"#).providers().unwrap_err();
        assert_eq!(said, Error::Refused { status: 409, why: "no".into() });
        assert!(matches!(client(200, "<html>").providers(), Err(Error::Lost(_))));
    }

    #[test]
    fn a_server_must_speak_the_same_language() {
        let speaks = |body| client(200, body).check_contract().is_ok();
        assert!(speaks(r#"{"contract":"wyrtloom.http","version":{"major":1,"minor":7,"patch":0}}"#));
        assert!(!speaks(r#"{"contract":"wyrtloom.http","version":{"major":2,"minor":0,"patch":0}}"#));
        // One that cannot tell is from before the first change.
        assert!(client(404, "").check_contract().is_ok());
    }

    #[test]
    fn a_name_stays_one_step_of_a_path() {
        assert_eq!(encoded("a-b_c.9"), "a-b_c.9");
        assert_eq!(encoded("a/../b?c"), "a%2F..%2Fb%3Fc");
    }
}
