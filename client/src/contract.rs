//! What is sent to the API and what it answers. The server reads the same types, so a
//! client made with them cannot drift from it. Nothing here is meant for one client only.
//!
//! Cards, changes and calls are the core's own types.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wyrtloom_core::frontend::ProviderInfo;
use wyrtloom_core::kanban::{Task, TaskState, Work};
use wyrtloom_core::logger::CallLog;
use wyrtloom_core::router::Offered;
use wyrtloom_core::settings::Values;
use wyrtloom_core::skill_source::OnlineSkill;
use wyrtloom_core::skill_watch::ChecksStatus;
use wyrtloom_core::record::{Judgement, RunRecord, SkillRecord};
use wyrtloom_core::skills::{Contents, FoundSkill, SkillInfo};
use wyrtloom_core::types::SemVer;
use wyrtloom_core::workspace::{Changes, Project};

pub const CONTRACT: &str = "wyrtloom.http";

/// Additions raise the middle number. Anything that breaks a client raises the first.
pub fn version() -> SemVer {
    SemVer::new(1, 5, 0)
}

/// `GET /api/contract`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contract {
    pub contract: String,
    pub version: SemVer,
}

// No Debug for these two: they hold secrets.
#[derive(Serialize, Deserialize)]
pub struct EnrollBody {
    pub api_key: String,
    pub client_name: String,
    pub public_key_b64: String,
}

#[derive(Serialize, Deserialize)]
pub struct LoginBody {
    pub username: String,
    pub password: String,
}

#[derive(Serialize, Deserialize)]
pub struct Session {
    pub token: String,
    pub exp_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTaskBody {
    pub title: String,
    #[serde(default)]
    pub depends_on: Vec<Uuid>,
    /// Project files the task works on, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work: Option<Work>,
    /// One of `GET /api/providers`. The usual one if left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Names from `GET /api/skills`. Left out: nobody has chosen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skills: Option<Vec<String>>,
}

/// `PUT /api/tasks/:id/skills`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillsBody {
    /// None in the list: no skills. `null`: nobody has chosen.
    pub skills: Option<Vec<String>>,
}

/// `GET /api/skills`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Skills {
    /// Whether the host keeps skills at all.
    pub on: bool,
    pub skills: Vec<SkillInfo>,
}

/// `GET /api/skills/:name/versions/:checksum`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillFiles {
    /// By path. `null` for a file that is not text.
    pub files: Contents,
}

/// `GET /api/skills/:name/record`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillRuns {
    pub record: SkillRecord,
    /// The newest runs whose agent had it.
    pub runs: Vec<SkillRun>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillRun {
    /// Of the card. `None` if it is not there any more.
    pub title: Option<String>,
    pub judgement: Judgement,
    pub run: RunRecord,
}

/// `POST /api/skill-folders/look`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoundSkills {
    pub found: Vec<FoundSkill>,
}

/// `POST /api/skill-folders/take-in`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TakeInSkillBody {
    pub path: String,
}

/// `POST /api/skills`: the whole `SKILL.md`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteSkillBody {
    pub text: String,
}

/// `POST /api/skills/:name/accept`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptSkillBody {
    pub checksum: String,
    /// That the person has seen what should be looked at first.
    #[serde(default)]
    pub confirmed: bool,
}

/// `GET /api/skill-sources`: where skills can be looked for on the web.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillSources {
    pub sources: Vec<SkillSourceInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillSourceInfo {
    pub name: String,
    /// For people.
    pub title: String,
}

/// `POST /api/skill-sources/:name/search`. The text may be sent to the source.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchSkillsBody {
    pub text: String,
}

/// All texts in it are strangers'.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OnlineSkills {
    pub found: Vec<OnlineSkill>,
}

/// `POST /api/skill-sources/:name/take-in`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadSkillBody {
    /// Of a skill that was found.
    pub id: String,
}

/// `GET /api/skill-checks`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillChecksInfo {
    /// Whether anything checks skills.
    pub on: bool,
    #[serde(flatten)]
    pub status: ChecksStatus,
}

/// `POST /api/skills/:name/check`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSkillBody {
    pub checksum: String,
}

/// `POST /api/skills/:name/refuse`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefuseSkillBody {
    pub checksum: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderBody {
    /// `null` for the usual one.
    pub provider: Option<String>,
}

/// A project's details. Its name is not among them: cards refer to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditProjectBody {
    pub path: String,
    /// Replace those it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Values>,
    /// From pages that only know Git: changes this one setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelOffersBody {
    /// Left out, every provider that is set up is asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OffersBody {
    /// A folder or an address.
    pub source: String,
}

/// A project as chosen from the offers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChosenProject {
    pub name: String,
    pub source: String,
    pub workspace: String,
    #[serde(default)]
    pub settings: Values,
    /// What the plugin said it will do, word for word.
    pub agreed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AddProjectBody {
    Chosen(ChosenProject),
    /// From pages that know no offers, and from scripts.
    Plain(Project),
}

/// Names the version, so that only what was shown gets into the folder.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TakeOverBody {
    pub commit: String,
}

/// Names the question, so that only the changes that were shown are merged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeTaskBody {
    pub question_id: Uuid,
    /// That the person knows what a check found and wants to merge all the same.
    #[serde(default)]
    pub confirmed: bool,
}

/// Optional override for the user prompt when running a task. When omitted,
/// the task's own title is used as the prompt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteTaskBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// If dependencies are unfinished, run once they are done instead of refusing.
    #[serde(default)]
    pub when_ready: bool,
}

/// A person's answer to a blocked agent. `text` goes with `guide` only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerTaskBody {
    pub question_id: Uuid,
    pub action: AnswerAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContinueTaskBody {
    /// Guidance for the agent, if there is any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitionBody {
    pub to: TaskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockBody {
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnswerAction {
    Guide,
    Retry,
    Skip,
    Stop,
    /// Create and run the cards of the plan the question carries.
    Approve,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Created {
    pub id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Board {
    pub columns: std::collections::BTreeMap<String, Vec<Task>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Providers {
    /// The first is the usual one.
    pub providers: Vec<ProviderInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectNames {
    pub projects: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Offers {
    pub offers: Vec<Offered>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Calls {
    pub calls: Vec<CallLog>,
}

/// `GET /api/projects/:name/waiting`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Waiting {
    pub changes: Option<Changes>,
}

/// `GET /api/workspace`, as far as a client needs it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Workspaces {
    pub enabled: bool,
    pub projects: Vec<ProjectInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectInfo {
    pub name: String,
    pub path: String,
    /// Why it cannot be used, if so.
    #[serde(default)]
    pub off: Option<String>,
    /// Files of merged work that are not in the folder yet.
    #[serde(default)]
    pub waiting: usize,
    /// Whether cards can use it now.
    #[serde(default)]
    pub active: bool,
}
