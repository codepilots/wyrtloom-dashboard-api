//! What a person can do with a card, so that not every client has to work it out. The
//! server still decides.

use uuid::Uuid;
use wyrtloom_core::kanban::{Task, TaskState};

/// What becomes of something a person says to a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Say {
    /// It answers the open question.
    Answer(Uuid),
    /// The conversation goes on with it.
    Continue,
    /// There is no conversation to go on with: it starts a run.
    Run,
    /// The card is at work and cannot hear it.
    Busy,
    /// The card is finished for good. Start another one.
    Over,
}

/// Whether the card may change without anyone touching it.
pub fn is_pending(task: &Task) -> bool {
    task.run_requested || task.state == TaskState::Running || !task.waiting_for.is_empty() || task.run_when_ready
}

pub fn say(task: &Task) -> Say {
    if is_pending(task) {
        return Say::Busy;
    }
    match &task.question {
        Some(q) if q.can_retry => return Say::Answer(q.id),
        _ => {}
    }
    if task.can_continue {
        return Say::Continue;
    }
    match task.state {
        TaskState::Done | TaskState::Archived => Say::Over,
        _ => Say::Run,
    }
}

/// Whether it can be stopped or taken back.
pub fn can_cancel(task: &Task) -> bool {
    (task.state == TaskState::Running && !task.stopping)
        || !task.waiting_for.is_empty()
        || task.run_when_ready
        || (task.run_requested && task.state == TaskState::Ready)
}

/// What people have said to a card since it last started over, oldest first. Its answers in
/// between are only in the calls.
pub fn said(task: &Task) -> Vec<&str> {
    let person = task.history.iter().filter(|h| h.actor.starts_with("human:"));
    let replies = person.filter_map(|h| {
        let note = h.reason.as_deref()?;
        let text = note.strip_prefix("answered: ").or_else(|| note.strip_prefix("continued: "))?;
        (text != "retry").then_some(text)
    });
    task.prompt.as_deref().into_iter().chain(replies).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(more: serde_json::Value) -> Task {
        let mut card = serde_json::json!({
            "id": Uuid::nil(), "title": "t", "state": "Blocked", "actor": null, "depends_on": [], "block_reason": null,
            "history": [], "created_at": "2026-12-13T10:00:00Z",
        });
        card.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        serde_json::from_value(card).unwrap()
    }

    #[test]
    fn what_becomes_of_words_depends_on_the_card() {
        let asks = |can_retry| serde_json::json!({ "id": Uuid::nil(), "reason": "?", "can_retry": can_retry, "asked_at": "2026-12-13T10:00:00Z" });
        let said = |more| say(&card(more));
        use serde_json::json;
        assert_eq!(said(json!({})), Say::Run);
        assert_eq!(said(json!({ "question": asks(true), "can_continue": true })), Say::Answer(Uuid::nil()));
        assert_eq!(said(json!({ "question": asks(false), "can_continue": true })), Say::Continue);
        assert_eq!(said(json!({ "state": "Done", "can_continue": true })), Say::Continue);
        assert_eq!(said(json!({ "state": "Done" })), Say::Over);
        for busy in [json!({ "state": "Running" }), json!({ "run_requested": true }), json!({ "waiting_for": [Uuid::nil()] }), json!({ "run_when_ready": true })] {
            assert_eq!(said(busy), Say::Busy);
        }
    }

    #[test]
    fn only_people_count_as_having_said_something() {
        let note = |actor: &str, reason: &str| serde_json::json!({ "from": "Blocked", "to": "Todo", "actor": actor, "at": "2026-12-13T10:00:00Z", "reason": reason });
        let history = [
            note("human:ada", "run requested"),
            note("human:ada", "answered: red"),
            note("agent:worker", "answered: approve it"),
            note("human:ada", "answered: retry"),
            note("human:ada", "continued: now blue"),
        ];
        let card = card(serde_json::json!({ "prompt": "paint", "history": history }));
        assert_eq!(said(&card), ["paint", "red", "now blue"]);
    }
}
