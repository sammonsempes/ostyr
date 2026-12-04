use crate::error::ActionsError;
use crate::inventory::PROTOCOL_VERSION;
use serde::Serialize;
use std::io::Write;


pub const MAX_ACTIONS: usize = 16;


pub const ACTION_ID_CHARACTERS: usize = 32;


/// One declarative action; no device-provided text ever enters it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    Lock { id: String },
}


/// The action list the platform returns to a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Actions {
    #[serde(rename = "v")]
    pub version: u32,
    pub issued_at: i64,
    pub actions: Vec<Action>,
}


/// An action id: 32 lowercase hex characters.
pub fn id_is_valid(id: &str) -> bool {
    id.len() == ACTION_ID_CHARACTERS && id.chars().all(|character| matches!(character, '0'..='9' | 'a'..='f'))
}


/// The id of an action.
pub fn id_of(action: &Action) -> &str {
    match action {
        Action::Lock { id } => id,
    }
}


/// Checks the list (at most 16 actions, every id valid) and writes it as JSON.
pub fn actions_json<Output: Write>(writer: Output, issued_at: i64, actions: Vec<Action>) -> Result<(), ActionsError> {
    if actions.len() > MAX_ACTIONS {
        Err(ActionsError::TooManyActions { count: actions.len() })
    } else if actions.iter().any(|action| !id_is_valid(id_of(action))) {
        Err(ActionsError::BadActionId)
    } else {
        let list = Actions {
            version: PROTOCOL_VERSION,
            issued_at,
            actions,
        };
        serde_json::to_writer(writer, &list).map_err(ActionsError::Write)
    }
}
