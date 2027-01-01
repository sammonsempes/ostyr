use crate::issue::Issued;
use crate::key::Role;
use crate::order::PublishRefusal;
use agent_command::error::{ActionError, SignError};
use agent_command::types::BoxError;
use core_config::secret_file::SecretFileError;
use core_pg::error::PgError;
use std::io;
use thiserror::Error;


/// Why the key of a role cannot sign now; fixed texts, no key material.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum KeyRefusal {
    #[error("the key id is not in the keys file")]
    UnknownKey,
    #[error("the keys file lists another public key under the key id")]
    PublicKeyMismatch,
    #[error("the key is not of the class of its role")]
    WrongClass,
    #[error("the key is not scoped to exactly the actions of its role")]
    WrongScope,
    #[error("the key is revoked")]
    Revoked,
    #[error("the key is not valid yet")]
    NotYetValid,
    #[error("the key does not stay valid for a whole envelope lifetime")]
    ExpiresTooSoon,
}


/// A seed or key refusal names the setting, never the bytes.
#[derive(Debug, Error)]
pub enum PairError {
    #[error("{0} cannot be opened")]
    Open(Role, #[source] SecretFileError),
    #[error("{0} cannot be read")]
    Read(Role, #[source] io::Error),
    #[error("{0} is not 64 lowercase hex characters and an optional newline")]
    Format(Role),
    #[error("commands.key_id does not name a usable key for its role")]
    Key(#[source] KeyRefusal),
}


/// One error for the start checks and for an issue; no variant carries a path, a seed, an envelope or a peer byte.
#[derive(Debug, Error)]
pub enum IssueError {
    #[error("the agent id is refused")]
    InvalidAgent,
    #[error("the tenant is refused as a subject token")]
    InvalidTenant,
    #[error("the action payload is refused")]
    InvalidAction(#[source] ActionError),
    #[error("no signing key is configured for this action")]
    NoKey,
    #[error("the signed order exceeds the size cap")]
    OrderTooLarge,
    #[error("the order was issued and committed but not confirmed delivered: {refusal}")]
    Publish {
        issued: Box<Issued>,
        #[source]
        refusal: PublishRefusal,
    },
    #[error("the signing key is unusable")]
    KeyUnusable(#[source] KeyRefusal),
    #[error("too many commands of this class are unconfirmed for this agent")]
    SequenceGap,
    #[error("the tenant already has the maximum number of agents")]
    AgentLimit,
    #[error("a stored or computed number is out of range")]
    Range,
    #[error("the tenant holds more sequence rows than the maximum, no number is raised")]
    TooManyRows,
    #[error("the database refused: {0}")]
    Pg(#[from] PgError),
    #[error("cannot sign: {0}")]
    Sign(#[from] SignError),
    #[error("cannot draw random bytes: {0}")]
    Random(#[from] getrandom::Error),
    #[error("the publish hook refused")]
    Hook(#[source] BoxError),
}
