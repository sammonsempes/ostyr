use crate::types::BoxError;
use core_audit::error::AuditError;
use ed25519_dalek::SignatureError;
use std::io;
use std::num::ParseIntError;
use std::path::PathBuf;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum CodecError {
    #[error("cannot decode: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("trailing bytes after the encoded value")]
    TrailingBytes,
}


/// Fixed texts: a refused package name is never echoed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ActionError {
    #[error("a named package selection must not be empty")]
    NoPackages,
    #[error("too many packages")]
    TooManyPackages,
    #[error("a package name is empty")]
    EmptyPackageName,
    #[error("a package name is too long")]
    PackageNameTooLong,
    #[error("a package name starts with a dash")]
    PackageNameLeadingDash,
    #[error("a package name holds a forbidden character")]
    PackageNameCharacter,
    #[error("the shell session id is invalid")]
    ShellSessionId,
    #[error("the shell asset is invalid")]
    ShellAsset,
    #[error("the shell ticket is invalid")]
    ShellTicket,
    #[error("the shell requester is invalid")]
    ShellRequester,
    #[error("too many shell approvers")]
    ShellTooManyApprovers,
    #[error("a shell approver is invalid")]
    ShellApprover,
    #[error("a shell approver is the requester")]
    ShellApproverIsRequester,
    #[error("a shell approver is listed twice")]
    ShellApproverDuplicate,
    #[error("the shell maximum duration is invalid")]
    ShellMaxSeconds,
    #[error("the shell idle timeout is invalid")]
    ShellIdleSeconds,
    #[error("the desktop session id is invalid")]
    DesktopSessionId,
    #[error("the desktop requester is invalid")]
    DesktopRequester,
    #[error("the desktop maximum duration is invalid")]
    DesktopMaxSeconds,
    #[error("the kill boot id is invalid")]
    KillBootId,
    #[error("the stop resume delay is invalid")]
    StopSeconds,
    #[error("the quarantine path is invalid")]
    QuarantinePath,
    #[error("the quarantine sha256 is invalid")]
    QuarantineSha256,
    #[error("the quarantine size is invalid")]
    QuarantineSize,
    #[error("the restore entry is invalid")]
    RestoreEntry,
    #[error("the restore sha256 is invalid")]
    RestoreSha256,
    #[error("the scan path is invalid")]
    ScanPath,
    #[error("the antimalware scan path is invalid")]
    AvScanPath,
    #[error("the update version is invalid")]
    UpdateVersion,
    #[error("the update sha256 is invalid")]
    UpdateSha256,
    #[error("the update size is invalid")]
    UpdateSize,
    #[error("the policy version is invalid")]
    PolicyVersion,
    #[error("the policy size is invalid")]
    PolicySize,
    #[error("the policy holds a forbidden character")]
    PolicyCharset,
    #[error("the deploy package name is invalid")]
    DeployPackageName,
    #[error("the deploy version is invalid")]
    DeployVersion,
    #[error("the deploy service name is invalid")]
    DeployService,
    #[error("the deploy settle time is invalid")]
    DeploySettleSeconds,
}


/// Every variant is a distinct refusal reason; none carries command parameters.
#[derive(Debug, Error)]
pub enum CommandError {
    #[error("malformed envelope or command: {0}")]
    Malformed(#[from] CodecError),
    #[error("unknown signing key")]
    UnknownKey,
    #[error("signing key is revoked")]
    KeyRevoked,
    #[error("signing key is outside its validity period")]
    KeyOutsideValidity,
    #[error("bad signature")]
    BadSignature,
    #[error("command is bound to another signing key")]
    KeyIdMismatch,
    #[error("command is bound to another key class")]
    KeyClassMismatch,
    #[error("command addressed to another agent")]
    WrongAgent,
    #[error("command addressed to another tenant")]
    WrongTenant,
    #[error("command expires at or before the time it is issued")]
    InvalidLifetime,
    #[error("command lifetime is longer than the maximum")]
    LifetimeTooLong,
    #[error("command is expired")]
    Expired,
    #[error("command is issued in the future beyond the clock skew")]
    IssuedInFuture,
    #[error("command issued before the sequence state was recreated")]
    IssuedBeforeStateReset,
    #[error("invalid action: {0}")]
    InvalidAction(#[from] ActionError),
    #[error("sensitive action signed by a routine key")]
    SensitiveActionNeedsSensitiveKey,
    #[error("sequence number is not greater than the last accepted one")]
    ReplayedSequence,
    #[error("sequence number jumps further than the allowed advance")]
    SequenceJump,
    #[error("action `{0}` is outside the scope of the signing key")]
    ActionOutOfScope(&'static str),
    #[error("cannot store the sequence number, command refused: {0}")]
    Store(#[source] io::Error),
}


#[derive(Debug, Error)]
pub enum SignError {
    #[error("cannot encode: {0}")]
    Encode(#[from] postcard::Error),
    #[error("the signer failed: {0}")]
    Signer(#[source] BoxError),
    #[error("invalid action: {0}")]
    Action(#[from] ActionError),
}


#[derive(Debug, Error)]
pub enum StoreError {
    #[error("{path}: cannot read the sequence: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{path}: the stored sequence is corrupt: {source}")]
    Corrupt {
        path: PathBuf,
        #[source]
        source: ParseIntError,
    },
    #[error("{path}: the state file has an unknown layout")]
    Layout { path: PathBuf },
    #[error("{path}: the state file is not private: {source}")]
    Insecure {
        path: PathBuf,
        #[source]
        source: AuditError,
    },
}


#[derive(Debug, Error)]
pub enum KeyFileError {
    #[error("key `{id}`: public key is not hexadecimal: {source}")]
    Hex {
        id: String,
        #[source]
        source: data_encoding::DecodeError,
    },
    #[error("key `{id}`: public key must be 32 bytes")]
    Length { id: String },
    #[error("key `{id}`: invalid public key: {source}")]
    PublicKey {
        id: String,
        #[source]
        source: SignatureError,
    },
    #[error("key `{id}`: weak public key (small order)")]
    WeakKey { id: String },
    #[error("key `{id}` appears twice")]
    Duplicate { id: String },
    #[error("public key of `{id}` is already listed under `{first}`")]
    DuplicatePublicKey { id: String, first: String },
    #[error("key `{id}`: not_before is after not_after")]
    Validity { id: String },
    #[error("key `{id}`: the actions list is empty")]
    ActionsEmpty { id: String },
    #[error("key `{id}`: the actions field is null")]
    ActionsNull { id: String },
    #[error("key `{id}`: routine key lists the sensitive action `{action}`")]
    ActionsSensitiveOnRoutine { id: String, action: String },
    #[error("key `{id}`: unknown action `{action}`")]
    ActionsUnknown { id: String, action: String },
    #[error("key `{id}`: action `{action}` is listed twice")]
    ActionsDuplicate { id: String, action: String },
    #[error("key `{id}`: an exclusive action must be the only action of its key")]
    ActionsExclusive { id: String },
}


#[derive(Debug, Error)]
pub enum CliError {
    #[error("usage: {0}")]
    Usage(&'static str),
    #[error("unknown action `{0}`")]
    UnknownAction(String),
    #[error("unknown key class `{0}`")]
    Class(String),
    #[error("invalid number")]
    Number,
    #[error("invalid hexadecimal: {0}")]
    Hex(#[from] data_encoding::DecodeError),
    #[error("invalid parameter: {0}")]
    Parameter(&'static str),
    #[error("invalid action: {0}")]
    Action(#[from] ActionError),
    #[error("seed must be 32 bytes")]
    Seed,
    #[error("invalid percent escape or text")]
    Percent,
    #[error(transparent)]
    Sign(#[from] SignError),
    #[error("cannot draw random bytes: {0}")]
    Random(#[from] getrandom::Error),
    #[error("cannot write: {0}")]
    Io(#[from] io::Error),
}


/// Fixed texts: no field of a claim or a reply is ever echoed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ClaimError {
    #[error("the claim is larger than the maximum")]
    TooLarge,
    #[error("the claim does not start with its tag")]
    Tag,
    #[error("a claim field has an invalid length")]
    FieldLength,
    #[error("the claim holds bytes after its signature")]
    TrailingBytes,
    #[error("the claim consent word is invalid")]
    Consent,
    #[error("the claim tenant is invalid")]
    Tenant,
    #[error("the claim agent is invalid")]
    Agent,
    #[error("the claim session id is invalid")]
    SessionId,
    #[error("the claim text is not UTF-8")]
    Text,
}


/// Every failure to open a grant is `Open`: the cause is never told apart.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SealError {
    #[error("cannot draw random bytes")]
    Random,
    #[error("the claim cannot be used: {0}")]
    Claim(#[from] ClaimError),
    #[error("the grant is invalid")]
    Grant,
    #[error("cannot seal the grant")]
    Seal,
    #[error("cannot open the grant")]
    Open,
}


#[derive(Debug, Error)]
pub enum ReplyError {
    #[error("the reply is larger than the maximum")]
    TooLarge,
    #[error("the reply does not start with its tag")]
    Tag,
    #[error("the reply is malformed: {0}")]
    Field(#[from] ClaimError),
    #[error("the reply signer failed")]
    Signer,
    #[error("the reply signature has the wrong length")]
    SignatureLength,
    #[error("the reply key is not the one of the order")]
    KeyId,
    #[error("the reply key is unknown")]
    UnknownKey,
    #[error("the reply key is refused: {0}")]
    Key(#[from] CommandError),
    #[error("the reply is not for this claim")]
    Mismatch,
    #[error("the reply is not for this session")]
    Session,
    #[error("the reply was issued outside the claim window")]
    IssuedAt,
}


/// Fixed texts: no frame byte, key or plaintext is ever echoed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("the shell identities are invalid: {0}")]
    Identity(#[from] ClaimError),
    #[error("a shell frame is too large")]
    TooLarge,
    #[error("a shell frame is out of sequence")]
    Sequence,
    #[error("a shell frame cannot be opened")]
    Open,
    #[error("the shell frame counts of the end do not match")]
    EndCounts,
    #[error("the shell key is exhausted")]
    Exhausted,
    #[error("the shell stream has ended")]
    Ended,
    #[error("the shell data size is invalid")]
    DataSize,
    #[error("the terminal size is invalid")]
    Resize,
    #[error("this frame kind cannot be sent in this direction")]
    WrongDirection,
    #[error("cannot seal the shell frame")]
    Seal,
    #[error("cannot derive the shell frame key")]
    Derive,
}
