use crate::access_api_model::Caller;
use core_api::mfa_step_up::{StepUpChallenge, StepUpProof};
use serde::Serialize;
use std::net::IpAddr;
use utoipa::ToSchema;


/// Which half of the ceremony a route runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Begin,
    Complete,
}


/// What one step-up request knows: the caller of the access routes, the bearer text for the session binding and the edge's client address.
#[derive(Clone)]
pub struct StepUpInput {
    pub caller: Caller,
    pub bearer: Option<String>,
    pub peer: IpAddr,
}


/// What core-api answered: a challenge to sign, or the proof it stored.
pub enum Done {
    Begun(StepUpChallenge),
    Completed(StepUpProof),
}


/// The `publicKey` options of the browser: never a credential id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct PublicKeyView {
    pub challenge: String,
    #[serde(rename = "rpId")]
    pub rp_id: String,
    pub timeout: u32,
    #[serde(rename = "userVerification")]
    pub user_verification: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OptionsView {
    #[serde(rename = "publicKey")]
    pub public_key: PublicKeyView,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct BegunView {
    pub request_id: String,
    pub options: OptionsView,
}


/// Never the tenant or the subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct CompletedView {
    pub request_id: String,
    pub verified_at: String,
}
