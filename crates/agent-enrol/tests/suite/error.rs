use agent_enrol::error::{CliError, EnrolError};
use std::error::Error;


#[test]
fn every_error_text_is_fixed_and_holds_no_input() -> Result<(), Box<dyn Error>> {
    let enrol = [
        (EnrolError::InvalidTenant, "the tenant name is refused"),
        (EnrolError::InvalidTtl, "the code lifetime is outside the allowed range"),
        (EnrolError::InvalidClaim, "the claim time is outside the allowed range"),
        (EnrolError::InvalidAgentId, "the agent id is refused"),
        (EnrolError::InvalidSerial, "the certificate serial is refused"),
        (
            EnrolError::TenantFull,
            "the tenant already holds the maximum number of open enrolment codes",
        ),
        (EnrolError::NotUsable, "the enrolment code is not usable"),
        (EnrolError::ClaimLost, "the claim ended before the code was spent"),
        (EnrolError::Range, "a stored or computed number is out of range"),
    ];
    enrol.iter().for_each(|(error, text)| assert_eq!(error.to_string(), *text));
    let cli = [
        (
            CliError::Usage,
            "usage: ostyr-agent-enrol [--settings <file>] issue-code <tenant> [--ttl <minutes>]",
        ),
        (CliError::Tenant, "the tenant name is refused"),
        (CliError::Ttl, "--ttl is an integer from 1 to 1440 minutes"),
        (CliError::CaFile, "ca_file must hold exactly one PEM certificate"),
    ];
    cli.iter().for_each(|(error, text)| assert_eq!(error.to_string(), *text));
    Ok(())
}
