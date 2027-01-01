use crate::support::{build_claim, claim_for, issue_leaf, make_authority, new_env, spec_for, AGENT, NOW, SESSION, TENANT};
use crate::types::TestResult;
use remote_desktop::claim_check as desktop;
use remote_desktop::claim_model::Verification as DesktopVerification;
use remote_shell::claim_check as shell;
use remote_shell::claim_model::Verification;
use rustls_pki_types::CertificateDer;


const SPAN: u64 = 40;


const HALF_SPAN: u64 = 20;


fn both(env: &crate::support::Env) -> Result<(Verification, DesktopVerification), Box<dyn std::error::Error>> {
    let authority = vec![CertificateDer::from(env.authority.der.clone())];
    Ok((
        Verification {
            anchors: shell::trust_anchors(&authority)?,
            revocations: env.revocations.subscribe(),
        },
        DesktopVerification {
            anchors: desktop::trust_anchors(&authority)?,
            revocations: env.revocations.subscribe(),
        },
    ))
}


#[test]
fn the_copied_constants_agree_with_remote_desktop() -> TestResult {
    assert_eq!(shell::CLIENT_AUTH_OID, desktop::CLIENT_AUTH_OID);
    assert_eq!(shell::CLAIM_SKEW_SECONDS, remote_desktop::model::CLOCK_SKEW_SECONDS);
    assert_eq!(shell::CLAIM_WINDOW_SECONDS, agent_channel::model::DESKTOP_REPLY_SECONDS);
    Ok(())
}


#[test]
fn the_copied_window_agrees_with_remote_desktop_over_the_edges() -> TestResult {
    (0..SPAN).for_each(|offset| {
        let issued_at = NOW - HALF_SPAN + offset;
        assert_eq!(
            shell::within_window(issued_at, NOW),
            desktop::within_window(issued_at, NOW),
            "{issued_at}"
        );
    });
    Ok(())
}


#[test]
fn the_copied_chain_check_agrees_with_remote_desktop_on_every_leaf_kind() -> TestResult {
    let env = new_env()?;
    let (shell_side, desktop_side) = both(&env)?;
    let mut no_usage = spec_for(TENANT, AGENT);
    no_usage.client_auth = false;
    let mut expired = spec_for(TENANT, AGENT);
    expired.expired = true;
    let leaves = [
        issue_leaf(&env.authority, &spec_for(TENANT, AGENT))?,
        issue_leaf(&env.authority, &no_usage)?,
        issue_leaf(&env.authority, &expired)?,
        issue_leaf(&make_authority()?, &spec_for(TENANT, AGENT))?,
    ];
    leaves.iter().try_for_each(|leaf| -> TestResult {
        let der = CertificateDer::from(leaf.der.clone());
        assert_eq!(
            shell::leaf_chains(&shell_side, &der, NOW).is_ok(),
            desktop::leaf_chains(&desktop_side, &der, NOW).is_ok()
        );
        let built = build_claim(&claim_for(leaf, SESSION))?;
        assert!(shell::signature_holds(&der, &built.parsed).is_ok());
        Ok(())
    })
}


#[test]
fn the_copied_subject_grammar_agrees_with_remote_desktop() -> TestResult {
    ["acme.pc-1", "-x.pc-1", "acme.-pc", "acme", "acme.pc-1.x", "acme.", "Acme.pc-1"]
        .iter()
        .for_each(|tail| {
            assert_eq!(
                shell::parse_subject(&format!("shell.claim.{tail}")).is_ok(),
                desktop::parse_subject(&format!("desktop.claim.{tail}")).is_ok(),
                "{tail}"
            );
        });
    Ok(())
}
