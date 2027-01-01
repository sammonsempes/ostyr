use sys_windows::shell_token::open_named_shell_token;
use sys_windows::shell_token_types::ShellTokenError;


#[test]
fn an_account_that_does_not_exist_is_refused_before_any_logon() -> Result<(), Box<dyn std::error::Error>> {
    let name = format!("ostyr-absent-{}", std::process::id());
    let result = open_named_shell_token(&name);
    assert!(matches!(
        result,
        Err(ShellTokenError::Account {
            reason: "the account does not exist on this machine"
        })
    ));
    Ok(())
}


#[test]
fn a_built_in_account_name_is_refused_by_name() -> Result<(), Box<dyn std::error::Error>> {
    let result = open_named_shell_token("Guest");
    assert!(
        matches!(
            result,
            Err(ShellTokenError::Account {
                reason: "a built-in account"
            })
        ),
        "{result:?}"
    );
    Ok(())
}
