use crate::fixture::{call, empty_permits, fixture_with_approver, login, planted_session, semaphores_of, ANALYST, APPROVER};
use crate::types::TestResult;
use axum::body::Body;
use axum::http::StatusCode;
use core_api::routes::route_key;
use core_auth::rbac::{PERMISSION_COMMAND_CHANGE_POLICY, PERMISSION_COMMAND_UPDATE};
use platform::merge::{merge_access, module_access, module_document};
use platform::model::Module;
use remote_shell::access_api::{
    COMMAND_APPROVE_PATH, COMMAND_PENDING_PATH, DESKTOP_APPROVE_PATH, DESKTOP_PATH, DESKTOP_PENDING_PATH, SHELL_APPROVE_PATH, SHELL_PATH,
    SHELL_PENDING_PATH,
};
use remote_shell::open::{
    PERMISSION_COMMAND_APPROVE, PERMISSION_REMOTE_DESKTOP_APPROVE, PERMISSION_REMOTE_DESKTOP_OPEN, PERMISSION_REMOTE_SHELL_APPROVE,
    PERMISSION_REMOTE_SHELL_OPEN,
};
use remote_shell::step_up_api::{
    COMMAND_CHANGE_POLICY_STEP_UP_BEGIN_PATH, COMMAND_CHANGE_POLICY_STEP_UP_COMPLETE_PATH, COMMAND_UPDATE_STEP_UP_BEGIN_PATH,
    COMMAND_UPDATE_STEP_UP_COMPLETE_PATH, DESKTOP_STEP_UP_BEGIN_PATH, DESKTOP_STEP_UP_COMPLETE_PATH, SHELL_STEP_UP_BEGIN_PATH,
    SHELL_STEP_UP_COMPLETE_PATH,
};


const SELECTED: &str = "remote_shell";


const UNSELECTED: &str = "alerts,cases";


const ROUTES: [(&str, &str, &str); 16] = [
    ("POST", SHELL_PATH, PERMISSION_REMOTE_SHELL_OPEN),
    ("POST", SHELL_APPROVE_PATH, PERMISSION_REMOTE_SHELL_APPROVE),
    ("GET", SHELL_PENDING_PATH, PERMISSION_REMOTE_SHELL_APPROVE),
    ("POST", DESKTOP_PATH, PERMISSION_REMOTE_DESKTOP_OPEN),
    ("POST", DESKTOP_APPROVE_PATH, PERMISSION_REMOTE_DESKTOP_APPROVE),
    ("GET", DESKTOP_PENDING_PATH, PERMISSION_REMOTE_DESKTOP_APPROVE),
    ("POST", COMMAND_APPROVE_PATH, PERMISSION_COMMAND_APPROVE),
    ("GET", COMMAND_PENDING_PATH, PERMISSION_COMMAND_APPROVE),
    ("POST", SHELL_STEP_UP_BEGIN_PATH, PERMISSION_REMOTE_SHELL_OPEN),
    ("POST", SHELL_STEP_UP_COMPLETE_PATH, PERMISSION_REMOTE_SHELL_OPEN),
    ("POST", DESKTOP_STEP_UP_BEGIN_PATH, PERMISSION_REMOTE_DESKTOP_OPEN),
    ("POST", DESKTOP_STEP_UP_COMPLETE_PATH, PERMISSION_REMOTE_DESKTOP_OPEN),
    ("POST", COMMAND_UPDATE_STEP_UP_BEGIN_PATH, PERMISSION_COMMAND_UPDATE),
    ("POST", COMMAND_UPDATE_STEP_UP_COMPLETE_PATH, PERMISSION_COMMAND_UPDATE),
    ("POST", COMMAND_CHANGE_POLICY_STEP_UP_BEGIN_PATH, PERMISSION_COMMAND_CHANGE_POLICY),
    ("POST", COMMAND_CHANGE_POLICY_STEP_UP_COMPLETE_PATH, PERMISSION_COMMAND_CHANGE_POLICY),
];


/// core-api admits 30 requests of one source a window.
const ROUTES_PER_FIXTURE: usize = 8;


const ALL_PERMISSIONS: [&str; 7] = [
    PERMISSION_REMOTE_SHELL_OPEN,
    PERMISSION_REMOTE_SHELL_APPROVE,
    PERMISSION_REMOTE_DESKTOP_OPEN,
    PERMISSION_REMOTE_DESKTOP_APPROVE,
    PERMISSION_COMMAND_APPROVE,
    PERMISSION_COMMAND_UPDATE,
    PERMISSION_COMMAND_CHANGE_POLICY,
];


fn concrete(path: &str) -> String {
    path.replace("{id}", "0000000000000000000000000000000000000000000000000000000000000000")
}


async fn status(router: &axum::Router, method: &str, path: &str, token: Option<&str>) -> Result<StatusCode, crate::types::TestError> {
    Ok(call(router, method, &concrete(path), token, Body::from("{}")).await?.status())
}


#[test]
fn the_remote_shell_table_and_document_hold_the_access_routes() -> TestResult {
    let table = module_access(Module::RemoteShell);
    for (method, path, permission) in ROUTES {
        let rule = table.get(&route_key(method, path)).ok_or("route missing from the table")?;
        assert!(format!("{rule:?}").contains(permission), "{path}");
    }
    let document = serde_json::to_value(module_document(Module::RemoteShell))?;
    let paths = document.get("paths").ok_or("no paths")?;
    assert!(paths.get(SHELL_PENDING_PATH).is_some() && paths.get(COMMAND_PENDING_PATH).is_some());
    Ok(())
}


#[test]
fn the_access_routes_do_not_collide_with_the_commands_routes() -> TestResult {
    let merged = merge_access(vec![module_access(Module::RemoteShell), module_access(Module::Commands)])?;
    assert_eq!(
        merged.len(),
        module_access(Module::RemoteShell).len() + module_access(Module::Commands).len()
    );
    Ok(())
}


#[tokio::test]
async fn no_token_is_401_and_an_analyst_is_403() -> TestResult {
    for routes in ROUTES.chunks(ROUTES_PER_FIXTURE) {
        let fx = fixture_with_approver(SELECTED, &ALL_PERMISSIONS, &semaphores_of(SELECTED)?)?;
        let analyst = login(&fx.router, ANALYST).await?;
        for (method, path, _permission) in routes {
            assert_eq!(status(&fx.router, method, path, None).await?, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(status(&fx.router, method, path, Some(&analyst)).await?, StatusCode::FORBIDDEN, "{path}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_holder_of_the_permission_reaches_the_backend() -> TestResult {
    let fx = fixture_with_approver(SELECTED, &ALL_PERMISSIONS, &semaphores_of(SELECTED)?)?;
    let holder = planted_session(&fx, APPROVER);
    for (method, path, _permission) in ROUTES {
        let code = status(&fx.router, method, path, Some(&holder)).await?;
        let by_id = path.contains("{id}");
        assert!(
            code != StatusCode::UNAUTHORIZED && code != StatusCode::FORBIDDEN,
            "{method} {path} {code}"
        );
        assert!(by_id || code != StatusCode::NOT_FOUND, "{method} {path} {code}");
    }
    Ok(())
}


#[tokio::test]
async fn a_permission_of_another_kind_is_refused() -> TestResult {
    for withheld in ALL_PERMISSIONS {
        let others: Vec<&str> = ALL_PERMISSIONS.iter().copied().filter(|other| *other != withheld).collect();
        let fx = fixture_with_approver(SELECTED, &others, &semaphores_of(SELECTED)?)?;
        let holder = planted_session(&fx, APPROVER);
        for (method, path, _permission) in ROUTES.iter().filter(|(_method, _path, permission)| *permission == withheld) {
            assert_eq!(
                status(&fx.router, method, path, Some(&holder)).await?,
                StatusCode::FORBIDDEN,
                "{method} {path}"
            );
        }
    }
    Ok(())
}


#[tokio::test]
async fn an_unselected_module_leaves_every_access_path_denied() -> TestResult {
    for routes in ROUTES.chunks(ROUTES_PER_FIXTURE) {
        let fx = fixture_with_approver(UNSELECTED, &ALL_PERMISSIONS, &semaphores_of(UNSELECTED)?)?;
        let holder = planted_session(&fx, APPROVER);
        for (method, path, _permission) in routes {
            assert_eq!(status(&fx.router, method, path, None).await?, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(status(&fx.router, method, path, Some(&holder)).await?, StatusCode::FORBIDDEN, "{path}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_access_routes_share_the_module_semaphore() -> TestResult {
    let fx = fixture_with_approver(SELECTED, &ALL_PERMISSIONS, &empty_permits(SELECTED)?)?;
    let holder = planted_session(&fx, APPROVER);
    for path in [SHELL_PENDING_PATH, DESKTOP_PENDING_PATH, COMMAND_PENDING_PATH] {
        assert_eq!(
            status(&fx.router, "GET", path, Some(&holder)).await?,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    Ok(())
}
