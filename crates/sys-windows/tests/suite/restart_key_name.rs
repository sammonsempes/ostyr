use crate::types::TestResult;
use sys_windows::restart_key_name::{restart_key_path, RESTART_DIGEST_CHARS};
use sys_windows::types::SysmonReadError;


#[test]
fn the_digest_is_the_only_part_of_the_path_that_changes() -> TestResult {
    let digest = "0123456789abcdef".repeat(RESTART_DIGEST_CHARS / "0123456789abcdef".len());
    let path = restart_key_path(&digest)?;
    assert_eq!(
        path,
        r"SOFTWARE\OstyrRepair-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    assert_eq!(path.matches('\\').count(), 1, "one leaf, no parent of ours");
    Ok(())
}


#[test]
fn anything_but_sixty_four_lower_case_hexadecimal_digits_is_refused() -> TestResult {
    let end = |last: &str| format!("{}{last}", "a".repeat(RESTART_DIGEST_CHARS - last.len()));
    [
        String::new(),
        "a".repeat(RESTART_DIGEST_CHARS - 1),
        "a".repeat(RESTART_DIGEST_CHARS + 1),
        end("A"),
        end("F"),
        end("g"),
        end("`"),
        end("/"),
        end(":"),
        end("\\"),
        end(r"\x"),
        end("\0"),
        end("\u{e9}"),
    ]
    .iter()
    .for_each(|digest| {
        let refused = restart_key_path(digest);
        assert!(
            matches!(refused, Err(SysmonReadError::BadName { what: "restart key digest" })),
            "{digest:?}"
        );
    });
    Ok(())
}
