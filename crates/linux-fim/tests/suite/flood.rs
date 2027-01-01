use crate::support::{role, DEFAULT_TABLE, LAST_INDEX, MMAP_FLAGS, ONE_SELECTOR};
use crate::types::TestResult;
use linux_fim::limits::default_limits;
use linux_fim::model::{Kprobe, KprobeArg, MatchArg, TracingPolicy, WatchKind};
use linux_fim::policy::{
    build_policies, flood_bounded, is_identity, kprobe, watch_selectors, HOOKS_BEFORE_PERMISSION, HOOKS_ON_CONTENTS, HOOK_MMAP, HOOK_OPEN,
    HOOK_UNLINK,
};
use linux_fim::roles::load_roles;
use std::error::Error;
use std::fs;


const MAX_ARGUMENTS_AND_FIELDS: usize = 5;


const EARLY_HOOKS: [&str; 12] = [
    "security_path_rename",
    "security_path_symlink",
    "security_path_link",
    "security_path_unlink",
    "security_path_rmdir",
    "security_path_mknod",
    "security_path_chmod",
    "security_path_chown",
    "security_inode_setxattr",
    "security_inode_removexattr",
    "security_inode_set_acl",
    "security_inode_remove_acl",
];


const CONTENT_HOOKS: [&str; 4] = [
    "security_file_permission",
    "security_path_truncate",
    "security_file_truncate",
    "security_mmap_file",
];


const MODE_POSITION: u32 = 3;


fn policies_of(name: &str) -> Result<Vec<TracingPolicy>, Box<dyn Error>> {
    let table = load_roles(&fs::read_to_string(DEFAULT_TABLE)?, &default_limits())?;
    let found = table.roles.iter().find(|role| role.name == name).ok_or("no such role")?;
    Ok(build_policies(found, &default_limits())?)
}


fn probes_of(name: &str) -> Result<Vec<(String, Kprobe)>, Box<dyn Error>> {
    Ok(policies_of(name)?
        .into_iter()
        .flat_map(|policy| {
            let title = policy.metadata.name;
            policy.spec.kprobes.into_iter().map(move |probe| (title.clone(), probe))
        })
        .collect())
}


fn task_field(arg_type: &str, field: &str) -> Vec<KprobeArg> {
    vec![KprobeArg {
        index: 0,
        arg_type: arg_type.to_string(),
        source: Some("current_task".to_string()),
        resolve: Some(field.to_string()),
    }]
}


fn must_be_zero() -> Vec<MatchArg> {
    vec![MatchArg {
        index: Some(0),
        args: Vec::new(),
        operator: "Equal".to_string(),
        values: vec!["0".to_string()],
    }]
}


fn is_bound(probe: &Kprobe, data: &[KprobeArg]) -> bool {
    probe.data == data && !probe.selectors.is_empty() && probe.selectors.iter().all(|selector| selector.match_data == must_be_zero())
}


fn is_free(probe: &Kprobe) -> bool {
    probe.data.is_empty() && probe.selectors.iter().all(|selector| selector.match_data.is_empty())
}


#[test]
fn the_hooks_are_sorted_by_what_the_kernel_checks_before_them() -> TestResult {
    assert_eq!(HOOKS_BEFORE_PERMISSION, EARLY_HOOKS);
    assert_eq!(HOOKS_ON_CONTENTS, CONTENT_HOOKS);
    Ok(())
}


#[test]
fn every_early_hook_of_the_deployed_role_reports_root_only() -> TestResult {
    let early = task_field("uint32", "cred.fsuid.val");
    let probes = probes_of("homelab")?;
    let bound: Vec<&(String, Kprobe)> = probes.iter().filter(|(_, probe)| EARLY_HOOKS.contains(&probe.call.as_str())).collect();
    assert!(EARLY_HOOKS.iter().all(|hook| bound.iter().any(|(_, probe)| probe.call == *hook)));
    bound.iter().for_each(|(name, probe)| {
        assert!(is_bound(probe, &early), "{name} {}", probe.call);
        assert!(!probe.args.iter().any(is_identity), "{name} {}", probe.call);
    });
    Ok(())
}


#[test]
fn every_content_hook_reports_the_user_namespace_of_the_host_only() -> TestResult {
    let contents = task_field("int32", "cred.user_ns.level");
    ["homelab", "server", "workstation"].iter().try_for_each(|name| -> TestResult {
        let probes = probes_of(name)?;
        CONTENT_HOOKS.iter().for_each(|hook| {
            let of_hook: Vec<&(String, Kprobe)> = probes.iter().filter(|(_, probe)| probe.call == *hook).collect();
            assert!(!of_hook.is_empty(), "{name} {hook}");
            assert!(of_hook.iter().all(|(_, probe)| is_bound(probe, &contents)), "{name} {hook}");
        });
        Ok(())
    })
}


#[test]
fn a_kprobe_that_proves_a_honeytoken_reports_every_attempt() -> TestResult {
    ["server", "workstation"].iter().try_for_each(|name| -> TestResult {
        let probes = probes_of(name)?;
        let early: Vec<&(String, Kprobe)> = probes.iter().filter(|(_, probe)| EARLY_HOOKS.contains(&probe.call.as_str())).collect();
        let (proving, others): (Vec<_>, Vec<_>) = early.into_iter().partition(|(_, probe)| probe.args.iter().any(is_identity));
        assert!(!proving.is_empty() && !others.is_empty());
        proving
            .iter()
            .for_each(|(title, probe)| assert!(is_free(probe), "{title} {}", probe.call));
        others.iter().for_each(|(title, probe)| {
            assert!(is_bound(probe, &task_field("uint32", "cred.fsuid.val")), "{title} {}", probe.call);
        });
        Ok(())
    })
}


#[test]
fn no_kprobe_takes_more_than_five_arguments_and_fields() -> TestResult {
    ["homelab", "server", "workstation"].iter().try_for_each(|name| -> TestResult {
        probes_of(name)?.iter().for_each(|(title, probe)| {
            assert!(probe.args.len() + probe.data.len() <= MAX_ARGUMENTS_AND_FIELDS, "{title} {}", probe.call);
        });
        Ok(())
    })
}


#[test]
fn opens_of_honeytokens_are_never_bound_to_the_caller() -> TestResult {
    let probes = probes_of("server")?;
    let opens: Vec<&(String, Kprobe)> = probes.iter().filter(|(_, probe)| probe.call == HOOK_OPEN).collect();
    assert!(!opens.is_empty());
    assert!(opens.iter().all(|(_, probe)| is_free(probe) && probe.args.iter().any(is_identity)));
    Ok(())
}


#[test]
fn a_kprobe_on_another_hook_is_left_as_it_is() -> TestResult {
    let selectors = watch_selectors(0, &["/etc/passwd".to_string()], &[], &[], ONE_SELECTOR);
    let other = kprobe("security_other", &[(0, "file")], false, selectors.clone());
    assert_eq!(flood_bounded(other.clone(), &[]), other);
    let removed = flood_bounded(kprobe(HOOK_UNLINK, &[(1, "dentry")], false, selectors), &["/root/token".to_string()]);
    assert!(is_bound(&removed, &task_field("uint32", "cred.fsuid.val")));
    Ok(())
}


#[test]
fn a_mapping_counts_only_when_the_file_was_opened_for_writing() -> TestResult {
    let policies = build_policies(
        &role("r", &[("/etc/passwd", WatchKind::File), ("/etc/ssh/", WatchKind::Prefix)], &[]),
        &default_limits(),
    )?;
    let mapping = policies
        .iter()
        .flat_map(|policy| policy.spec.kprobes.iter())
        .find(|probe| probe.call == HOOK_MMAP)
        .ok_or("no mapping kprobe")?;
    assert_eq!(
        mapping.args.iter().position(|arg| arg.resolve.as_deref() == Some("f_mode")),
        Some(LAST_INDEX + 1)
    );
    assert_eq!(
        mapping.args.get(LAST_INDEX + 1).map(|arg| (arg.index, arg.arg_type.as_str())),
        Some((0, "uint32"))
    );
    assert_eq!(mapping.selectors.len(), LAST_INDEX);
    mapping.selectors.iter().for_each(|selector| {
        let matched: Vec<(Option<u32>, &[u32])> = selector.match_args.iter().map(|arg| (arg.index, arg.args.as_slice())).collect();
        assert_eq!(
            matched,
            [
                (None, [0].as_slice()),
                (None, [MMAP_FLAGS].as_slice()),
                (None, [MODE_POSITION].as_slice())
            ]
        );
        assert!(selector.match_args.iter().skip(1).all(|arg| arg.operator == "Mask"));
        assert_eq!(selector.match_args.last().map(|arg| arg.values.clone()), Some(vec!["2".to_string()]));
    });
    Ok(())
}
