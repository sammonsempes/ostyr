use crate::common::types::{Failure, TestResult};
use crate::pool_support::{env, pool_of, Env};
use crate::pooled::{rig, Rig};
use crate::proxy_support::{echo_server, PUBLIC};
use crate::support::{egress_fixture, generated_name, kill_host, long_deadline, params, run_base, runner_uid, short_deadline};
use connector_manifest::code_dir::copy_package;
use connector_manifest::egress_run::{
    bind_socket, check_netns_support, create_egress_dir, create_egress_dir_with, finish_egress, policy_of, probe_chain, report_line, socket_path,
    start_egress, PooledEgress, EGRESS_PREFIX, SOCKET_NAME,
};
use connector_manifest::error::ConnectorError;
use connector_manifest::pool::{allocate, Pool};
use connector_manifest::pooled::{proxy_text, run_pooled, setpriv_launch};
use connector_manifest::proxy::{EgressHost, EgressReport};
use connector_manifest::run::{launch_plan, system_netns_host, NetnsHost, RunEgress, RunSpec, NETNS_FLAG};
use connector_manifest::writer::system_writer;
use script_library::model::RunAs;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;


const BASE_OFFSET: u32 = 700;


fn base_uid() -> u32 {
    run_base(BASE_OFFSET)
}


const FOUR_UIDS: u32 = 4;


const SLOT_2: u32 = 2;


const SLOT_3: u32 = 3;


const SLOT_4: u32 = 4;


const SLOT_5: u32 = 5;


const SLOT_6: u32 = 6;


const SLOT_7: u32 = 7;


const SLOT_8: u32 = 8;


const SLOT_9: u32 = 9;


const SLOT_10: u32 = 10;


const SLOT_11: u32 = 11;


const SLOT_12: u32 = 12;


const SLOT_13: u32 = 13;


const SAMPLE: EgressReport = EgressReport {
    not_declared: 1,
    bad_request: 2,
    denied_address: 3,
    resolve_failed: 4,
    limit: 5,
    connection_cap: 6,
    resolver_cap: 7,
    relayed_bytes: 8,
    bytes_at_cap: true,
};


const TWO_REFUSALS: u64 = 2;


const CHAIN_WORDS: usize = 9;


const LAUNCH_WORDS: usize = 14;


const PLAIN_PRLIMIT: usize = 2;


const SHAPED_BYTES: u64 = 36;


const PERMISSION_BITS: u32 = 0o7777;


const PINNED_DIRECTORY_MODE: u32 = 0o710;


const PINNED_SOCKET_MODE: u32 = 0o660;


const PIN_UID: u32 = 59001;


const PIN_GID: u32 = 59002;


const STUB_OFFSET: u32 = 50;


fn stub_uid() -> u32 {
    base_uid() + STUB_OFFSET
}


const SIGNED_PORT: u16 = 8443;


const HTTPS: u16 = 443;


const PROBE_WAIT: Duration = Duration::from_millis(300);


const CONNECTOR: &str = r#"
import json, os, socket, sys
request = json.loads(sys.stdin.readline())
path = request["proxy"][len("unix:"):]
def connect(host):
    s = socket.socket(socket.AF_UNIX)
    s.connect(path)
    s.sendall(("CONNECT %s:443 HTTP/1.1\r\n\r\n" % host).encode())
    data = b""
    for _ in range(4096):
        if b"\r\n\r\n" in data:
            break
        data += s.recv(1)
    return s, data.decode().split("\r\n")[0]
s, head = connect("api.example.com")
echo = ""
if " 200 " in head:
    s.sendall(b"HTTPS-SHAPED-BYTES")
    echo = s.recv(18).decode()
other, refused = connect("other.example.com")
try:
    os.unlink(path)
    unlink = "removed"
except PermissionError:
    unlink = "PermissionError"
print(json.dumps({"status": "ok", "result": {"proxy": request["proxy"], "head": head, "echo": echo, "other": refused, "unlink": unlink}}))
"#;


fn injected(rig: &mut Rig, resolved: &str) -> Result<crate::proxy_support::Echo, Failure> {
    let echo = echo_server()?;
    let target = echo.address;
    let address: IpAddr = resolved.parse()?;
    let host = EgressHost {
        resolve: Arc::new(move |_name: &str| Ok(vec![address])),
        connect: Arc::new(move |_requested: SocketAddr, _limit: Duration| TcpStream::connect(target)),
        spawn: connector_manifest::proxy::std_spawn,
    };
    rig.host.egress.host = host;
    Ok(echo)
}


fn value(outcome: &connector_manifest::pooled::PooledOutcome) -> Result<serde_json::Value, Failure> {
    match &outcome.outcome.reply {
        connector_manifest::reply::Reply::Success { result: Some(raw) } => Ok(serde_json::from_str(raw.get())?),
        other => Err(format!("{other:?}").into()),
    }
}


fn at(value: &serde_json::Value, name: &str) -> serde_json::Value {
    value.get(name).cloned().unwrap_or(serde_json::Value::Null)
}


fn entries(path: &Path) -> Result<usize, Failure> {
    Ok(fs::read_dir(path)?.count())
}


#[test]
fn a_declared_host_is_proxied_end_to_end_and_an_undeclared_one_is_refused_with_the_socket_unreachable_for_removal() -> TestResult {
    let mut rig = rig(base_uid(), FOUR_UIDS)?;
    let _echo = injected(&mut rig, PUBLIC)?;
    let package = egress_fixture(CONNECTOR, "['api.example.com']")?;
    let value_params = params("{\"egress\": [\"other.example.com\"]}")?;
    let spec = crate::pool_support::pooled_spec(&package, &rig.parent.path, long_deadline(), &value_params);
    let outcome = run_pooled(&spec, &rig.host, &rig.pool)?;
    let seen = value(&outcome)?;
    assert_eq!(at(&seen, "head"), "HTTP/1.1 200 Connection Established");
    assert_eq!(at(&seen, "echo"), "HTTPS-SHAPED-BYTES");
    assert_eq!(
        at(&seen, "other"),
        "HTTP/1.1 403 Forbidden",
        "a list in the request never widens the signed one"
    );
    assert_eq!(at(&seen, "unlink"), "PermissionError", "the run cannot remove its own socket");
    assert_eq!(
        at(&seen, "proxy"),
        format!(
            "unix:{}/egress-{base}/proxy.sock",
            rig.environment.egress.path().display(),
            base = base_uid()
        )
    );
    assert_eq!(outcome.egress.not_declared, 1);
    assert_eq!(outcome.egress.relayed_bytes, SHAPED_BYTES);
    assert_eq!(entries(rig.environment.egress.path())?, 0, "the socket and its directory are gone");
    assert_eq!(crate::pool_support::work_entries(&rig.environment)?, 0);
    Ok(())
}


#[test]
fn an_empty_list_gives_no_network_at_all() -> TestResult {
    let mut rig = rig(base_uid() + FOUR_UIDS, FOUR_UIDS)?;
    let _echo = injected(&mut rig, PUBLIC)?;
    let package = egress_fixture(CONNECTOR, "[]")?;
    let value_params = params("{}")?;
    let spec = crate::pool_support::pooled_spec(&package, &rig.parent.path, long_deadline(), &value_params);
    let outcome = run_pooled(&spec, &rig.host, &rig.pool)?;
    assert_eq!(outcome.egress.not_declared, TWO_REFUSALS);
    assert_eq!(outcome.egress.relayed_bytes, 0);
    assert!(matches!(&outcome.outcome.reply, connector_manifest::reply::Reply::Success { .. }) || value(&outcome).is_err());
    Ok(())
}


#[test]
fn a_denied_address_never_reaches_the_connector_of_the_proxy() -> TestResult {
    let mut rig = rig(base_uid() + FOUR_UIDS * SLOT_2, FOUR_UIDS)?;
    let _echo = injected(&mut rig, "169.254.169.254")?;
    let package = egress_fixture(CONNECTOR, "['api.example.com']")?;
    let value_params = params("{}")?;
    let spec = crate::pool_support::pooled_spec(&package, &rig.parent.path, long_deadline(), &value_params);
    let outcome = run_pooled(&spec, &rig.host, &rig.pool)?;
    assert_eq!(outcome.egress.denied_address, 1);
    assert_eq!(outcome.egress.relayed_bytes, 0);
    Ok(())
}


#[test]
fn a_bad_operator_file_refuses_the_run_before_any_lease() -> TestResult {
    let rig = rig(base_uid() + FOUR_UIDS * SLOT_3, FOUR_UIDS)?;
    fs::write(&rig.host.egress.networks, "# nope\n")?;
    let package = egress_fixture(CONNECTOR, "[]")?;
    let value_params = params("{}")?;
    let spec = crate::pool_support::pooled_spec(&package, &rig.parent.path, long_deadline(), &value_params);
    let refused = run_pooled(&spec, &rig.host, &rig.pool).err().ok_or("the run was served")?;
    assert!(matches!(refused, ConnectorError::PrivateNetworksInvalid { .. }), "{refused:?}");
    assert_eq!(crate::pool_support::work_entries(&rig.environment)?, 0);
    assert!(!crate::pool_support::marker_exists(&rig.environment, base_uid() + FOUR_UIDS * SLOT_3));
    Ok(())
}


#[test]
fn an_operator_file_that_lifts_the_private_range_lets_that_range_through() -> TestResult {
    let mut rig = rig(base_uid() + FOUR_UIDS * SLOT_4, FOUR_UIDS)?;
    let _echo = injected(&mut rig, "10.9.8.7")?;
    let package = egress_fixture(CONNECTOR, "['api.example.com']")?;
    let value_params = params("{}")?;
    let spec = crate::pool_support::pooled_spec(&package, &rig.parent.path, long_deadline(), &value_params);
    let before = run_pooled(&spec, &rig.host, &rig.pool)?;
    assert_eq!(before.egress.denied_address, 1);
    fs::write(&rig.host.egress.networks, "10.9.0.0/16\n")?;
    let after = run_pooled(&spec, &rig.host, &rig.pool)?;
    assert_eq!(after.egress.denied_address, 0);
    assert_eq!(after.egress.relayed_bytes, SHAPED_BYTES);
    Ok(())
}


fn lease_of(environment: &Env) -> Result<(Pool, connector_manifest::pool::Lease), Failure> {
    let pool = pool_of(environment)?;
    let lease = allocate(&pool)?;
    Ok((pool, lease))
}


#[test]
fn the_socket_directory_is_private_to_the_runner_and_the_run_group() -> TestResult {
    let environment = env(base_uid() + FOUR_UIDS * SLOT_5, FOUR_UIDS)?;
    let (_pool, lease) = lease_of(&environment)?;
    let dir = create_egress_dir(environment.egress.path(), runner_uid(), &lease)?;
    let listener = bind_socket(&dir, &lease)?;
    let directory = environment.egress.path().join(format!("{EGRESS_PREFIX}{}", lease.uid));
    let socket = directory.join(SOCKET_NAME);
    let meta = fs::metadata(&directory)?;
    assert_eq!((meta.mode() & PERMISSION_BITS, meta.gid()), (PINNED_DIRECTORY_MODE, lease.gid));
    let socket_meta = fs::metadata(&socket)?;
    assert_eq!((socket_meta.mode() & PERMISSION_BITS, socket_meta.gid()), (PINNED_SOCKET_MODE, lease.gid));
    let script = "import os, socket, sys\ns = socket.socket(socket.AF_UNIX)\ntry:\n    s.connect(sys.argv[1])\n    print('connected')\nexcept PermissionError:\n    print('PermissionError')\ntry:\n    os.unlink(sys.argv[1])\n    print('unlinked')\nexcept PermissionError:\n    print('unlink-refused')\n";
    let as_user = |uid: u32, gid: u32| -> Result<String, Failure> {
        let output = Command::new("/usr/bin/python3")
            .args(["-I", "-c", script])
            .arg(&socket)
            .env_clear()
            .uid(uid)
            .gid(gid)
            .output()?;
        Ok(String::from_utf8(output.stdout)?)
    };
    assert_eq!(as_user(lease.uid, lease.gid)?, "connected\nunlink-refused\n");
    assert_eq!(
        as_user(lease.uid + 1, lease.gid + 1)?,
        "PermissionError\nunlink-refused\n",
        "another pool uid cannot even connect"
    );
    drop(listener);
    assert!(
        create_egress_dir(environment.egress.path(), runner_uid(), &lease).is_err(),
        "a leftover name is never adopted"
    );
    drop(dir);
    assert_eq!(entries(environment.egress.path())?, 0);
    Ok(())
}


fn chain_host(rig: &mut Rig, unshare: &str, ip: &str) {
    rig.host.run.netns = Some(NetnsHost {
        unshare: PathBuf::from(unshare),
        ip: PathBuf::from(ip),
        relay: PathBuf::from("/bin/true"),
        launcher: PathBuf::from("/bin/true"),
        listen: "127.0.0.1:3128".to_owned(),
        proxy_url: "http://127.0.0.1:3128".to_owned(),
    });
}


const IP: &str = "/usr/bin/ip";


const TRUE: &str = "/bin/true";


const FALSE: &str = "/bin/false";


#[test]
fn the_chain_is_pinned_in_the_argument_vector_and_in_the_setpriv_launcher() -> TestResult {
    let mut rig = rig(base_uid() + FOUR_UIDS * SLOT_6, FOUR_UIDS)?;
    let netns = system_netns_host();
    rig.host.run.netns = Some(netns.clone());
    let package = egress_fixture(CONNECTOR, "[]")?;
    let value_params = params("{}")?;
    let socket = PathBuf::from("/run/ostyr-connector/egress/egress-59001/proxy.sock");
    let spec = RunSpec {
        verified: &package.verified,
        package: package.package.path(),
        code_root: package.code_root.path(),
        cgroup_root: &rig.parent.path,
        run_as: RunAs { uid: PIN_UID, gid: PIN_GID },
        limits: crate::support::limits(),
        deadline: long_deadline(),
        action: "restart-service",
        params: &value_params,
        secrets: &package.secrets,
        scratch: None,
        egress: Some(RunEgress {
            proxy: &netns.proxy_url,
            socket: &socket,
        }),
    };
    let code = copy_package(
        &package.verified,
        package.package.path(),
        package.code_root.path(),
        runner_uid(),
        generated_name,
        &system_writer(),
    )?;
    let plan = launch_plan(&spec, &rig.host.run, &code);
    let argv: Vec<String> = plan.argv.iter().map(|word| word.to_string_lossy().into_owned()).collect();
    let gate = code.path.join(".gate.sh").display().to_string();
    assert_eq!(
        argv.iter().map(String::as_str).take(CHAIN_WORDS).collect::<Vec<_>>(),
        [
            "/bin/sh",
            gate.as_str(),
            NETNS_FLAG,
            "/usr/bin/ip",
            "/usr/bin/setpriv",
            "/usr/lib/ostyr-connector/ostyr-egress-relay",
            "/run/ostyr-connector/egress/egress-59001/proxy.sock",
            "127.0.0.1:3128",
            "/usr/lib/ostyr-connector/ostyr-seccomp-launch",
        ]
    );
    assert_eq!(argv.get(CHAIN_WORDS).map(String::as_str), Some("/usr/bin/prlimit"));
    assert_eq!(plan.unshare, Some(PathBuf::from("/usr/bin/unshare")));
    let command = setpriv_launch(&plan);
    let words: Vec<String> = command.get_args().map(|word| word.to_string_lossy().into_owned()).collect();
    assert_eq!(
        words.iter().map(String::as_str).take(LAUNCH_WORDS).collect::<Vec<_>>(),
        [
            "--reuid=59001",
            "--regid=59002",
            "--clear-groups",
            "--no-new-privs",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--",
            "/usr/bin/unshare",
            "--user",
            "--net",
            "--ipc",
            "--keep-caps",
            "--map-user=59001",
            "--map-group=59002",
        ]
    );
    assert_eq!(words.get(LAUNCH_WORDS).map(String::as_str), Some("--"));
    assert_eq!(words.get(LAUNCH_WORDS + 1).map(String::as_str), Some("/bin/sh"));
    let plain = launch_plan(&RunSpec { egress: None, ..spec }, &rig.host.run, &code);
    assert_eq!(
        plain.argv.get(PLAIN_PRLIMIT).map(|word| word.to_string_lossy().into_owned()).as_deref(),
        Some("/usr/bin/prlimit"),
        "no egress words without a proxy"
    );
    Ok(())
}


#[test]
fn the_request_names_the_proxy_the_connector_must_use() -> TestResult {
    let mut rig = rig(base_uid() + FOUR_UIDS * SLOT_7, FOUR_UIDS)?;
    assert_eq!(proxy_text(&rig.host, Path::new("/x/proxy.sock")), "unix:/x/proxy.sock");
    rig.host.run.netns = Some(system_netns_host());
    assert_eq!(proxy_text(&rig.host, Path::new("/x/proxy.sock")), "http://127.0.0.1:3128");
    Ok(())
}


fn marker_run(rig: &Rig, marker: &Path) -> Result<Result<connector_manifest::pooled::PooledOutcome, ConnectorError>, Failure> {
    let code = format!(
        "import json\nopen({:?}, 'w').write('ran')\nprint(json.dumps({{\"status\": \"ok\", \"result\": 1}}))\n",
        marker.display().to_string()
    );
    let package = egress_fixture(&code, "[]")?;
    let value_params = params("{}")?;
    let spec = crate::pool_support::pooled_spec(&package, &rig.parent.path, short_deadline(), &value_params);
    Ok(run_pooled(&spec, &rig.host, &rig.pool))
}


#[test]
fn a_chain_that_does_not_start_is_netns_unavailable_and_the_connector_never_runs() -> TestResult {
    let mut rig = rig(base_uid() + FOUR_UIDS * SLOT_8, FOUR_UIDS)?;
    let marker = rig.environment.egress.path().join("ran");
    chain_host(&mut rig, FALSE, IP);
    let refused = marker_run(&rig, &marker)?.err().ok_or("the run succeeded")?;
    assert!(matches!(refused, ConnectorError::NetnsUnavailable), "{refused:?}");
    assert!(!marker.exists(), "the connector never ran with the host network");
    Ok(())
}


fn install_script(path: &Path, text: &str) -> TestResult {
    let mut child = Command::new("/usr/bin/install")
        .args(["-m", "755", "/dev/stdin"])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    let mut sink = child.stdin.take().ok_or("no stdin")?;
    std::io::Write::write_all(&mut sink, text.as_bytes())?;
    drop(sink);
    assert!(child.wait()?.success());
    Ok(())
}


#[test]
fn a_connector_that_fails_on_a_chain_that_starts_stays_a_connector_failure() -> TestResult {
    let mut rig = rig(base_uid() + FOUR_UIDS * SLOT_9, FOUR_UIDS)?;
    let scripts = tempfile::tempdir()?;
    let skipping = scripts.path().join("skip-unshare");
    install_script(&skipping, "#!/bin/sh\nwhile [ \"$1\" != \"--\" ]; do shift; done\nshift\nexec \"$@\"\n")?;
    chain_host(&mut rig, skipping.to_str().ok_or("path")?, IP);
    let marker = rig.environment.egress.path().join("ran");
    let failed = marker_run(&rig, &marker)?.err().ok_or("the run succeeded")?;
    assert!(
        matches!(failed, ConnectorError::RunFailed { .. }),
        "the gate could not raise lo without a capability: {failed:?}"
    );
    chain_host(&mut rig, TRUE, IP);
    let silent = marker_run(&rig, &marker)?.err().ok_or("the run succeeded")?;
    assert!(matches!(silent, ConnectorError::MalformedReply), "{silent:?}");
    Ok(())
}


fn probe_via(launch: connector_manifest::types::LaunchFn, unshare: &str, deadline: Duration) -> Result<(), ConnectorError> {
    let netns = NetnsHost {
        unshare: PathBuf::from(unshare),
        ip: PathBuf::from(IP),
        relay: PathBuf::from(TRUE),
        launcher: PathBuf::from(TRUE),
        listen: String::new(),
        proxy_url: String::new(),
    };
    probe_chain(
        launch,
        &netns,
        Path::new("/usr/bin/setpriv"),
        &kill_host(),
        RunAs {
            uid: stub_uid(),
            gid: stub_uid(),
        },
        deadline,
    )
}


fn missing_launcher(_plan: &connector_manifest::run::LaunchPlan) -> Command {
    Command::new("/nonexistent/launcher")
}


fn probe_with(unshare: &str, ip: &str, deadline: Duration) -> Result<(), ConnectorError> {
    let netns = NetnsHost {
        unshare: PathBuf::from(unshare),
        ip: PathBuf::from(ip),
        relay: PathBuf::from(TRUE),
        launcher: PathBuf::from(TRUE),
        listen: String::new(),
        proxy_url: String::new(),
    };
    probe_chain(
        setpriv_launch,
        &netns,
        Path::new("/usr/bin/setpriv"),
        &kill_host(),
        RunAs {
            uid: stub_uid(),
            gid: stub_uid(),
        },
        deadline,
    )
}


#[test]
fn the_start_check_runs_the_chain_once_and_refuses_a_host_where_it_fails() -> TestResult {
    let environment = env(base_uid() + FOUR_UIDS * SLOT_10, FOUR_UIDS)?;
    let pool = pool_of(&environment)?;
    let working = NetnsHost {
        unshare: PathBuf::from(TRUE),
        ip: PathBuf::from(IP),
        relay: PathBuf::from(TRUE),
        launcher: PathBuf::from(TRUE),
        listen: String::new(),
        proxy_url: String::new(),
    };
    check_netns_support(setpriv_launch, &working, Path::new("/usr/bin/setpriv"), &kill_host(), &pool)?;
    let broken = NetnsHost {
        unshare: PathBuf::from(FALSE),
        ..working.clone()
    };
    let refused = check_netns_support(setpriv_launch, &broken, Path::new("/usr/bin/setpriv"), &kill_host(), &pool);
    assert!(matches!(refused, Err(ConnectorError::NetnsUnavailable)), "{refused:?}");
    let held: Vec<_> = (0..FOUR_UIDS).map(|_| allocate(&pool)).collect::<Result<_, _>>()?;
    assert!(matches!(
        check_netns_support(setpriv_launch, &working, Path::new("/usr/bin/setpriv"), &kill_host(), &pool),
        Err(ConnectorError::PoolExhausted { .. })
    ));
    drop(held);
    Ok(())
}


#[test]
fn the_probe_refuses_an_untrusted_program_a_launch_failure_and_a_chain_that_never_ends() -> TestResult {
    assert!(probe_with(TRUE, IP, long_deadline()).is_ok());
    assert!(matches!(
        probe_with(TRUE, "/nonexistent/ip", long_deadline()),
        Err(ConnectorError::NetnsUnavailable)
    ));
    assert!(matches!(
        probe_with("/nonexistent/unshare", IP, long_deadline()),
        Err(ConnectorError::NetnsUnavailable)
    ));
    assert!(matches!(
        probe_via(missing_launcher, TRUE, long_deadline()),
        Err(ConnectorError::NetnsUnavailable)
    ));
    let scripts = tempfile::tempdir()?;
    let sleeper = scripts.path().join("sleeping-unshare");
    install_script(&sleeper, "#!/bin/sh\nexec /bin/sleep 60\n")?;
    let verdict = probe_via(setpriv_launch, sleeper.to_str().ok_or("path")?, PROBE_WAIT);
    assert!(
        matches!(verdict, Err(ConnectorError::NetnsUnavailable)),
        "a chain that never ends is killed as the run user and refused"
    );
    Ok(())
}


fn plain_refusal(
    _root: &std::os::fd::OwnedFd,
    _name: &str,
    _lease: &connector_manifest::pool::Lease,
) -> Result<std::os::fd::OwnedFd, ConnectorError> {
    Err(ConnectorError::Invalid { field: "egress directory" })
}


fn failing_preparation(
    root: &std::os::fd::OwnedFd,
    name: &str,
    _lease: &connector_manifest::pool::Lease,
) -> Result<std::os::fd::OwnedFd, ConnectorError> {
    rustix::fs::unlinkat(root, name, rustix::fs::AtFlags::REMOVEDIR).map_err(|errno| ConnectorError::EgressSocket(std::io::Error::from(errno)))?;
    Err(ConnectorError::Invalid { field: "egress directory" })
}


#[test]
fn a_directory_that_cannot_be_prepared_is_removed_again_and_a_stuck_removal_is_logged() -> TestResult {
    let environment = env(base_uid() + FOUR_UIDS * SLOT_12, FOUR_UIDS)?;
    let (_pool, lease) = lease_of(&environment)?;
    let refused = create_egress_dir_with(environment.egress.path(), runner_uid(), &lease, failing_preparation);
    assert!(matches!(refused, Err(ConnectorError::Invalid { .. })));
    assert_eq!(entries(environment.egress.path())?, 0);
    let plain = create_egress_dir_with(environment.egress.path(), runner_uid(), &lease, plain_refusal);
    assert!(plain.is_err());
    assert_eq!(entries(environment.egress.path())?, 0, "the empty directory of a refusal is removed");
    fn leaving_preparation(
        root: &std::os::fd::OwnedFd,
        name: &str,
        lease: &connector_manifest::pool::Lease,
    ) -> Result<std::os::fd::OwnedFd, ConnectorError> {
        let directory = connector_manifest::egress_run::prepare_directory(root, name, lease)?;
        rustix::fs::mkdirat(&directory, "extra", rustix::fs::Mode::from_bits_truncate(PINNED_DIRECTORY_MODE))
            .map_err(|errno| ConnectorError::EgressSocket(std::io::Error::from(errno)))?;
        Err(ConnectorError::Invalid { field: "egress directory" })
    }
    let stuck = create_egress_dir_with(environment.egress.path(), runner_uid(), &lease, leaving_preparation);
    assert!(stuck.is_err());
    let leftover = environment.egress.path().join(format!("{EGRESS_PREFIX}{}", lease.uid));
    assert!(
        leftover.join("extra").is_dir(),
        "a directory that cannot be removed stays and is logged, never adopted"
    );
    fs::remove_dir(leftover.join("extra"))?;
    fs::remove_dir(&leftover)?;
    let dir = create_egress_dir(environment.egress.path(), runner_uid(), &lease)?;
    let held = environment.egress.path().join(format!("{EGRESS_PREFIX}{}", lease.uid));
    fs::create_dir(held.join("stuck"))?;
    drop(dir);
    assert!(held.join("stuck").is_dir(), "a removal that fails is logged and leaves the entry");
    fs::remove_dir(held.join("stuck"))?;
    fs::remove_dir(&held)?;
    Ok(())
}


#[test]
fn the_policy_and_the_report_carry_the_signed_list_and_counts_only() -> TestResult {
    let package = egress_fixture(CONNECTOR, "['api.example.com:8443']")?;
    let policy = policy_of(&package.verified, Vec::new(), &[]);
    assert_eq!(policy.entries.len(), 1);
    assert_eq!(policy.entries.first().map(|entry| entry.port), Some(SIGNED_PORT));
    let report = SAMPLE;
    let line = report_line(&package.verified, &report);
    assert_eq!(
        line,
        format!("egress of {} {}: not-declared 1 bad-request 2 denied-address 3 resolve-failed 4 limit 5 connection-cap 6 resolver-cap 7 bytes 8 at-cap true", package.verified.manifest.name, package.verified.manifest.version)
    );
    Ok(())
}


#[test]
fn a_started_proxy_serves_its_socket_and_finishing_removes_everything() -> TestResult {
    let mut rig = rig(base_uid() + FOUR_UIDS * SLOT_11, FOUR_UIDS)?;
    let _echo = injected(&mut rig, PUBLIC)?;
    let lease = allocate(&rig.pool)?;
    let policy = policy_of(&egress_fixture(CONNECTOR, "['api.example.com']")?.verified, Vec::new(), &[]);
    let running = start_egress(&rig.host.egress, runner_uid(), &lease, policy)?;
    let socket = socket_path(&rig.host.egress, &lease);
    assert!(socket.exists());
    let stream = crate::proxy_support::tunnel(&socket, "api.example.com", HTTPS)?;
    drop(stream);
    let report = finish_egress(running);
    assert!(!socket.exists());
    assert_eq!(entries(rig.environment.egress.path())?, 0);
    assert_eq!(report.not_declared, 0);
    let unusable = PooledEgress {
        root: PathBuf::from("/nonexistent/egress"),
        ..rig.host.egress.clone()
    };
    assert!(start_egress(
        &unusable,
        runner_uid(),
        &lease,
        policy_of(&egress_fixture(CONNECTOR, "[]")?.verified, Vec::new(), &[])
    )
    .is_err());
    Ok(())
}


#[test]
fn a_run_whose_socket_directory_cannot_be_made_is_refused_and_cleaned() -> TestResult {
    let mut rig = rig(base_uid() + FOUR_UIDS * SLOT_13, FOUR_UIDS)?;
    rig.host.egress.root = PathBuf::from("/nonexistent/egress");
    let marker = rig.environment.egress.path().join("ran");
    let refused = marker_run(&rig, &marker)?.err().ok_or("the run was served")?;
    assert!(matches!(refused, ConnectorError::WorkDir(_)), "{refused:?}");
    assert_eq!(crate::pool_support::work_entries(&rig.environment)?, 0);
    assert!(!marker.exists());
    Ok(())
}


#[test]
fn the_gate_script_starts_the_relay_through_the_seccomp_launcher_inside_the_same_limits() -> TestResult {
    let relay_line = connector_manifest::code_dir::GATE_SCRIPT
        .lines()
        .find(|line| line.contains("start \"$listen\""))
        .ok_or("the gate script starts no relay")?;
    assert!(
        relay_line.contains("-- \"$launcher\" -- \"$relay\" start \"$listen\" \"$socket\""),
        "{relay_line}"
    );
    assert!(relay_line.starts_with("\"$setpriv\" --no-new-privs"), "{relay_line}");
    Ok(())
}
