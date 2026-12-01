#![cfg(windows)]
use crate::console::wide_null;
use crate::judged_file::read_judged;
use crate::native::{judge_spool_entries, judge_spool_path, open_judged_trusted};
use crate::service_plan::{
    binary_refused, check_image_field, check_reuse, compare_config, compare_service_dacl, control_answer, control_reply, directory_created,
    expected_config, expected_failure, heartbeat_beats, heartbeat_loop, image_path, is_local_disk_device, judge_failure, next_checkpoint,
    parse_config, parse_failure_actions, parse_u32_answer, registration_error, status_fields, target_exists, validate_service_name, win32_code,
    DIRECTORY_SDDL, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, EXECUTABLE_SDDL, HEARTBEAT_DIVISOR, MAX_EXECUTABLE_BYTES, PROBE_FILE_NAME,
    QUERY_BUFFER_BYTES, SERVICE_SDDL, SERVICE_SID_TYPE_NONE, STOP_WAIT_HINT_MILLIS,
};
use crate::sysmon_layout::words_to_bytes;
use crate::types::{
    ControlAnswer, DirAclError, Heartbeat, Installed, ProtectedDir, ServiceBody, ServiceControl, ServiceError, ServicePhase, ServiceShared,
};
use crate::types::{InstallHooks, ServiceSpec, StatusState};
use crate::walk::split_volume_path;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;
use tracing::warn;
use windows::core::{Owned, BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, GetDriveTypeW, QueryDosDeviceW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_MODE,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CreateServiceW, DeleteService, OpenSCManagerW, QueryServiceConfig2W, QueryServiceConfigW,
    QueryServiceObjectSecurity, RegisterServiceCtrlHandlerExW, SetServiceObjectSecurity, SetServiceStatus, StartServiceCtrlDispatcherW,
    ENUM_SERVICE_TYPE, SC_ACTION, SC_ACTION_TYPE, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_NO_CHANGE, SERVICE_SID_INFO, SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};


const BACKUP_SEMANTICS: u32 = 0x0200_0000;


const OPEN_REPARSE_POINT: u32 = 0x0020_0000;


const SHARE_READ_WRITE: u32 = 0x1 | 0x2;


const GENERIC_WRITE: u32 = 0x4000_0000;


const DRIVE_FIXED: u32 = 3;


const PANIC_EXIT_CODE: u32 = 1;


const QUERY_BUFFER_WORDS: usize = QUERY_BUFFER_BYTES / WORD_BYTES;


const DEVICE_BUFFER_UNITS: usize = 1_024;


const WORD_BYTES: usize = std::mem::size_of::<u64>();


const OWNER_AND_DACL: u32 = OWNER_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0;


const HEARTBEAT_THREAD: &str = "service-heartbeat";


const SERVICE_NO_CHANGE_TYPE: ENUM_SERVICE_TYPE = ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE);


const SERVICE_NO_CHANGE_START: SERVICE_START_TYPE = SERVICE_START_TYPE(SERVICE_NO_CHANGE);


const EMPTY_LIST: [u16; 2] = [0, 0];


const EMPTY_TEXT: [u16; 1] = [0];


struct ServiceInput {
    name: Vec<u16>,
    beats: u32,
    body: ServiceBody,
}


static INPUT: OnceLock<ServiceInput> = OnceLock::new();


static REGISTRATION_FAILURE: OnceLock<u32> = OnceLock::new();


fn failure(operation: &'static str, error: &windows::core::Error) -> ServiceError {
    registration_error(operation, win32_code(error.code().0.cast_unsigned()))
}


fn lock(shared: &ServiceShared) -> std::sync::MutexGuard<'_, StatusState> {
    shared.state.lock().unwrap_or_else(PoisonError::into_inner)
}


fn send_status(handle: usize, phase: ServicePhase, checkpoint: u32) -> Result<(), ServiceError> {
    let fields = status_fields(phase, checkpoint);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: SERVICE_STATUS_CURRENT_STATE(fields.state),
        dwControlsAccepted: fields.accepted,
        dwWin32ExitCode: fields.exit_code,
        dwServiceSpecificExitCode: fields.specific_code,
        dwCheckPoint: fields.checkpoint,
        dwWaitHint: fields.wait_hint,
    };
    let status_handle = SERVICE_STATUS_HANDLE(std::ptr::with_exposed_provenance_mut::<c_void>(handle));
    // SAFETY: the handle value came from `RegisterServiceCtrlHandlerExW` of this process and `status` is a valid structure for the call.
    unsafe { SetServiceStatus(status_handle, &status) }.map_err(|error| failure("SetServiceStatus", &error))
}


fn report(state: &mut StatusState, phase: ServicePhase, bump: bool) -> Result<(), ServiceError> {
    if matches!(state.phase, ServicePhase::Stopped(_)) {
        Ok(())
    } else {
        let counted = matches!(phase, ServicePhase::Starting | ServicePhase::Stopping);
        state.checkpoint = if counted && bump { next_checkpoint(state.checkpoint) } else { 0 };
        state.phase = phase;
        if state.handle == 0 {
            Ok(())
        } else {
            send_status(state.handle, phase, state.checkpoint)
        }
    }
}


/// Reports RUNNING (accepting STOP and SHUTDOWN); call it only after the start checks passed.
pub fn report_running(control: &ServiceControl) -> Result<(), ServiceError> {
    report(&mut lock(&control.shared), ServicePhase::Running, false)
}


fn beat(shared: &ServiceShared) {
    let mut state = lock(shared);
    if state.phase == ServicePhase::Stopping {
        let phase = state.phase;
        if let Err(error) = report(&mut state, phase, true) {
            warn!(%error, "stop heartbeat failed");
        }
    }
}


fn start_heartbeat(shared: &Arc<ServiceShared>) -> Result<Heartbeat, ServiceError> {
    let (done, receiver) = std::sync::mpsc::channel::<()>();
    let owned = Arc::clone(shared);
    let beats = shared.beats;
    let interval = Duration::from_millis(u64::from(STOP_WAIT_HINT_MILLIS / HEARTBEAT_DIVISOR));
    let thread = std::thread::Builder::new()
        .name(HEARTBEAT_THREAD.to_string())
        .spawn(move || {
            heartbeat_loop(&receiver, interval, beats, &mut || beat(&owned));
        })
        .map_err(|error| ServiceError::Io {
            operation: "spawn heartbeat",
            kind: error.kind(),
        })?;
    Ok(Heartbeat { done, thread })
}


/// Reports STOP_PENDING (accepting nothing) with a checkpoint, and from the first call keeps re-reporting it until the body returns.
pub fn report_stopping(control: &ServiceControl) -> Result<(), ServiceError> {
    let mut state = lock(&control.shared);
    report(&mut state, ServicePhase::Stopping, true)?;
    if state.heartbeat.is_none() {
        state.heartbeat = Some(start_heartbeat(&control.shared)?);
    }
    Ok(())
}


extern "system" fn control_handler(code: u32, _event: u32, _data: *mut c_void, context: *mut c_void) -> u32 {
    // SAFETY: the context is the pointer `serve` leaked from an `Arc<ServiceShared>` for the life of the process, or null.
    let shared = unsafe { context.cast::<ServiceShared>().as_ref() };
    let answer = shared.map_or(ControlAnswer::Unsupported, |present| {
        let answered = control_answer(code);
        match answered {
            ControlAnswer::Request(reason) => {
                let _sent = present.stops.try_send(reason);
            }
            ControlAnswer::Interrogate => {
                let mut state = lock(present);
                let phase = state.phase;
                if let Err(error) = report(&mut state, phase, false) {
                    warn!(%error, "interrogate report failed");
                }
            }
            ControlAnswer::Unsupported => (),
        }
        answered
    });
    control_reply(answer)
}


fn finish(shared: &Arc<ServiceShared>, code: u32) {
    let heartbeat = lock(shared).heartbeat.take();
    if let Some(running) = heartbeat {
        drop(running.done);
        if running.thread.join().is_err() {
            warn!("stop heartbeat thread panicked");
        }
    }
    if let Err(error) = report(&mut lock(shared), ServicePhase::Stopped(code), false) {
        warn!(%error, "final status failed");
    }
}


fn serve(input: &ServiceInput) {
    let (sender, receiver) = sync_channel(1);
    let shared = Arc::new(ServiceShared {
        beats: input.beats,
        stops: sender,
        state: Mutex::new(StatusState {
            handle: 0,
            phase: ServicePhase::Starting,
            checkpoint: 0,
            heartbeat: None,
        }),
    });
    let context = Arc::into_raw(Arc::clone(&shared)).cast::<c_void>();
    // SAFETY: the name is NUL terminated and lives in a static, the handler is a plain function and the context stays valid for the process.
    let registered = unsafe { RegisterServiceCtrlHandlerExW(PCWSTR(input.name.as_ptr()), Some(control_handler), Some(context)) };
    match registered {
        Err(error) => {
            if REGISTRATION_FAILURE.set(win32_code(error.code().0.cast_unsigned())).is_err() {
                warn!("registration failure already recorded");
            }
        }
        Ok(status_handle) => {
            {
                let mut state = lock(&shared);
                state.handle = status_handle.0.expose_provenance();
                if let Err(error) = report(&mut state, ServicePhase::Starting, true) {
                    warn!(%error, "start status failed");
                }
            }
            let control = ServiceControl {
                stops: receiver,
                shared: Arc::clone(&shared),
            };
            let body = input.body;
            let code = std::panic::catch_unwind(move || body(control)).unwrap_or_else(|_| {
                warn!("the service body panicked");
                PANIC_EXIT_CODE
            });
            finish(&shared, code);
        }
    }
}


extern "system" fn service_main(_count: u32, _arguments: *mut PWSTR) {
    if let Some(input) = INPUT.get() {
        serve(input);
    }
}


/// Hands the process to the Service Control Manager: runs `body` as the service `name` and returns when the service is STOPPED. `stop_budget` is how long a stop may stay pending (the caller computes it from its own round limits; zero or above `MAX_STOP_HEARTBEATS` half hints is `BadStopBudget`). A second call is `AlreadyStarted`, a console run `NotUnderScm`.
pub fn run_service(name: &str, body: ServiceBody, stop_budget: Duration) -> Result<(), ServiceError> {
    validate_service_name(name)?;
    let beats = heartbeat_beats(stop_budget)?;
    let mut wide = wide_null(name);
    INPUT
        .set(ServiceInput {
            name: wide.clone(),
            beats,
            body,
        })
        .map_err(|_| ServiceError::AlreadyStarted)?;
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(wide.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends with a null entry and, with the name it points to, outlives the call, which blocks until the service stops.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(|error| {
        let code = win32_code(error.code().0.cast_unsigned());
        if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            ServiceError::NotUnderScm
        } else {
            ServiceError::Windows {
                operation: "StartServiceCtrlDispatcherW",
                code,
            }
        }
    })?;
    REGISTRATION_FAILURE.get().map_or(Ok(()), |code| {
        Err(ServiceError::Windows {
            operation: "RegisterServiceCtrlHandlerExW",
            code: *code,
        })
    })
}


fn descriptor_from_sddl(text: &str) -> Result<Owned<HLOCAL>, ServiceError> {
    let wide = wide_null(text);
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `wide` is NUL terminated and `descriptor` is a valid out pointer; the result is freed by the guard below.
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(wide.as_ptr()), SDDL_REVISION_1, &mut descriptor, None) }
        .map_err(|error| failure("ConvertStringSecurityDescriptorToSecurityDescriptorW", &error))?;
    // SAFETY: on success the descriptor was allocated by the call for the caller to free with `LocalFree`, which the guard does.
    Ok(unsafe { Owned::new(HLOCAL(descriptor.0)) })
}


fn open_directory(path: &Path) -> Result<File, ServiceError> {
    OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| {
            ServiceError::Judge(DirAclError::Open {
                path: path.to_path_buf(),
                kind: error.kind(),
            })
        })
}


fn path_text(path: &Path) -> Result<&str, ServiceError> {
    path.to_str().ok_or_else(|| {
        ServiceError::Judge(DirAclError::BadPath {
            path: path.display().to_string(),
            reason: "not valid Unicode",
        })
    })
}


/// Creates one directory (the parent must exist) holding the protected DACL from its first instant, or reuses an existing one that the spool judge accepts; returns it judged and open.
pub fn create_protected_directory(path: &Path) -> Result<ProtectedDir, ServiceError> {
    let text = path_text(path)?;
    split_volume_path(text)?;
    let descriptor = descriptor_from_sddl(DIRECTORY_SDDL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: BOOL(0),
    };
    let wide = wide_null(text);
    // SAFETY: `wide` is NUL terminated and `attributes` points at a valid descriptor that `descriptor` keeps allocated.
    let created = unsafe { CreateDirectoryW(PCWSTR(wide.as_ptr()), Some(&attributes)) };
    let code = created.map_or_else(|error| win32_code(error.code().0.cast_unsigned()), |()| 0);
    let existing = directory_created(text, code)?;
    let handle = open_directory(path)?;
    judge_spool_path(&handle, &path.join(PROBE_FILE_NAME)).map_err(|error| judge_failure(existing, text, error))?;
    Ok(ProtectedDir {
        path: path.to_path_buf(),
        handle,
    })
}


/// Creates the executable (`CREATE_NEW`, program DACL) or reuses an existing one judged and equal by SHA-256 through the judged handle.
pub fn install_executable(source: &Path, directory: &ProtectedDir) -> Result<Installed, ServiceError> {
    install_executable_with(
        source,
        directory,
        &InstallHooks {
            after_judge: no_hook,
            after_read: no_hook,
        },
    )
}


fn no_hook(_judged: &Path) {}


/// `install_executable` with hooks run on an existing target after it is judged and after its bytes are read (tests change what the path names there).
pub fn install_executable_with(source: &Path, directory: &ProtectedDir, hooks: &InstallHooks) -> Result<Installed, ServiceError> {
    let name = source.file_name().ok_or_else(|| {
        binary_refused(
            &source.display().to_string(),
            &DirAclError::BadPath {
                path: source.display().to_string(),
                reason: "no file name",
            },
        )
    })?;
    let destination = directory.path.join(name);
    let text = path_text(&destination)?.to_string();
    check_image_field("executable", &text)?;
    let descriptor = descriptor_from_sddl(EXECUTABLE_SDDL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: BOOL(0),
    };
    let wide = wide_null(&text);
    // SAFETY: `wide` is NUL terminated and `attributes` points at a valid descriptor that `descriptor` keeps allocated; CREATE_NEW refuses an existing file.
    let created = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_WRITE,
            FILE_SHARE_MODE(0),
            Some(&attributes),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    };
    match created {
        Ok(handle) => write_new(source, directory, &destination, &text, handle),
        Err(error) if target_exists(win32_code(error.code().0.cast_unsigned())) => reuse_existing(source, directory, &destination, &text, hooks),
        Err(error) => Err(ServiceError::BinaryRefused {
            path: text,
            reason: format!("cannot be created ({})", win32_code(error.code().0.cast_unsigned())),
        }),
    }
}


fn write_new(source: &Path, directory: &ProtectedDir, destination: &Path, text: &str, created: HANDLE) -> Result<Installed, ServiceError> {
    // SAFETY: the handle was just returned by `CreateFileW` and nothing else owns it.
    let mut file = unsafe { File::from_raw_handle(created.0) };
    let copied = File::open(source)
        .and_then(|mut input| std::io::copy(&mut input, &mut file))
        .and_then(|_| file.sync_all());
    drop(file);
    copied.map_err(|error| ServiceError::Io {
        operation: "copy executable",
        kind: error.kind(),
    })?;
    judge_spool_entries(std::slice::from_ref(&destination.to_path_buf())).map_err(|error| binary_refused(text, &error))?;
    judge_spool_path(&directory.handle, destination).map_err(|error| binary_refused(text, &error))?;
    Ok(Installed::Created(destination.to_path_buf()))
}


fn reuse_existing(source: &Path, directory: &ProtectedDir, destination: &Path, text: &str, hooks: &InstallHooks) -> Result<Installed, ServiceError> {
    let mut judged = open_judged_trusted(destination).map_err(|error| binary_refused(text, &error))?;
    (hooks.after_judge)(destination);
    let existing = read_judged(&mut judged, destination, MAX_EXECUTABLE_BYTES).map_err(|error| binary_refused(text, &error))?;
    (hooks.after_read)(destination);
    let mut input = File::open(source).map_err(|error| ServiceError::Io {
        operation: "read source executable",
        kind: error.kind(),
    })?;
    let own = read_judged(&mut input, source, MAX_EXECUTABLE_BYTES).map_err(|error| binary_refused(text, &error))?;
    check_reuse(text, &own, &existing)?;
    judge_spool_path(&directory.handle, destination).map_err(|error| binary_refused(text, &error))?;
    Ok(Installed::Reused(destination.to_path_buf()))
}


fn check_volume(field: &str, text: &str) -> Result<(), ServiceError> {
    let volume = split_volume_path(text)?;
    let root = wide_null(&volume.root);
    // SAFETY: `root` is NUL terminated and outlives the call.
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) };
    let device = wide_null(volume.root.trim_end_matches('\\'));
    let mut buffer = vec![0u16; DEVICE_BUFFER_UNITS];
    // SAFETY: `device` is NUL terminated and the buffer is writable for its length.
    let written = unsafe { QueryDosDeviceW(PCWSTR(device.as_ptr()), Some(&mut buffer)) };
    let target = String::from_utf16_lossy(&buffer.iter().copied().take_while(|unit| *unit != 0).collect::<Vec<u16>>());
    if drive_type == DRIVE_FIXED && written != 0 && is_local_disk_device(&target) {
        Ok(())
    } else {
        Err(ServiceError::BadPath {
            field: field.to_string(),
            path: text.to_string(),
            reason: "not on a fixed local volume",
        })
    }
}


fn judge_binary(executable: &Path) -> Result<(), ServiceError> {
    let text = path_text(executable)?;
    let metadata = std::fs::symlink_metadata(executable).map_err(|error| ServiceError::BinaryRefused {
        path: text.to_string(),
        reason: format!("cannot be read: {:?}", error.kind()),
    })?;
    metadata.is_file().then_some(()).ok_or_else(|| ServiceError::BinaryRefused {
        path: text.to_string(),
        reason: "not a regular file".to_string(),
    })?;
    let parent = executable.parent().ok_or_else(|| ServiceError::BinaryRefused {
        path: text.to_string(),
        reason: "no directory".to_string(),
    })?;
    let handle = open_directory(parent)?;
    judge_spool_entries(std::slice::from_ref(&executable.to_path_buf())).map_err(|error| binary_refused(text, &error))?;
    judge_spool_path(&handle, executable).map_err(|error| binary_refused(text, &error))
}


fn change_config(service: SC_HANDLE) -> Result<(), ServiceError> {
    // SAFETY: the handle is open; the empty strings and the empty list outlive the call and null keeps the other values.
    unsafe {
        ChangeServiceConfigW(
            service,
            SERVICE_NO_CHANGE_TYPE,
            SERVICE_NO_CHANGE_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR::null(),
            PCWSTR(EMPTY_TEXT.as_ptr()),
            None,
            PCWSTR(EMPTY_LIST.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|error| failure("ChangeServiceConfigW", &error))
}


fn change_config2<Info>(service: SC_HANDLE, level: SERVICE_CONFIG, info: &Info) -> Result<(), ServiceError> {
    // SAFETY: the handle is open and `info` is a valid structure of the type `level` names.
    unsafe { ChangeServiceConfig2W(service, level, Some(std::ptr::from_ref(info).cast::<c_void>())) }
        .map_err(|error| failure("ChangeServiceConfig2W", &error))
}


fn set_failure_actions(service: SC_HANDLE) -> Result<(), ServiceError> {
    let wanted = expected_failure();
    let mut actions = wanted
        .actions
        .iter()
        .map(|(kind, delay)| SC_ACTION {
            Type: SC_ACTION_TYPE(i32::try_from(*kind).unwrap_or(0)),
            Delay: *delay,
        })
        .collect::<Vec<SC_ACTION>>();
    let info = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: wanted.reset_seconds,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: u32::try_from(actions.len()).unwrap_or(0),
        lpsaActions: actions.as_mut_ptr(),
    };
    change_config2(service, SERVICE_CONFIG_FAILURE_ACTIONS, &info)?;
    change_config2(
        service,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        &SERVICE_FAILURE_ACTIONS_FLAG {
            fFailureActionsOnNonCrashFailures: BOOL(i32::from(wanted.on_non_crash)),
        },
    )
}


fn set_service_dacl(service: SC_HANDLE) -> Result<(), ServiceError> {
    let descriptor = descriptor_from_sddl(SERVICE_SDDL)?;
    // SAFETY: the handle is open with WRITE_DAC and `descriptor` keeps a valid descriptor allocated for the call.
    unsafe { SetServiceObjectSecurity(service, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR(descriptor.0)) }
        .map_err(|error| failure("SetServiceObjectSecurity", &error))
}


fn query2(service: SC_HANDLE, level: SERVICE_CONFIG) -> Result<(Vec<u8>, usize), ServiceError> {
    let mut buffer = vec![0u64; QUERY_BUFFER_WORDS];
    let base = buffer.as_ptr().addr();
    let mut needed = 0;
    // SAFETY: the pointer and length describe the live, writable, 8-byte aligned buffer; the slice ends with this block.
    let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), QUERY_BUFFER_WORDS * WORD_BYTES) };
    // SAFETY: the handle is open, `bytes` is writable for its length and `needed` is a valid out pointer.
    unsafe { QueryServiceConfig2W(service, level, Some(bytes), &mut needed) }.map_err(|error| failure("QueryServiceConfig2W", &error))?;
    Ok((words_to_bytes(&buffer), base))
}


fn read_back(service: SC_HANDLE) -> Result<crate::types::ConfigReadback, ServiceError> {
    let mut buffer = vec![0u64; QUERY_BUFFER_WORDS];
    let base = buffer.as_ptr().addr();
    let mut needed = 0;
    // SAFETY: the buffer is writable for the stated length, 8-byte aligned for the structure, and `needed` is a valid out pointer.
    unsafe {
        QueryServiceConfigW(
            service,
            Some(buffer.as_mut_ptr().cast()),
            u32::try_from(QUERY_BUFFER_WORDS * WORD_BYTES).unwrap_or(u32::MAX),
            &mut needed,
        )
    }
    .map_err(|error| failure("QueryServiceConfigW", &error))?;
    let mut config = parse_config(&words_to_bytes(&buffer), base)?;
    let (sid, _) = query2(service, SERVICE_CONFIG_SERVICE_SID_INFO)?;
    config.sid_type = parse_u32_answer(&sid, "SID type")?;
    let (delayed, _) = query2(service, SERVICE_CONFIG_DELAYED_AUTO_START_INFO)?;
    config.delayed_auto_start = parse_u32_answer(&delayed, "delayed start")? != 0;
    let (actions, actions_base) = query2(service, SERVICE_CONFIG_FAILURE_ACTIONS)?;
    let (flag, _) = query2(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG)?;
    config.failure = parse_failure_actions(&actions, actions_base)?;
    config.failure.on_non_crash = parse_u32_answer(&flag, "failure flag")? != 0;
    Ok(config)
}


fn read_dacl(service: SC_HANDLE) -> Result<crate::types::ParsedDescriptor, ServiceError> {
    let mut buffer = vec![0u64; QUERY_BUFFER_WORDS];
    let mut needed = 0;
    // SAFETY: the handle is open with READ_CONTROL, the buffer is writable for the stated length and `needed` is a valid out pointer.
    unsafe {
        QueryServiceObjectSecurity(
            service,
            OWNER_AND_DACL,
            Some(PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast())),
            u32::try_from(QUERY_BUFFER_WORDS * WORD_BYTES).unwrap_or(u32::MAX),
            &mut needed,
        )
    }
    .map_err(|error| failure("QueryServiceObjectSecurity", &error))?;
    Ok(crate::descriptor::parse_descriptor(&words_to_bytes(&buffer))?)
}


fn configure(service: SC_HANDLE, image: &str) -> Result<(), ServiceError> {
    change_config(service)?;
    set_failure_actions(service)?;
    change_config2(
        service,
        SERVICE_CONFIG_SERVICE_SID_INFO,
        &SERVICE_SID_INFO {
            dwServiceSidType: SERVICE_SID_TYPE_NONE,
        },
    )?;
    change_config2(
        service,
        SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
        &SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart: BOOL(0) },
    )?;
    set_service_dacl(service)?;
    compare_config(&expected_config(image), &read_back(service)?)?;
    compare_service_dacl(&read_dacl(service)?)
}


/// Registers the service (own process, automatic start, LocalSystem) with a quoted, judged image path, failure actions and a pinned service DACL, all read back; any failure after the creation deletes the service again.
pub fn register_service(spec: &ServiceSpec) -> Result<(), ServiceError> {
    let image = image_path(spec)?;
    check_volume("executable", &spec.executable)?;
    spec.arguments
        .iter()
        .enumerate()
        .try_for_each(|(index, argument)| check_volume(&format!("argument {index}"), argument))?;
    judge_binary(Path::new(&spec.executable))?;
    // SAFETY: both names are null (local machine, active database); a successful handle is owned by the guard below.
    let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE) }
        .map_err(|error| failure("OpenSCManagerW", &error))?;
    // SAFETY: the manager handle was just opened and nothing else owns it.
    let manager_guard = unsafe { Owned::new(manager) };
    let name = wide_null(&spec.name);
    let binary = wide_null(&image);
    // SAFETY: the manager handle is open, the strings are NUL terminated and outlive the call, the null pointers mean no group, tag, dependencies, account or password.
    let created = unsafe {
        CreateServiceW(
            *manager_guard,
            PCWSTR(name.as_ptr()),
            PCWSTR(name.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(binary.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|error| failure("CreateServiceW", &error))?;
    // SAFETY: the service handle was just created and nothing else owns it.
    let service = unsafe { Owned::new(created) };
    configure(*service, &image).inspect_err(|_| {
        // SAFETY: the service handle is open with DELETE access.
        if let Err(error) = unsafe { DeleteService(*service) } {
            warn!(%error, "the half configured service could not be deleted");
        }
    })
}
