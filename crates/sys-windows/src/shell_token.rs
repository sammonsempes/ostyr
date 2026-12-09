#![cfg(windows)]
use crate::descriptor::sid_to_string;
use crate::shell_token_judge::{judge_account, judge_token, none_group_sid, SHELL_ACCOUNT};
use crate::shell_token_layout::{parse_group_list, parse_list_count, parse_privileges, parse_single_sid, s4u_submission};
use crate::shell_token_types::{AccountFacts, ShellTokenError, TokenExpectation, TokenFacts, TokenStage};
use crate::sysmon_layout::{to_wide_nul, words_to_bytes};
use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows::core::{Owned, PCWSTR, PSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, HLOCAL, LUID, NTSTATUS};
use windows::Win32::Security::Authentication::Identity::{
    LsaClose, LsaDeregisterLogonProcess, LsaFreeMemory, LsaFreeReturnBuffer, LsaLogonUser, LsaLookupAuthenticationPackage, LsaNtStatusToWinError,
    LsaOpenPolicy, LsaQueryInformationPolicy, LsaRegisterLogonProcess, PolicyAccountDomainInformation, LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_STRING,
    POLICY_ACCOUNT_DOMAIN_INFO, SECURITY_LOGON_TYPE,
};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{
    AllocateLocallyUniqueId, CreateRestrictedToken, DuplicateTokenEx, GetLengthSid, GetTokenInformation, LookupAccountNameW, SecurityImpersonation,
    TokenCapabilities, TokenDeviceGroups, TokenElevation, TokenElevationType, TokenGroups, TokenImpersonationLevel, TokenIsAppContainer, TokenOwner,
    TokenPrimary, TokenPrivileges, TokenRestrictedSids, TokenSessionId, TokenType, TokenUIAccess, TokenUser, DISABLE_MAX_PRIVILEGE, PSID,
    QUOTA_LIMITS, SID_AND_ATTRIBUTES, SID_NAME_USE, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_SOURCE,
};
use windows::Win32::System::SystemInformation::{
    ComputerNameNetBIOS, GetComputerNameExW, VerSetConditionMask, VerifyVersionInfoW, OSVERSIONINFOEXW, VER_PRODUCT_TYPE,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};


const LOGON_PROCESS_NAME: &[u8] = b"OstyrShell";


const ORIGIN_NAME: &[u8] = b"OstyrShell";


const SOURCE_NAME: [i8; 8] = [b'O' as i8, b's' as i8, b't' as i8, b'y' as i8, b'r' as i8, 0, 0, 0];


const NETWORK_LOGON: SECURITY_LOGON_TYPE = SECURITY_LOGON_TYPE(3);


const POLICY_VIEW_LOCAL_INFORMATION: u32 = 1;


const ERROR_LOGON_TYPE_NOT_GRANTED: u32 = 1385;


const ERROR_ACCOUNT_DISABLED: u32 = 1331;


const ERROR_NONE_MAPPED: u32 = 1332;


const ERROR_OLD_WIN_VERSION: u32 = 1150;


const VER_EQUAL: u8 = 1;


const VER_NT_DOMAIN_CONTROLLER: u8 = 2;


const LOW_WORD_MASK: u32 = 0xFFFF;


const WORD_BYTES: usize = std::mem::size_of::<u64>();


const NAME_UNITS: usize = 256;


const SID_WORDS: usize = 16;


const SMALL_WORDS: usize = 8;


const U32_BYTES: u32 = 4;


const TOKEN_TYPE_IMPERSONATION: u32 = 2;


const MAX_PACKAGE_NAME_BYTES: usize = 128;


/// A token of the shell account, restricted and judged: only the safe facts leave the module, the handle stays inside the crate.
#[derive(Debug)]
pub struct ShellToken {
    pub user: String,
    pub(crate) handle: OwnedHandle,
}


struct LogonProcess(HANDLE);


impl Drop for LogonProcess {
    fn drop(&mut self) {
        // SAFETY: the handle came from `LsaRegisterLogonProcess` and is deregistered once, here.
        let status = unsafe { LsaDeregisterLogonProcess(self.0) };
        if status.0 < 0 {
            tracing::warn!("LsaDeregisterLogonProcess failed: {:#010x}", status.0);
        }
    }
}


struct ReturnBuffer(*mut c_void);


impl Drop for ReturnBuffer {
    fn drop(&mut self) {
        // SAFETY: the pointer is null or a buffer an LSA call returned, freed once, here.
        let status = (!self.0.is_null()).then(|| unsafe { LsaFreeReturnBuffer(self.0) });
        status
            .filter(|value| value.0 < 0)
            .iter()
            .for_each(|value| tracing::warn!("LsaFreeReturnBuffer failed: {:#010x}", value.0));
    }
}


struct PolicyHandle(LSA_HANDLE);


impl Drop for PolicyHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from `LsaOpenPolicy` and is closed once, here.
        let status = unsafe { LsaClose(self.0) };
        if status.0 < 0 {
            tracing::warn!("LsaClose failed: {:#010x}", status.0);
        }
    }
}


struct PolicyMemory(*mut c_void);


impl Drop for PolicyMemory {
    fn drop(&mut self) {
        // SAFETY: the pointer is null or a buffer `LsaQueryInformationPolicy` returned, freed once, here.
        let status = (!self.0.is_null()).then(|| unsafe { LsaFreeMemory(Some(self.0.cast_const())) });
        status
            .filter(|value| value.0 < 0)
            .iter()
            .for_each(|value| tracing::warn!("LsaFreeMemory failed: {:#010x}", value.0));
    }
}


fn windows_failure(operation: &'static str, error: &windows::core::Error) -> ShellTokenError {
    ShellTokenError::Windows {
        operation,
        code: error.code().0.cast_unsigned(),
    }
}


fn lsa_error(operation: &'static str, status: NTSTATUS) -> ShellTokenError {
    // SAFETY: the call only maps a status code to a Win32 code.
    let code = unsafe { LsaNtStatusToWinError(status) };
    match code {
        ERROR_LOGON_TYPE_NOT_GRANTED => ShellTokenError::LogonNotGranted,
        ERROR_ACCOUNT_DISABLED => ShellTokenError::AccountDisabled,
        other => ShellTokenError::Windows { operation, code: other },
    }
}


fn logon_error(status: NTSTATUS, substatus: i32) -> ShellTokenError {
    // SAFETY: the call only maps a status code to a Win32 code.
    let sub_code = unsafe { LsaNtStatusToWinError(NTSTATUS(substatus)) };
    if sub_code == ERROR_ACCOUNT_DISABLED {
        ShellTokenError::AccountDisabled
    } else {
        lsa_error("LsaLogonUser", status)
    }
}


fn lsa_check(operation: &'static str, status: NTSTATUS) -> Result<(), ShellTokenError> {
    (status.0 >= 0).then_some(()).ok_or_else(|| lsa_error(operation, status))
}


fn lsa_string(text: &[u8]) -> Result<(LSA_STRING, Vec<u8>), ShellTokenError> {
    let mut owned = text.to_vec();
    let length = u16::try_from(owned.len()).map_err(|_| ShellTokenError::NameTooLong)?;
    let maximum = u16::try_from(owned.len().min(MAX_PACKAGE_NAME_BYTES)).map_err(|_| ShellTokenError::NameTooLong)?;
    let string = LSA_STRING {
        Length: length,
        MaximumLength: maximum.max(length),
        Buffer: PSTR(owned.as_mut_ptr()),
    };
    Ok((string, owned))
}


fn computer_name() -> Result<String, ShellTokenError> {
    let mut buffer = vec![u16::default(); NAME_UNITS];
    let mut size = u32::try_from(buffer.len()).map_err(|_| ShellTokenError::NameTooLong)?;
    // SAFETY: the buffer is writable for `size` units, which is what the call is told.
    unsafe { GetComputerNameExW(ComputerNameNetBIOS, Some(PWSTR(buffer.as_mut_ptr())), &mut size) }
        .map_err(|error| windows_failure("GetComputerNameExW", &error))?;
    let units = buffer.get(..usize::try_from(size).map_err(|_| ShellTokenError::NameTooLong)?);
    Ok(String::from_utf16_lossy(units.ok_or(ShellTokenError::NameTooLong)?))
}


fn sid_text(sid: PSID) -> Result<String, ShellTokenError> {
    // SAFETY: the SID is valid for the call; the length is read from its header.
    let length = unsafe { GetLengthSid(sid) };
    let size = usize::try_from(length).map_err(|_| ShellTokenError::Malformed("SID length"))?;
    // SAFETY: the SID is `size` bytes long as just reported and outlives the slice, which ends with this function.
    let bytes = unsafe { std::slice::from_raw_parts(sid.0.cast::<u8>(), size) };
    Ok(sid_to_string(bytes)?)
}


fn account_domain_sid() -> Result<String, ShellTokenError> {
    let attributes = LSA_OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>()).map_err(|_| ShellTokenError::Malformed("attributes size"))?,
        ..Default::default()
    };
    let mut policy = LSA_HANDLE::default();
    // SAFETY: the attributes and the out handle are valid for the call.
    let opened = unsafe { LsaOpenPolicy(None, &attributes, POLICY_VIEW_LOCAL_INFORMATION, &mut policy) };
    lsa_check("LsaOpenPolicy", opened)?;
    let guard = PolicyHandle(policy);
    let mut buffer: *mut c_void = std::ptr::null_mut();
    // SAFETY: the policy handle is open and `buffer` is a valid out pointer.
    let queried = unsafe { LsaQueryInformationPolicy(guard.0, PolicyAccountDomainInformation, &mut buffer) };
    let memory = PolicyMemory(buffer);
    lsa_check("LsaQueryInformationPolicy", queried)?;
    // SAFETY: on success the buffer holds a `POLICY_ACCOUNT_DOMAIN_INFO` that `memory` keeps allocated.
    let information = unsafe { memory.0.cast::<POLICY_ACCOUNT_DOMAIN_INFO>().as_ref() };
    sid_text(information.ok_or(ShellTokenError::Malformed("no account domain"))?.DomainSid)
}


fn is_domain_controller() -> Result<bool, ShellTokenError> {
    let mut version = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: u32::try_from(std::mem::size_of::<OSVERSIONINFOEXW>()).map_err(|_| ShellTokenError::Malformed("version size"))?,
        wProductType: VER_NT_DOMAIN_CONTROLLER,
        ..Default::default()
    };
    // SAFETY: the call only combines a condition mask.
    let mask = unsafe { VerSetConditionMask(0, VER_PRODUCT_TYPE, VER_EQUAL) };
    // SAFETY: the version structure is valid for the call.
    let verified = unsafe { VerifyVersionInfoW(&mut version, VER_PRODUCT_TYPE, mask) };
    match verified {
        Ok(()) => Ok(true),
        Err(error) if error.code().0.cast_unsigned() & LOW_WORD_MASK == ERROR_OLD_WIN_VERSION => Ok(false),
        Err(error) => Err(windows_failure("VerifyVersionInfoW", &error)),
    }
}


fn lookup_account(computer: &str, account: &str, domain: String) -> Result<AccountFacts, ShellTokenError> {
    let name = to_wide_nul(&format!("{computer}\\{account}"));
    let mut sid_words = vec![u64::default(); SID_WORDS];
    let mut sid_size = u32::try_from(SID_WORDS * WORD_BYTES).map_err(|_| ShellTokenError::NameTooLong)?;
    let mut domain_buffer = vec![u16::default(); NAME_UNITS];
    let mut domain_size = u32::try_from(NAME_UNITS).map_err(|_| ShellTokenError::NameTooLong)?;
    let mut name_use = SID_NAME_USE::default();
    // SAFETY: the name is NUL-terminated, the buffers are writable for the sizes given and every out pointer is valid.
    let looked_up = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name.as_ptr()),
            Some(PSID(sid_words.as_mut_ptr().cast())),
            &mut sid_size,
            Some(PWSTR(domain_buffer.as_mut_ptr())),
            &mut domain_size,
            &mut name_use,
        )
    };
    looked_up.map_err(|error| match error.code().0.cast_unsigned() & LOW_WORD_MASK {
        ERROR_NONE_MAPPED => ShellTokenError::Account {
            reason: "the account does not exist on this machine",
        },
        _ => windows_failure("LookupAccountNameW", &error),
    })?;
    Ok(AccountFacts {
        sid: sid_to_string(&words_to_bytes(&sid_words))?,
        domain,
        name_use: name_use.0.cast_unsigned(),
        domain_controller: is_domain_controller()?,
    })
}


fn logon_handle(computer: &str, account: &str) -> Result<OwnedHandle, ShellTokenError> {
    let (process_name, _process_text) = lsa_string(LOGON_PROCESS_NAME)?;
    let mut lsa = HANDLE::default();
    let mut security_mode = u32::default();
    // SAFETY: the name string points at a live buffer and both out pointers are valid.
    let registered = unsafe { LsaRegisterLogonProcess(&process_name, &mut lsa, &mut security_mode) };
    lsa_check("LsaRegisterLogonProcess", registered)?;
    let process = LogonProcess(lsa);
    let (package_name, _package_text) = lsa_string(MSV1_0_PACKAGE_NAME_TEXT)?;
    let mut package = u32::default();
    // SAFETY: the LSA handle is open, the name string points at a live buffer and `package` is a valid out pointer.
    let found = unsafe { LsaLookupAuthenticationPackage(process.0, &package_name, &mut package) };
    lsa_check("LsaLookupAuthenticationPackage", found)?;
    let length_probe = s4u_submission(0, account, computer)?;
    let mut words = vec![u64::default(); length_probe.len().div_ceil(WORD_BYTES)];
    let bytes = s4u_submission(words.as_ptr().addr(), account, computer)?;
    words.iter_mut().zip(bytes.chunks(WORD_BYTES)).for_each(|(word, chunk)| {
        let mut padded = [u8::default(); WORD_BYTES];
        padded.iter_mut().zip(chunk).for_each(|(target, source)| *target = *source);
        *word = u64::from_ne_bytes(padded);
    });
    let submission_length = u32::try_from(bytes.len()).map_err(|_| ShellTokenError::NameTooLong)?;
    let (origin, _origin_text) = lsa_string(ORIGIN_NAME)?;
    let mut identifier = LUID::default();
    // SAFETY: the out pointer is valid for the call.
    unsafe { AllocateLocallyUniqueId(&mut identifier) }.map_err(|error| windows_failure("AllocateLocallyUniqueId", &error))?;
    let source = TOKEN_SOURCE {
        SourceName: SOURCE_NAME,
        SourceIdentifier: identifier,
    };
    let mut profile: *mut c_void = std::ptr::null_mut();
    let mut profile_length = u32::default();
    let mut logon_id = LUID::default();
    let mut token = HANDLE::default();
    let mut quotas = QUOTA_LIMITS::default();
    let mut substatus = i32::default();
    // SAFETY: the submission buffer is `submission_length` bytes, aligned, and outlives the call; every other pointer is a valid local.
    let logged_on = unsafe {
        LsaLogonUser(
            process.0,
            &origin,
            NETWORK_LOGON,
            package,
            words.as_ptr().cast(),
            submission_length,
            None,
            &source,
            &mut profile,
            &mut profile_length,
            &mut logon_id,
            &mut token,
            &mut quotas,
            &mut substatus,
        )
    };
    let _profile_guard = ReturnBuffer(profile);
    (logged_on.0 >= 0).then_some(()).ok_or_else(|| logon_error(logged_on, substatus))?;
    // SAFETY: the call succeeded, so the token handle is new and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(token.0) })
}


const MSV1_0_PACKAGE_NAME_TEXT: &[u8] = b"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";


fn fetch_token(token: HANDLE, class: TOKEN_INFORMATION_CLASS, buffer: &mut [u64]) -> (windows::core::Result<()>, usize) {
    let mut needed = u32::default();
    let capacity = u32::try_from(buffer.len() * WORD_BYTES).unwrap_or(0);
    // SAFETY: the buffer holds `capacity` writable bytes, aligned for a pointer, and `needed` is a valid out pointer.
    let answer = unsafe { GetTokenInformation(token, class, Some(buffer.as_mut_ptr().cast()), capacity, &mut needed) };
    (answer, usize::try_from(needed).unwrap_or(0))
}


fn token_bytes(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<(Vec<u8>, usize), ShellTokenError> {
    let mut small = vec![u64::default(); SMALL_WORDS];
    let (first, needed) = fetch_token(token, class, &mut small);
    match first {
        Ok(()) => Ok((words_to_bytes(&small), small.as_ptr().addr())),
        Err(_) if needed > SMALL_WORDS * WORD_BYTES => {
            let mut large = vec![u64::default(); needed.div_ceil(WORD_BYTES)];
            fetch_token(token, class, &mut large)
                .0
                .map_err(|error| windows_failure("GetTokenInformation", &error))?;
            Ok((words_to_bytes(&large), large.as_ptr().addr()))
        }
        Err(error) => Err(windows_failure("GetTokenInformation", &error)),
    }
}


fn token_u32(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<u32, ShellTokenError> {
    let mut value = u32::default();
    let mut needed = u32::default();
    // SAFETY: the buffer is one `u32`, which is the size the call is told, and `needed` is a valid out pointer.
    unsafe { GetTokenInformation(token, class, Some(std::ptr::from_mut(&mut value).cast()), U32_BYTES, &mut needed) }
        .map_err(|error| windows_failure("GetTokenInformation", &error))?;
    Ok(value)
}


fn token_list_count(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<usize, ShellTokenError> {
    parse_list_count(&token_bytes(token, class)?.0)
}


fn token_sid(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<String, ShellTokenError> {
    let (bytes, base) = token_bytes(token, class)?;
    parse_single_sid(&bytes, base)
}


fn read_facts(token: HANDLE) -> Result<TokenFacts, ShellTokenError> {
    let (group_bytes, group_base) = token_bytes(token, TokenGroups)?;
    let token_type = token_u32(token, TokenType)?;
    let impersonation_level = (token_type == TOKEN_TYPE_IMPERSONATION)
        .then(|| token_u32(token, TokenImpersonationLevel))
        .transpose()?;
    Ok(TokenFacts {
        user: token_sid(token, TokenUser)?,
        owner: token_sid(token, TokenOwner)?,
        groups: parse_group_list(&group_bytes, group_base)?,
        restricted_sids: token_list_count(token, TokenRestrictedSids)?,
        privileges: parse_privileges(&token_bytes(token, TokenPrivileges)?.0)?,
        elevation_type: token_u32(token, TokenElevationType)?,
        elevated: token_u32(token, TokenElevation)? != 0,
        session_id: token_u32(token, TokenSessionId)?,
        app_container: token_u32(token, TokenIsAppContainer)? != 0,
        capabilities: token_list_count(token, TokenCapabilities)?,
        ui_access: token_u32(token, TokenUIAccess)? != 0,
        device_groups: token_list_count(token, TokenDeviceGroups)?,
        impersonation_level,
    })
}


fn handle_of(handle: &OwnedHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}


fn restricted_handle(raw: &OwnedHandle, none_sid: Option<&str>) -> Result<OwnedHandle, ShellTokenError> {
    let mut primary = HANDLE::default();
    // SAFETY: the token is open and `primary` is a valid out pointer.
    unsafe {
        DuplicateTokenEx(
            handle_of(raw),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        )
    }
    .map_err(|error| windows_failure("DuplicateTokenEx", &error))?;
    // SAFETY: the duplicate is new and nothing else owns it.
    let duplicate = unsafe { OwnedHandle::from_raw_handle(primary.0) };
    let mut sid = PSID::default();
    let text = none_sid.map(to_wide_nul);
    text.iter()
        .try_for_each(|wide| {
            // SAFETY: the string is NUL-terminated and `sid` is a valid out pointer.
            unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut sid) }
        })
        .map_err(|error| windows_failure("ConvertStringSidToSidW", &error))?;
    // SAFETY: on success the SID was allocated by the call for the caller to free with `LocalFree`; null is ignored by the guard.
    let _sid_guard = unsafe { Owned::new(HLOCAL(sid.0)) };
    let disabled = [SID_AND_ATTRIBUTES { Sid: sid, Attributes: 0 }];
    let to_disable: Option<&[SID_AND_ATTRIBUTES]> = text.is_some().then_some(&disabled);
    let mut restricted = HANDLE::default();
    // SAFETY: the duplicate is open, the SID array points at a live SID and `restricted` is a valid out pointer.
    unsafe { CreateRestrictedToken(handle_of(&duplicate), DISABLE_MAX_PRIVILEGE, to_disable, None, None, &mut restricted) }
        .map_err(|error| windows_failure("CreateRestrictedToken", &error))?;
    // SAFETY: the restricted token is new and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(restricted.0) })
}


/// What the two stages of the shell token read, unjudged: for the live proof tools.
pub struct TokenInspection {
    pub raw: TokenFacts,
    pub restricted: TokenFacts,
    pub account: AccountFacts,
}


fn establish(account_name: &str, strict: bool) -> Result<(AccountFacts, TokenFacts, TokenFacts, OwnedHandle), ShellTokenError> {
    let computer = computer_name()?;
    let domain = account_domain_sid()?;
    let account = lookup_account(&computer, account_name, domain.clone())?;
    judge_account(&account)?;
    let raw = logon_handle(&computer, account_name)?;
    let raw_facts = read_facts(handle_of(&raw))?;
    let raw_expectation = TokenExpectation {
        user: account.sid.clone(),
        domain: domain.clone(),
        stage: TokenStage::Raw,
    };
    strict.then(|| judge_token(&raw_facts, &raw_expectation)).transpose()?;
    let none = none_group_sid(&domain);
    let none_present = raw_facts.groups.iter().any(|entry| entry.sid == none);
    let restricted = restricted_handle(&raw, none_present.then_some(none.as_str()))?;
    let restricted_facts = read_facts(handle_of(&restricted))?;
    let final_expectation = TokenExpectation {
        stage: TokenStage::Final,
        ..raw_expectation
    };
    strict.then(|| judge_token(&restricted_facts, &final_expectation)).transpose()?;
    Ok((account, raw_facts, restricted_facts, restricted))
}


/// Logs the shell account on with an S4U token, judges it, restricts it and judges the restricted primary token again.
pub fn open_shell_token() -> Result<ShellToken, ShellTokenError> {
    open_named_shell_token(SHELL_ACCOUNT)
}


/// `open_shell_token` for another local account name: the same judgement, so tests can use an account that does not exist.
pub fn open_named_shell_token(account_name: &str) -> Result<ShellToken, ShellTokenError> {
    let (account, _raw, _restricted, handle) = establish(account_name, true)?;
    Ok(ShellToken { user: account.sid, handle })
}


/// The same logon without judging either token: the facts of both, for the lab proofs.
pub fn inspect_shell_token() -> Result<TokenInspection, ShellTokenError> {
    let (account, raw, restricted, _handle) = establish(SHELL_ACCOUNT, false)?;
    Ok(TokenInspection { raw, restricted, account })
}


/// Opens the token of a process (`TOKEN_QUERY`) and reads its facts: the check of the shell the spawn started.
pub(crate) fn process_token_facts(process: &OwnedHandle) -> Result<TokenFacts, ShellTokenError> {
    let mut opened = HANDLE::default();
    // SAFETY: the process handle is open for the call and `opened` is a valid out pointer.
    unsafe { OpenProcessToken(handle_of(process), TOKEN_QUERY, &mut opened) }.map_err(|error| windows_failure("OpenProcessToken", &error))?;
    // SAFETY: the token handle was just returned and nothing else owns it.
    let token = unsafe { OwnedHandle::from_raw_handle(opened.0) };
    read_facts(handle_of(&token))
}


/// Reads the facts of a returned token again from its own handle.
pub fn shell_token_facts(token: &ShellToken) -> Result<TokenFacts, ShellTokenError> {
    read_facts(handle_of(&token.handle))
}


/// A primary duplicate of the calling process's own token that only claims to belong to `claimed_user`: for tests that start a child of the wrong user.
pub fn caller_token_claiming(claimed_user: &str) -> Result<ShellToken, ShellTokenError> {
    let mut opened = HANDLE::default();
    // SAFETY: the call returns the pseudo-handle of the current process, which needs no closing.
    let current = unsafe { GetCurrentProcess() };
    // SAFETY: the pseudo-handle is valid and `opened` is a valid out pointer.
    unsafe { OpenProcessToken(current, TOKEN_DUPLICATE | TOKEN_QUERY, &mut opened) }.map_err(|error| windows_failure("OpenProcessToken", &error))?;
    // SAFETY: the token handle was just returned and nothing else owns it.
    let own = unsafe { OwnedHandle::from_raw_handle(opened.0) };
    let mut primary = HANDLE::default();
    // SAFETY: the token is open and `primary` is a valid out pointer.
    unsafe {
        DuplicateTokenEx(
            handle_of(&own),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        )
    }
    .map_err(|error| windows_failure("DuplicateTokenEx", &error))?;
    // SAFETY: the duplicate is new and nothing else owns it.
    let handle = unsafe { OwnedHandle::from_raw_handle(primary.0) };
    Ok(ShellToken {
        user: claimed_user.to_string(),
        handle,
    })
}
