use crate::types::TestResult;
use sys_windows::sysmon_layout::{
    failure_code, parse_filter_entry, parse_instance_entry, parse_list, parse_service_config, split_multi_sz, status_state, to_wide_nul,
    windows_failure, words_to_bytes,
};
use sys_windows::sysmon_read::{MAX_FILTER_NAME_UNITS, MAX_IMAGE_PATH_UNITS, MAX_MOUNT_POINTS};
use sys_windows::types::{FilterInstance, LoadedFilter, RefusedEntry, SysmonReadError};


const MINIFILTER: u32 = 1;


const LEGACY: u32 = 2;


const BUFFER_BYTES: usize = 192;


const FLAGS_AT: usize = 4;


const INSTANCES_AT: usize = 16;


const NAME_AT: usize = 20;


const ALTITUDE_AT: usize = 24;


const VOLUME_AT: usize = 28;


const FILTER_AT: usize = 32;


const FILTER_NAME_TEXT: usize = 64;


const FILTER_ALTITUDE_TEXT: usize = 96;


const INSTANCE_FILTER_TEXT: usize = 40;


const INSTANCE_NAME_TEXT: usize = 58;


const INSTANCE_ALTITUDE_TEXT: usize = 94;


const INSTANCE_VOLUME_TEXT: usize = 106;


const SHORT_LENGTHS: [usize; 6] = [0, 6, 18, 20, 22, 24];


const OUT_OF_BUFFER: u16 = 4000;


const ODD_LENGTH: u16 = 3;


const TOO_LONG_BYTES: u16 = 1024;


const FOUR_BYTES: u16 = 4;


const INSTANCE_COUNT: u32 = 3;


const SERVICE_BUFFER_BYTES: usize = 160;


const SERVICE_TEXT_OFFSET: usize = 64;


const POINTER_OFFSET: usize = 16;


const START_AT: usize = 4;


const BASE: usize = 0x1000;


const SERVICE_TYPE: u32 = 1;


const START_TYPE: u32 = 3;


const STATE_RUNNING: u32 = 4;


const STATUS_BYTES: usize = 36;


const SHORT_STATUS_BYTES: usize = 6;


const HIGH_SURROGATE: u16 = 0xd800;


const MISSING: u32 = 2;


const PATH_MISSING: u32 = 3;


const SERVICE_MISSING: u32 = 1060;


const NO_MORE: u32 = 259;


const OTHER_CODE: u32 = 5;


const FILTER_NOT_FOUND: u32 = 0x801f_0013;


const WIN32_MISSING_HRESULT: u32 = 0x8007_0002;


const FILTER_FACILITY_OTHER: u32 = 0x801f_0001;


const WORD: u64 = 0x0102_0304_0506_0708;


const UNIT_BYTES: usize = 2;


fn put(buffer: &mut [u8], offset: usize, data: &[u8]) {
    buffer.iter_mut().skip(offset).zip(data).for_each(|(slot, byte)| *slot = *byte);
}


fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}


fn put_ref(buffer: &mut [u8], length_at: usize, length: u16, offset: u16) {
    put(buffer, length_at, &length.to_le_bytes());
    put(buffer, length_at + UNIT_BYTES, &offset.to_le_bytes());
}


fn put_text(buffer: &mut [u8], length_at: usize, text: &str, offset: usize) -> TestResult {
    let bytes = utf16_bytes(text);
    put_ref(buffer, length_at, u16::try_from(bytes.len())?, u16::try_from(offset)?);
    put(buffer, offset, &bytes);
    Ok(())
}


fn filter_buffer(flags: u32) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buffer = vec![0; BUFFER_BYTES];
    put(&mut buffer, FLAGS_AT, &flags.to_le_bytes());
    put(&mut buffer, INSTANCES_AT, &INSTANCE_COUNT.to_le_bytes());
    put_text(&mut buffer, NAME_AT, "SysmonDrv", FILTER_NAME_TEXT)?;
    put_text(&mut buffer, ALTITUDE_AT, "385201", FILTER_ALTITUDE_TEXT)?;
    Ok(buffer)
}


fn instance_buffer() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buffer = vec![0; BUFFER_BYTES];
    put(&mut buffer, FLAGS_AT, &MINIFILTER.to_le_bytes());
    put_text(&mut buffer, FILTER_AT, "SysmonDrv", INSTANCE_FILTER_TEXT)?;
    put_text(&mut buffer, NAME_AT, "SysmonDrv Instance", INSTANCE_NAME_TEXT)?;
    put_text(&mut buffer, ALTITUDE_AT, "385201", INSTANCE_ALTITUDE_TEXT)?;
    put_text(&mut buffer, VOLUME_AT, "\\Device\\HarddiskVolume3", INSTANCE_VOLUME_TEXT)?;
    Ok(buffer)
}


#[test]
fn a_minifilter_entry_gives_name_altitude_and_instances() -> TestResult {
    let entry = parse_filter_entry(&filter_buffer(MINIFILTER)?)?;
    assert_eq!(
        entry,
        Some(LoadedFilter {
            name: "SysmonDrv".to_owned(),
            altitude: "385201".to_owned(),
            instances: INSTANCE_COUNT
        })
    );
    Ok(())
}


#[test]
fn a_legacy_filter_entry_is_skipped() -> TestResult {
    assert_eq!(parse_filter_entry(&filter_buffer(LEGACY)?)?, None);
    Ok(())
}


#[test]
fn a_truncated_filter_entry_is_malformed_at_every_field() -> TestResult {
    let full = filter_buffer(MINIFILTER)?;
    for length in SHORT_LENGTHS {
        let cut = full.get(..length).ok_or("cut past the buffer")?;
        assert!(matches!(parse_filter_entry(cut), Err(SysmonReadError::Malformed { .. })), "{length}");
    }
    Ok(())
}


#[test]
fn a_filter_text_outside_its_buffer_is_malformed_and_a_long_one_is_named() -> TestResult {
    let mut name_outside = filter_buffer(MINIFILTER)?;
    put_ref(&mut name_outside, NAME_AT, FOUR_BYTES, OUT_OF_BUFFER);
    assert!(matches!(
        parse_filter_entry(&name_outside),
        Err(SysmonReadError::Malformed { what: "filter name" })
    ));
    let mut altitude_outside = filter_buffer(MINIFILTER)?;
    put_ref(&mut altitude_outside, ALTITUDE_AT, FOUR_BYTES, OUT_OF_BUFFER);
    assert!(matches!(
        parse_filter_entry(&altitude_outside),
        Err(SysmonReadError::Malformed { what: "filter altitude" })
    ));
    let mut odd = filter_buffer(MINIFILTER)?;
    put_ref(&mut odd, NAME_AT, ODD_LENGTH, u16::try_from(FILTER_NAME_TEXT)?);
    assert!(matches!(parse_filter_entry(&odd), Err(SysmonReadError::Malformed { .. })));
    let mut long = filter_buffer(MINIFILTER)?;
    put_ref(&mut long, NAME_AT, TOO_LONG_BYTES, 0);
    assert!(matches!(parse_filter_entry(&long), Err(SysmonReadError::TooLarge { .. })));
    let mut surrogate = filter_buffer(MINIFILTER)?;
    put(&mut surrogate, FILTER_NAME_TEXT, &HIGH_SURROGATE.to_le_bytes());
    put_ref(&mut surrogate, NAME_AT, u16::try_from(UNIT_BYTES)?, u16::try_from(FILTER_NAME_TEXT)?);
    assert!(matches!(parse_filter_entry(&surrogate), Err(SysmonReadError::BadText { .. })));
    Ok(())
}


#[test]
fn an_instance_entry_gives_filter_instance_altitude_and_volume() -> TestResult {
    assert_eq!(
        parse_instance_entry(&instance_buffer()?)?,
        Some(FilterInstance {
            filter: "SysmonDrv".to_owned(),
            instance: "SysmonDrv Instance".to_owned(),
            altitude: "385201".to_owned(),
            volume_device: "\\Device\\HarddiskVolume3".to_owned(),
        })
    );
    let mut legacy = instance_buffer()?;
    put(&mut legacy, FLAGS_AT, &LEGACY.to_le_bytes());
    assert_eq!(parse_instance_entry(&legacy)?, None);
    assert!(matches!(
        parse_instance_entry(&[]),
        Err(SysmonReadError::Malformed { what: "instance flags" })
    ));
    Ok(())
}


#[test]
fn each_instance_text_outside_its_buffer_is_named() -> TestResult {
    for (length_at, name) in [
        (FILTER_AT, "instance filter"),
        (NAME_AT, "instance name"),
        (ALTITUDE_AT, "instance altitude"),
        (VOLUME_AT, "instance volume"),
    ] {
        let mut buffer = instance_buffer()?;
        put_ref(&mut buffer, length_at, FOUR_BYTES, OUT_OF_BUFFER);
        assert!(
            matches!(parse_instance_entry(&buffer), Err(SysmonReadError::Malformed { what }) if what == name),
            "{name}"
        );
    }
    Ok(())
}


fn service_buffer(pointer: usize, text: &[u8]) -> Vec<u8> {
    let mut buffer = vec![0; SERVICE_BUFFER_BYTES];
    put(&mut buffer, 0, &SERVICE_TYPE.to_le_bytes());
    put(&mut buffer, START_AT, &START_TYPE.to_le_bytes());
    put(&mut buffer, POINTER_OFFSET, &pointer.to_le_bytes());
    put(&mut buffer, SERVICE_TEXT_OFFSET, text);
    buffer
}


#[test]
fn a_service_config_gives_types_and_the_raw_image_path() -> TestResult {
    let raw = "%SystemRoot%\\Sysmon64.exe";
    let buffer = service_buffer(BASE + SERVICE_TEXT_OFFSET, &utf16_bytes(raw));
    assert_eq!(parse_service_config(&buffer, BASE)?, (SERVICE_TYPE, START_TYPE, raw.to_owned()));
    Ok(())
}


#[test]
fn a_damaged_service_config_is_refused_by_name() -> TestResult {
    let good = service_buffer(BASE + SERVICE_TEXT_OFFSET, &utf16_bytes("x"));
    assert!(matches!(
        parse_service_config(&[], BASE),
        Err(SysmonReadError::Malformed { what: "service type" })
    ));
    let type_only = good.get(..START_AT).ok_or("cut")?;
    assert!(matches!(
        parse_service_config(type_only, BASE),
        Err(SysmonReadError::Malformed { what: "service start type" })
    ));
    let no_pointer = good.get(..POINTER_OFFSET).ok_or("cut")?;
    assert!(matches!(parse_service_config(no_pointer, BASE), Err(SysmonReadError::Malformed { .. })));
    assert!(matches!(
        parse_service_config(&good, BASE + BUFFER_BYTES * BUFFER_BYTES),
        Err(SysmonReadError::Malformed { .. })
    ));
    let beyond = service_buffer(BASE + SERVICE_BUFFER_BYTES + 1, &[]);
    assert!(matches!(parse_service_config(&beyond, BASE), Err(SysmonReadError::Malformed { .. })));
    let surrogate = service_buffer(BASE + SERVICE_TEXT_OFFSET, &HIGH_SURROGATE.to_le_bytes());
    assert!(matches!(parse_service_config(&surrogate, BASE), Err(SysmonReadError::BadText { .. })));
    Ok(())
}


#[test]
fn an_image_path_without_a_nul_over_the_cap_is_too_large() -> TestResult {
    let text_at = POINTER_OFFSET + std::mem::size_of::<usize>();
    let mut long = vec![0; text_at];
    put(&mut long, POINTER_OFFSET, &(BASE + text_at).to_le_bytes());
    long.extend(std::iter::repeat_n(b'a', (MAX_IMAGE_PATH_UNITS + UNIT_BYTES) * UNIT_BYTES));
    assert!(matches!(
        parse_service_config(&long, BASE),
        Err(SysmonReadError::TooLarge { what: "image path", .. })
    ));
    Ok(())
}


#[test]
fn the_state_sits_at_offset_four_of_the_status() -> TestResult {
    let mut status = vec![0; STATUS_BYTES];
    put(&mut status, START_AT, &STATE_RUNNING.to_le_bytes());
    assert_eq!(status_state(&status)?, STATE_RUNNING);
    assert!(matches!(
        status_state(&[0; SHORT_STATUS_BYTES]),
        Err(SysmonReadError::Malformed { what: "service status" })
    ));
    Ok(())
}


#[test]
fn a_multi_string_list_stops_at_the_empty_string() -> TestResult {
    let units = "C:\\\0D:\\Mount\\\0\0".encode_utf16().collect::<Vec<u16>>();
    assert_eq!(split_multi_sz(&units, "mounts")?, vec!["C:\\".to_owned(), "D:\\Mount\\".to_owned()]);
    assert!(split_multi_sz(&[0, 0], "mounts")?.is_empty());
    assert!(split_multi_sz(&[], "mounts")?.is_empty());
    Ok(())
}


#[test]
fn a_multi_string_list_is_bounded_and_checked() -> TestResult {
    let many = "a\0".repeat(MAX_MOUNT_POINTS + 1).encode_utf16().collect::<Vec<u16>>();
    assert!(matches!(
        split_multi_sz(&many, "mounts"),
        Err(SysmonReadError::TooMany { what: "mounts", .. })
    ));
    let exact = "a\0".repeat(MAX_MOUNT_POINTS).encode_utf16().collect::<Vec<u16>>();
    assert_eq!(split_multi_sz(&exact, "mounts")?.len(), MAX_MOUNT_POINTS);
    let long = std::iter::repeat_n(u16::from(b'a'), MAX_FILTER_NAME_UNITS + 1)
        .chain([0, 0])
        .collect::<Vec<u16>>();
    assert!(matches!(split_multi_sz(&long, "mounts"), Err(SysmonReadError::TooLarge { .. })));
    Ok(())
}


#[test]
fn words_come_back_in_memory_order_and_text_gets_its_nul() -> TestResult {
    assert_eq!(words_to_bytes(&[WORD]), WORD.to_ne_bytes().to_vec());
    assert!(words_to_bytes(&[]).is_empty());
    assert_eq!(to_wide_nul("ab"), vec![u16::from(b'a'), u16::from(b'b'), 0]);
    Ok(())
}


#[test]
fn missing_things_are_not_found_and_other_codes_keep_only_the_code() -> TestResult {
    assert!(matches!(windows_failure("Op", "key", MISSING), SysmonReadError::NotFound { what: "key" }));
    assert!(matches!(
        windows_failure("Op", "key", PATH_MISSING),
        SysmonReadError::NotFound { what: "key" }
    ));
    assert!(matches!(
        windows_failure("Op", "service", SERVICE_MISSING),
        SysmonReadError::NotFound { what: "service" }
    ));
    assert!(matches!(
        windows_failure("Op", "key", OTHER_CODE),
        SysmonReadError::Windows {
            operation: "Op",
            code: OTHER_CODE
        }
    ));
    assert!(matches!(windows_failure("Op", "key", NO_MORE), SysmonReadError::Windows { .. }));
    Ok(())
}


#[test]
fn a_win32_hresult_gives_its_code_and_a_filter_manager_one_stays_whole() -> TestResult {
    assert_eq!(failure_code(WIN32_MISSING_HRESULT), MISSING);
    assert_eq!(failure_code(FILTER_NOT_FOUND), FILTER_NOT_FOUND);
    assert_eq!(failure_code(OTHER_CODE), OTHER_CODE);
    assert!(matches!(
        windows_failure("Op", "filter", FILTER_NOT_FOUND),
        SysmonReadError::NotFound { what: "filter" }
    ));
    assert!(matches!(
        windows_failure("Op", "filter", FILTER_FACILITY_OTHER),
        SysmonReadError::Windows {
            code: FILTER_FACILITY_OTHER,
            ..
        }
    ));
    Ok(())
}


#[test]
fn a_filter_or_instance_name_with_an_embedded_nul_is_refused_by_name() -> TestResult {
    let mut filter = filter_buffer(MINIFILTER)?;
    put_text(&mut filter, NAME_AT, "Sys\u{0}mon", FILTER_NAME_TEXT)?;
    assert!(matches!(
        parse_filter_entry(&filter),
        Err(SysmonReadError::BadText { what: "filter name" })
    ));
    let mut instance = instance_buffer()?;
    put_text(&mut instance, NAME_AT, "Sysmon\u{0}", INSTANCE_NAME_TEXT)?;
    assert!(matches!(
        parse_instance_entry(&instance),
        Err(SysmonReadError::BadText { what: "instance name" })
    ));
    Ok(())
}


#[test]
fn a_filter_with_a_nul_in_its_name_is_refused_alone_with_its_index() -> TestResult {
    let mut bad = filter_buffer(MINIFILTER)?;
    put_text(&mut bad, NAME_AT, "Sys\u{0}mon", FILTER_NAME_TEXT)?;
    let legacy = filter_buffer(LEGACY)?;
    let good = filter_buffer(MINIFILTER)?;
    let (filters, refused) = parse_list(&[bad, legacy, good], parse_filter_entry)?;
    assert_eq!(
        filters,
        [LoadedFilter {
            name: "SysmonDrv".to_owned(),
            altitude: "385201".to_owned(),
            instances: INSTANCE_COUNT
        }]
    );
    assert_eq!(
        refused,
        [RefusedEntry {
            what: "filter name",
            index: 0
        }]
    );
    Ok(())
}


#[test]
fn a_legacy_entry_before_a_bad_one_does_not_shift_the_refused_index() -> TestResult {
    let legacy = filter_buffer(LEGACY)?;
    let mut bad = filter_buffer(MINIFILTER)?;
    put_text(&mut bad, NAME_AT, "Sys\u{0}mon", FILTER_NAME_TEXT)?;
    let good = filter_buffer(MINIFILTER)?;
    let (filters, refused) = parse_list(&[legacy, bad, good], parse_filter_entry)?;
    assert_eq!(filters.len(), 1);
    assert_eq!(
        refused,
        [RefusedEntry {
            what: "filter name",
            index: 1
        }]
    );
    Ok(())
}


#[test]
fn an_instance_with_a_nul_in_its_name_is_refused_alone_with_its_index() -> TestResult {
    let good = instance_buffer()?;
    let mut bad = instance_buffer()?;
    put_text(&mut bad, NAME_AT, "Sysmon\u{0}x", INSTANCE_NAME_TEXT)?;
    let (instances, refused) = parse_list(&[good, bad], parse_instance_entry)?;
    assert_eq!(instances.len(), 1);
    assert_eq!(
        refused,
        [RefusedEntry {
            what: "instance name",
            index: 1
        }]
    );
    Ok(())
}


#[test]
fn a_malformed_entry_still_ends_the_whole_list() -> TestResult {
    let good = filter_buffer(MINIFILTER)?;
    assert!(matches!(
        parse_list(&[good, Vec::new()], parse_filter_entry),
        Err(SysmonReadError::Malformed { .. })
    ));
    assert!(parse_list::<LoadedFilter>(&[], parse_filter_entry)?.0.is_empty());
    Ok(())
}
