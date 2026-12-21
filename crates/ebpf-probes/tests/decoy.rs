use ebpf_probes::decoy::{
    decoy_key, device_of_line, kernel_device, parse_mount_id, path_grammar_ok, plan_update, scan_mountinfo, settle, Ledger, KERNEL_MAJOR_LIMIT,
    KERNEL_MINOR_LIMIT, MAX_DECOYS, MAX_DECOY_PATH_BYTES, MAX_MOUNTINFO_LINES, MAX_MOUNTINFO_LINE_BYTES,
};
use std::error::Error;
use std::io::{self, BufReader, Cursor, Read};


const KERNEL_SOURCE: &str = include_str!("../ebpf/src/main.rs");


const DEVICE: u32 = 0xaabb_ccdd;


const INODE: u64 = 0x1122_3344_5566_7788;


const INODE_LOW: u32 = 0x5566_7788;


const INODE_HIGH: u32 = 0x1122_3344;


const EXPECTED_DEVICE: u32 = 265_289_730;


const USER_SPACE_MAJOR_SHIFT: u32 = 8;


const FIRST_MAJOR: u32 = 8;


const MAJOR_FOR_TEST: u32 = 253;


const MINOR_FOR_TEST: u32 = 2;


const MOUNT_LAST: u64 = 210;


const MOUNT_FIRST: u64 = 21;


const NO_SUCH_MOUNT: u64 = 2;


const SINGLE_MOUNT: u64 = 5;


const FIRST_FOREIGN_ID: usize = 1_000;


const TWO_SKIPPED: usize = 2;


const FOREIGN_NAME_BYTES: usize = 2_500;


const FOREIGN_LINES: usize = 1_000;


const FOUR_MIB: usize = 4 * 1024 * 1024;


const EXACT_FIXED_BYTES: usize = 15;


const MOUNT_MAX_DEFAULT: usize = 100_000;


const NOT_UTF8: [u8; 1] = [0xff];


const MOUNTINFO: &str = "21 1 8:1 / / rw - ext4 /dev/sda1 rw\n210 21 253:2 /a /mnt rw - xfs /dev/vda2 rw\n";


const KEY_STALE: u32 = 2;


const KEY_FRESH: u32 = 3;


const SOME: u64 = 3;


const FOUR: u64 = 4;


const FIVE: u64 = 5;


const SIX: u64 = 6;


const NINE: u64 = 9;


const TEN: u64 = 10;


const FIFTEEN: u64 = 15;


#[test]
fn the_map_key_is_device_inode_low_inode_high_and_a_zero_word_pinned_against_the_kernel_source() -> Result<(), Box<dyn Error>> {
    assert_eq!(decoy_key(DEVICE, INODE), [DEVICE, INODE_LOW, INODE_HIGH, 0]);
    assert!(KERNEL_SOURCE.contains("[device, inode_number as u32, inode_number.wrapping_shr(WORD_BITS) as u32, 0]"));
    assert!(KERNEL_SOURCE.contains("static DECOY_INODES: HashMap<[u32; DECOY_KEY_WORDS], u64> = HashMap::with_max_entries(MAX_DECOYS, 0);"));
    assert!(KERNEL_SOURCE.contains(&format!("const MAX_DECOYS: u32 = {MAX_DECOYS};")));
    assert!(KERNEL_SOURCE.contains("const STATUS_DECOY: u32 = 8;"));
    assert!(KERNEL_SOURCE.contains("const DECOY_KEY_WORDS: usize = 4;"));
    Ok(())
}


#[test]
fn the_kernel_device_is_major_shifted_twenty_bits_or_minor_and_never_the_userspace_st_dev_layout() -> Result<(), Box<dyn Error>> {
    assert_eq!(kernel_device(MAJOR_FOR_TEST, MINOR_FOR_TEST), Some(EXPECTED_DEVICE));
    assert_eq!(kernel_device(0, 0), Some(0));
    assert_eq!(kernel_device(KERNEL_MAJOR_LIMIT - 1, KERNEL_MINOR_LIMIT - 1), Some(u32::MAX));
    assert_eq!(kernel_device(KERNEL_MAJOR_LIMIT, 0), None);
    assert_eq!(kernel_device(0, KERNEL_MINOR_LIMIT), None);
    assert_ne!(
        kernel_device(MAJOR_FOR_TEST, MINOR_FOR_TEST),
        Some((MAJOR_FOR_TEST << USER_SPACE_MAJOR_SHIFT) | MINOR_FOR_TEST)
    );
    Ok(())
}


#[test]
fn the_path_grammar_is_an_ascii_allowlist_of_plain_absolute_names() -> Result<(), Box<dyn Error>> {
    ["/root/.aws/credentials", "/a", "/a/b-c_d.e~f@g+h=i,j:k"]
        .iter()
        .for_each(|path| assert!(path_grammar_ok(path), "{path}"));
    let long = format!("/{}", "a".repeat(MAX_DECOY_PATH_BYTES));
    let fits = format!("/{}", "a".repeat(MAX_DECOY_PATH_BYTES - 1));
    assert!(path_grammar_ok(&fits) && !path_grammar_ok(&long));
    [
        "",
        "/",
        "a/b",
        "./a",
        "/a/./b",
        "/a/../b",
        "/a//b",
        "/a/",
        "//a",
        "/a b",
        "/a\tb",
        "/a\nb",
        "/a\u{0}b",
        "/a\u{7f}",
        "/caf\u{e9}",
    ]
    .iter()
    .for_each(|path| assert!(!path_grammar_ok(path), "{path:?}"));
    Ok(())
}


#[test]
fn the_mount_id_is_the_one_mnt_id_line_of_the_fdinfo() -> Result<(), Box<dyn Error>> {
    assert_eq!(parse_mount_id(b"pos:\t0\nflags:\t010000000\nmnt_id:\t210\nino:\t5\n"), Some(MOUNT_LAST));
    assert_eq!(parse_mount_id(b"mnt_id:\t1\nmnt_id:\t2\n"), None);
    assert_eq!(parse_mount_id(b"pos:\t0\n"), None);
    assert_eq!(parse_mount_id(b"mnt_id:\tx\n"), None);
    assert_eq!(parse_mount_id(&NOT_UTF8), None);
    Ok(())
}


fn scan(text: &[u8], mount_id: u64) -> io::Result<(Option<(u32, u32)>, usize)> {
    scan_mountinfo(&mut Cursor::new(text.to_vec()), mount_id).map(|found| (found.device, found.skipped))
}


fn foreign_line(index: usize) -> String {
    format!(
        "{} 1 9:9 /{} /{} rw - tmpfs none rw\n",
        FIRST_FOREIGN_ID + index,
        "x".repeat(FOREIGN_NAME_BYTES),
        "y".repeat(FOREIGN_NAME_BYTES)
    )
}


#[test]
fn the_device_of_a_mount_is_read_from_its_line_by_whole_id() -> Result<(), Box<dyn Error>> {
    assert_eq!(scan(MOUNTINFO.as_bytes(), MOUNT_LAST)?, (Some((MAJOR_FOR_TEST, MINOR_FOR_TEST)), 0));
    assert_eq!(scan(MOUNTINFO.as_bytes(), MOUNT_FIRST)?, (Some((FIRST_MAJOR, 1)), 0));
    assert_eq!(scan(MOUNTINFO.as_bytes(), NO_SUCH_MOUNT)?, (None, 0));
    assert_eq!(scan(MOUNTINFO.as_bytes(), NO_SUCH_MOUNT + 1)?, (None, 0));
    [
        "5 1 8-1 / / rw\n",
        "5 1 x:1 / / rw\n",
        "5 1 8:y / / rw\n",
        "5 1 99999999999:1 / / rw\n",
        "5\n",
        "5 1\n",
    ]
    .iter()
    .for_each(|line| assert_eq!(device_of_line(line.as_bytes()), None, "{line:?}"));
    assert_eq!(scan(&NOT_UTF8, SINGLE_MOUNT)?, (None, 0));
    assert_eq!(device_of_line(&NOT_UTF8), None);
    assert_eq!(scan(b"5 1 \xff:1 / / rw\n", SINGLE_MOUNT)?, (None, 0));
    assert_eq!(scan(b"5 1 8:1 / / rw", SINGLE_MOUNT)?, (Some((FIRST_MAJOR, 1)), 0));
    assert_eq!(scan(b"55 1 8:1 / / rw\n", SINGLE_MOUNT)?, (None, 0));
    Ok(())
}


#[test]
fn a_thousand_long_foreign_lines_do_not_hide_the_decoy_mount() -> Result<(), Box<dyn Error>> {
    let mut text: String = (0..FOREIGN_LINES).map(foreign_line).collect();
    text.push_str(MOUNTINFO);
    assert!(text.len() > FOUR_MIB, "the foreign lines alone must pass the old 4 MiB total cap");
    assert_eq!(scan(text.as_bytes(), MOUNT_LAST)?, (Some((MAJOR_FOR_TEST, MINOR_FOR_TEST)), 0));
    Ok(())
}


#[test]
fn a_foreign_line_over_its_cap_is_skipped_and_counted_and_the_decoy_line_after_it_is_found() -> Result<(), Box<dyn Error>> {
    let overlong = format!("7 1 9:9 /{} / rw - tmpfs none rw\n", "z".repeat(MAX_MOUNTINFO_LINE_BYTES + 1));
    let text = format!("{overlong}{overlong}{MOUNTINFO}");
    assert_eq!(scan(text.as_bytes(), MOUNT_LAST)?, (Some((MAJOR_FOR_TEST, MINOR_FOR_TEST)), TWO_SKIPPED));
    let exact = format!("7 1 9:9 /{} / rw\n", "z".repeat(MAX_MOUNTINFO_LINE_BYTES - EXACT_FIXED_BYTES));
    assert_eq!(exact.len(), MAX_MOUNTINFO_LINE_BYTES);
    assert_eq!(
        scan(format!("{exact}{MOUNTINFO}").as_bytes(), MOUNT_LAST)?,
        (Some((MAJOR_FOR_TEST, MINOR_FOR_TEST)), 0)
    );
    let overlong_at_end = format!("{MOUNTINFO}7 1 9:9 /{}", "z".repeat(MAX_MOUNTINFO_LINE_BYTES + MAX_MOUNTINFO_LINE_BYTES));
    assert_eq!(scan(overlong_at_end.as_bytes(), NO_SUCH_MOUNT)?, (None, 1));
    Ok(())
}


#[test]
fn a_later_chunk_of_a_foreign_line_is_never_read_as_a_line_of_its_own() -> Result<(), Box<dyn Error>> {
    let chunk = MAX_MOUNTINFO_LINE_BYTES + 1;
    let prefix = "7 1 9:9 /";
    let filler = "z".repeat(chunk + chunk - prefix.len());
    let text = format!("{prefix}{filler}210 1 1:1 / / rw\n{MOUNTINFO}");
    assert_eq!(scan(text.as_bytes(), MOUNT_LAST)?, (Some((MAJOR_FOR_TEST, MINOR_FOR_TEST)), 1));
    Ok(())
}


#[test]
fn the_decoys_own_line_over_the_cap_is_unusable_and_the_scan_stops_at_it() -> Result<(), Box<dyn Error>> {
    let own = format!("210 1 253:2 /{} / rw\n", "z".repeat(MAX_MOUNTINFO_LINE_BYTES));
    assert_eq!(scan(format!("{own}210 1 8:1 / / rw\n").as_bytes(), MOUNT_LAST)?, (None, 0));
    Ok(())
}


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }
}


struct Endless;


impl Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        buffer.fill(b'\n');
        Ok(buffer.len())
    }
}


#[test]
fn a_failed_read_is_an_error_and_the_line_count_is_capped() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        scan_mountinfo(&mut BufReader::new(Failing), 1).err().map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    let capped = scan_mountinfo(&mut BufReader::new(Endless), 1)?;
    assert_eq!((capped.device, capped.skipped), (None, 0));
    assert!(MAX_MOUNTINFO_LINES.saturating_sub(MOUNT_MAX_DEFAULT) > 0);
    Ok(())
}


#[test]
fn the_update_plan_inserts_new_keys_and_removes_stale_ones_and_never_touches_a_kept_key() -> Result<(), Box<dyn Error>> {
    let (kept, stale, fresh) = ([1, 1, 0, 0], [KEY_STALE, KEY_STALE, 0, 0], [KEY_FRESH, KEY_FRESH, 0, 0]);
    assert_eq!(plan_update(&[kept, stale], &[kept, fresh]), (vec![fresh], vec![stale]));
    assert_eq!(plan_update(&[], &[kept]), (vec![kept], vec![]));
    assert_eq!(plan_update(&[kept], &[]), (vec![], vec![kept]));
    assert_eq!(plan_update(&[kept], &[kept]), (vec![], vec![]));
    Ok(())
}


#[test]
fn a_shortfall_is_confirmed_lost_only_when_it_persists_to_a_second_settle_and_is_never_reported_twice() -> Result<(), Box<dyn Error>> {
    let quiet = Ledger {
        hits: SOME,
        delivered: SOME,
        ..Ledger::default()
    };
    assert_eq!(settle(quiet), (quiet, 0));
    let first = settle(Ledger {
        hits: TEN,
        delivered: FOUR,
        ..Ledger::default()
    });
    assert_eq!(
        first,
        (
            Ledger {
                hits: TEN,
                delivered: FOUR,
                reported: 0,
                pending: SIX
            },
            0
        )
    );
    let second = settle(first.0);
    assert_eq!(
        second,
        (
            Ledger {
                hits: TEN,
                delivered: FOUR,
                reported: SIX,
                pending: 0
            },
            SIX
        )
    );
    assert_eq!(settle(second.0).1, 0);
    let in_flight = settle(Ledger {
        hits: FIVE,
        delivered: FOUR,
        pending: 0,
        reported: 0,
    });
    let landed = settle(Ledger {
        delivered: FIVE,
        ..in_flight.0
    });
    assert_eq!((in_flight.1, landed.1), (0, 0));
    let more = settle(Ledger { hits: FIFTEEN, ..second.0 });
    assert_eq!(more.1, 0);
    assert_eq!(settle(more.0).1, FIVE);
    let overshoot = settle(Ledger {
        hits: 1,
        delivered: NINE,
        reported: NINE,
        pending: NINE,
    });
    assert_eq!(overshoot.1, 0);
    Ok(())
}


const EXPECTED_RING_BYTES: usize = 16 * 1024;


const KERNEL_DECOY_RING: &str = "const DECOY_RING_BYTES: u32 = 16 * 1024;";


#[test]
fn the_decoy_ring_is_sized_in_the_kernel_and_the_host_drains_all_of_it_every_poll() -> Result<(), Box<dyn Error>> {
    use ebpf_probes::drain::{DECOY_DECODER, DECOY_RING_BYTES, FILE_RING_ENTRY_BYTES, MAX_DECOY_DRAIN_PER_POLL};
    use ebpf_probes::record::FILE_RECORD_BYTES;
    assert!(KERNEL_SOURCE.contains(KERNEL_DECOY_RING));
    assert_eq!(DECOY_RING_BYTES, EXPECTED_RING_BYTES);
    assert!(DECOY_RING_BYTES.is_power_of_two());
    assert_eq!(FILE_RING_ENTRY_BYTES, FILE_RECORD_BYTES + RING_ENTRY_HEADER_BYTES);
    assert!(DECOY_RING_BYTES / FILE_RING_ENTRY_BYTES <= std::hint::black_box(MAX_DECOY_DRAIN_PER_POLL));
    assert_eq!(DECOY_DECODER.per_second, u32::MAX);
    Ok(())
}


const RING_ENTRY_HEADER_BYTES: usize = 8;


#[test]
fn the_kernel_picks_the_ring_from_the_decoy_lookup_and_counts_every_decoy_loss() -> Result<(), Box<dyn Error>> {
    assert!(KERNEL_SOURCE.contains("static DECOY_EVENTS: RingBuf = RingBuf::with_byte_size(DECOY_RING_BYTES, 0);"));
    assert!(KERNEL_SOURCE.contains("static DECOY_DROPS: PerCpuArray<u64>"));
    assert!(KERNEL_SOURCE.contains("let target = if decoy.is_some() {"));
    assert!(KERNEL_SOURCE.contains("(&DECOY_EVENTS, &DECOY_DROPS)"));
    assert!(KERNEL_SOURCE.contains("(&FILE_EVENTS, &FILE_DROPS)"));
    assert!(KERNEL_SOURCE.contains("record_file(target, file, flags, mode, status_bits, &identity);"));
    assert!(KERNEL_SOURCE.contains("let count_discard = status_bits & STATUS_DECOY != 0;"));
    assert!(KERNEL_SOURCE.contains("None => count_drop(drops),"));
    Ok(())
}
