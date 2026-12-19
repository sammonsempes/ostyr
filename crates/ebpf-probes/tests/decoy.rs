use ebpf_probes::decoy::{
    decoy_key, device_of_mount, kernel_device, parse_mount_id, path_grammar_ok, plan_update, settle, Ledger, KERNEL_MAJOR_LIMIT, KERNEL_MINOR_LIMIT,
    MAX_DECOYS, MAX_DECOY_PATH_BYTES,
};
use std::error::Error;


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


#[test]
fn the_device_of_a_mount_is_read_from_its_one_mountinfo_line_by_whole_id() -> Result<(), Box<dyn Error>> {
    assert_eq!(device_of_mount(MOUNTINFO.as_bytes(), MOUNT_LAST), Some((MAJOR_FOR_TEST, MINOR_FOR_TEST)));
    assert_eq!(device_of_mount(MOUNTINFO.as_bytes(), MOUNT_FIRST), Some((FIRST_MAJOR, 1)));
    assert_eq!(device_of_mount(MOUNTINFO.as_bytes(), NO_SUCH_MOUNT), None);
    let doubled = format!("{MOUNTINFO}210 21 9:9 / /x rw - ext4 /dev/sdb rw\n");
    assert_eq!(device_of_mount(doubled.as_bytes(), MOUNT_LAST), None);
    [
        "5 1 8-1 / / rw\n",
        "5 1 x:1 / / rw\n",
        "5 1 8:y / / rw\n",
        "5 1 99999999999:1 / / rw\n",
        "5\n",
    ]
    .iter()
    .for_each(|line| assert_eq!(device_of_mount(line.as_bytes(), SINGLE_MOUNT), None, "{line:?}"));
    assert_eq!(device_of_mount(&NOT_UTF8, SINGLE_MOUNT), None);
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
