use crate::lanes::{at_second, batch, big, lane_path, lane_rig_of, names_in, send_one, step, whole, Rig};
use crate::support::lines;
use crate::types::TestResult;
use agent_linux::av_scan::SCAN_SPOOL_DIVISOR;
use agent_linux::lanes::{
    lanes_ceiling, write_text, DOCKER_LANE, EXEC_LANE, FILE_LANE, JOURNAL_LANE, LANE_FORCED_REFILL_SECONDS, LANE_SEGMENT_BYTES, MAX_ROUND_SEGMENTS,
    SURICATA_LANE, TETRAGON_LANE,
};
use agent_linux::model::Lane;
use agent_linux::spool::append_within;
use std::fs::{self, File};
use std::io;


/// 8 MiB: the lanes together may bring 1 MiB to the spool.
const OUTAGE_WHOLE: u64 = 8_388_608;


/// 2 MiB: the ceiling, 256 KiB, is under the constant of the low water.
const LOW_WHOLE: u64 = 2_097_152;


const DEFAULT_WHOLE: u64 = 67_108_864;


const OUTAGE_SECONDS: u64 = 3_600;


const STEP_SECONDS: usize = 5;


const MINUTE: u64 = 60;


const BATCH_LINES: usize = 400;


const LINE_BYTES: usize = 400;


const LANELESS_BYTES: usize = 1_500;


const CLAIMED_BYTES: usize = 100_000;


const MAX_RETURN_ROUNDS: usize = 200;


const HELD_BYTES: usize = 307_200;


const LARGE_LINE: usize = 1_000_000;


const FULL_LANES: [Lane; 4] = [EXEC_LANE, FILE_LANE, JOURNAL_LANE, DOCKER_LANE];


const TWO_LANES: usize = 2;


const LANELESS: [&str; 3] = ["honeyfile", "metrics", "malware"];


/// What an outage left: the lines each lane took and the batches it refused, the refused lines without a lane and the bytes of the others.
#[derive(Default)]
struct Outage {
    taken: Vec<String>,
    refused: [u64; FULL_LANES.len()],
    laneless_refused: usize,
    laneless_bytes: u64,
}


fn pending(rig: &Rig) -> u64 {
    [&rig.env.spool, &rig.env.sending]
        .iter()
        .map(|path| fs::metadata(path).map_or(0, |found| found.len()))
        .sum()
}


/// The sending file holds this many bytes, none of them written.
fn sending_of(rig: &Rig, bytes: u64) -> io::Result<()> {
    File::create(&rig.env.sending)?.set_len(bytes)
}


/// The segments of a round of the refill thread at this second.
fn round(rig: &Rig, second: u64) -> io::Result<usize> {
    at_second(rig, second);
    (0..MAX_ROUND_SEGMENTS)
        .try_fold((true, 0), |(moving, moves), _| {
            let moved = moving && step(rig, write_text)?;
            Ok((moved, moves + usize::from(moved)))
        })
        .map(|(_, moves)| moves)
}


fn flood_batch(lane: &Lane, second: u64) -> Vec<String> {
    (0..BATCH_LINES)
        .map(|index| format!("{} {second:05} {index:03} {}", lane.name, "f".repeat(LINE_BYTES)))
        .collect()
}


/// One line of each kind without a lane, each within the bound of its production writer.
fn laneless_minute(rig: &Rig, outage: &mut Outage) -> io::Result<()> {
    LANELESS.iter().try_for_each(|name| {
        let bound = if *name == "malware" {
            whole(rig) / SCAN_SPOOL_DIVISOR
        } else {
            whole(rig)
        };
        let line = format!("{name} {}", "l".repeat(LANELESS_BYTES));
        let bytes = line.len() as u64 + 1;
        if append_within(&rig.env.lock, &rig.env.spool, &rig.env.sending, bound, &[line])? {
            outage.laneless_bytes += bytes;
        } else {
            outage.laneless_refused += 1;
        }
        Ok(())
    })
}


/// The channel is stopped for an hour of a clock held by hand while four lanes are flooded; the bound of the spool is checked after each step.
fn flooded_hour(rig: &Rig) -> Result<Outage, Box<dyn std::error::Error>> {
    let limit = lanes_ceiling(whole(rig)) + LANE_SEGMENT_BYTES + CLAIMED_BYTES as u64;
    fs::write(&rig.env.sending, vec![b'x'; CLAIMED_BYTES])?;
    (0..OUTAGE_SECONDS)
        .step_by(STEP_SECONDS)
        .try_fold(Outage::default(), |mut outage, second| {
            at_second(rig, second);
            FULL_LANES.iter().zip(0..).try_for_each(|(lane, position): (&Lane, usize)| {
                let flood = flood_batch(lane, second);
                if batch(rig, lane, &flood)? {
                    outage.taken.extend(flood);
                } else {
                    outage.refused.iter_mut().skip(position).take(1).for_each(|count| *count += 1);
                }
                Ok::<(), io::Error>(())
            })?;
            round(rig, second)?;
            if second % MINUTE == 0 {
                laneless_minute(rig, &mut outage)?;
            }
            let held = pending(rig);
            assert!(held <= limit + outage.laneless_bytes, "{held} bytes at second {second}");
            Ok(outage)
        })
}


fn of_lane(all: &[String], lane: &Lane) -> Vec<String> {
    let start = format!("{} ", lane.name);
    all.iter().filter(|line| line.starts_with(&start)).cloned().collect()
}


#[test]
fn an_hour_without_the_channel_under_four_floods_refuses_no_line_without_a_lane_and_then_every_lane_empties_in_order() -> TestResult {
    let rig = lane_rig_of(OUTAGE_WHOLE)?;
    let outage = flooded_hour(&rig)?;
    assert_eq!(outage.laneless_refused, 0);
    assert!(outage.refused.iter().all(|count| *count > 0), "{:?}", outage.refused);
    fs::remove_file(&rig.env.sending)?;
    let sent = (0..MAX_RETURN_ROUNDS).try_fold(Vec::new(), |mut sent, _| {
        if rig.env.spool.exists() {
            sent.extend(lines(&rig.env.spool)?);
            fs::remove_file(&rig.env.spool)?;
        }
        round(&rig, OUTAGE_SECONDS)?;
        Ok::<_, Box<dyn std::error::Error>>(sent)
    })?;
    assert!(!rig.env.spool.exists());
    FULL_LANES.iter().try_for_each(|lane| {
        assert_eq!(names_in(&lane_path(&rig, lane))?, Vec::<String>::new());
        let same = of_lane(&sent, lane) == of_lane(&outage.taken, lane);
        assert!(same, "{}", lane.name);
        Ok::<(), io::Error>(())
    })?;
    let minutes = usize::try_from(OUTAGE_SECONDS / MINUTE)?;
    LANELESS
        .iter()
        .for_each(|name| assert_eq!(sent.iter().filter(|line| line.starts_with(name)).count(), minutes, "{name}"));
    Ok(())
}


#[test]
fn a_batch_over_the_ceiling_goes_through_its_lane_even_on_an_empty_spool() -> TestResult {
    let ceiling = usize::try_from(lanes_ceiling(OUTAGE_WHOLE))?;
    let of_bytes = |bytes: usize| -> Vec<String> {
        let full = vec!["t".repeat(LINE_BYTES - 1); bytes / LINE_BYTES - 1];
        let rest = bytes - full.len() * LINE_BYTES;
        full.into_iter().chain(std::iter::once("t".repeat(rest - 1))).collect()
    };
    let over = lane_rig_of(OUTAGE_WHOLE)?;
    assert!(batch(&over, &TETRAGON_LANE, &of_bytes(ceiling + 1))?);
    let first = fs::metadata(&over.env.spool)?.len();
    assert!(first > 0 && first <= LANE_SEGMENT_BYTES, "{first}");
    assert!(!names_in(&lane_path(&over, &TETRAGON_LANE))?.is_empty());
    let within = lane_rig_of(OUTAGE_WHOLE)?;
    assert!(batch(&within, &TETRAGON_LANE, &of_bytes(ceiling))?);
    assert_eq!(fs::metadata(&within.env.spool)?.len(), lanes_ceiling(OUTAGE_WHOLE));
    assert_eq!(names_in(&lane_path(&within, &TETRAGON_LANE))?, Vec::<String>::new());
    Ok(())
}


#[test]
fn a_small_spool_has_a_low_water_no_higher_than_the_ceiling() -> TestResult {
    let rig = lane_rig_of(LOW_WHOLE)?;
    sending_of(&rig, HELD_BYTES as u64)?;
    assert!(send_one(&rig, &DOCKER_LANE, "not due")?);
    assert_eq!(round(&rig, LANE_FORCED_REFILL_SECONDS - 1)?, 0);
    assert!(!rig.env.spool.exists());
    Ok(())
}


#[test]
fn a_forced_turn_takes_a_large_segment_one_byte_under_the_ceiling_and_nothing_at_it() -> TestResult {
    let rig = lane_rig_of(DEFAULT_WHOLE)?;
    let ceiling = lanes_ceiling(DEFAULT_WHOLE);
    sending_of(&rig, ceiling)?;
    assert!(send_one(&rig, &SURICATA_LANE, &"s".repeat(LARGE_LINE))?);
    assert_eq!(round(&rig, 0)?, 0);
    assert_eq!(round(&rig, LANE_FORCED_REFILL_SECONDS)?, 0);
    sending_of(&rig, ceiling - 1)?;
    assert_eq!(round(&rig, LANE_FORCED_REFILL_SECONDS)?, 1);
    assert_eq!(fs::metadata(&rig.env.spool)?.len(), LARGE_LINE as u64 + 1);
    Ok(())
}


#[test]
fn lanes_held_by_status_lines_above_the_ceiling_move_again_once_the_channel_took_them() -> TestResult {
    let rig = lane_rig_of(OUTAGE_WHOLE)?;
    let status = vec!["s".repeat(LINE_BYTES - 1); usize::try_from(lanes_ceiling(OUTAGE_WHOLE))? / LINE_BYTES + 1];
    assert!(append_within(&rig.env.lock, &rig.env.spool, &rig.env.sending, OUTAGE_WHOLE, &status)?);
    assert!(send_one(&rig, &EXEC_LANE, &big("e1"))? && send_one(&rig, &FILE_LANE, &big("f1"))?);
    assert_eq!(round(&rig, 0)?, 0);
    assert_eq!(round(&rig, OUTAGE_SECONDS)?, 0);
    fs::write(&rig.env.spool, format!("{}\n", "s".repeat(LINE_BYTES - 1)))?;
    assert_eq!(round(&rig, OUTAGE_SECONDS)?, TWO_LANES);
    Ok(())
}
