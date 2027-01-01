use crate::compose::EVENTS_TABLE;
use crate::error::{SchemaError, TtlArgsError};
use crate::migrate::{render_materialize_ttl, render_modify_ttl, render_recalculate_only, render_ttl_readback};
use crate::ttl::{has_move, TierRetention, TtlSettings, MAX_TIERS};
use std::ffi::OsString;
use std::io::Write;


pub const DAYS_OPTION: &str = "--days";


pub const MOVE_AFTER_OPTION: &str = "--move-after";


pub const COLD_VOLUME_OPTION: &str = "--cold-volume";


pub const TIER_OPTION: &str = "--tier";


const SINGLE_OPTIONS: usize = 3;


const WORDS_PER_OPTION: usize = 2;


/// Most words accepted: every single option once plus every tier, two words each.
pub const MAX_ARGS: usize = WORDS_PER_OPTION * (SINGLE_OPTIONS + MAX_TIERS);


pub const TOO_MANY_ARGS: &str = "too many arguments";


pub const NOT_UTF8: &str = "an argument is not UTF-8";


pub const MISSING_DAYS: &str = "--days is required: read the retention in use with SHOW CREATE TABLE events, then pass it with every tier and move";


pub const UNKNOWN_OPTION: &str = "unknown option, expected --days, --move-after, --cold-volume or --tier";


pub const MISSING_VALUE: &str = "an option has no value";


pub const REPEATED_DAYS: &str = "--days is given twice";


pub const REPEATED_MOVE_AFTER: &str = "--move-after is given twice";


pub const REPEATED_COLD_VOLUME: &str = "--cold-volume is given twice";


pub const REPEATED_TIER: &str = "a tier name is given twice";


pub const NOT_DECIMAL: &str = "a number of days is not a plain decimal number";


pub const BAD_TIER: &str = "--tier takes NAME=DAYS or NAME=DAYS:MOVE";


pub const UNUSED_COLD_VOLUME: &str = "--cold-volume needs --move-after or a tier with a move: a move left out is removed from the table";


#[derive(Debug, Default)]
struct ParsedArgs {
    days: Option<u32>,
    move_after: Option<u32>,
    cold_volume: Option<String>,
    tiers: Vec<TierRetention>,
}


fn check_count(count: usize) -> Result<(), SchemaError> {
    if count > MAX_ARGS {
        Err(SchemaError::InvalidArgument(TOO_MANY_ARGS))
    } else {
        Ok(())
    }
}


fn parse_number(text: &str) -> Result<u32, SchemaError> {
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        text.parse().map_err(|_| SchemaError::InvalidArgument(NOT_DECIMAL))
    } else {
        Err(SchemaError::InvalidArgument(NOT_DECIMAL))
    }
}


fn check_absent(given: bool, repeated: &'static str) -> Result<(), SchemaError> {
    if given {
        Err(SchemaError::InvalidArgument(repeated))
    } else {
        Ok(())
    }
}


fn parse_tier(text: &str) -> Result<TierRetention, SchemaError> {
    let (name, retention) = text
        .split_once('=')
        .filter(|(candidate, _)| !candidate.is_empty())
        .ok_or(SchemaError::InvalidArgument(BAD_TIER))?;
    let (days, move_after_days) = match retention.split_once(':') {
        Some((before, after)) => (before, Some(parse_number(after)?)),
        None => (retention, None),
    };
    Ok(TierRetention {
        tier: name.to_string(),
        hot_days: parse_number(days)?,
        move_after_days,
    })
}


fn apply_option(mut parsed: ParsedArgs, words: &[String]) -> Result<ParsedArgs, SchemaError> {
    match words {
        [option, value] => match option.as_str() {
            DAYS_OPTION => {
                check_absent(parsed.days.is_some(), REPEATED_DAYS)?;
                parsed.days = Some(parse_number(value)?);
                Ok(parsed)
            }
            MOVE_AFTER_OPTION => {
                check_absent(parsed.move_after.is_some(), REPEATED_MOVE_AFTER)?;
                parsed.move_after = Some(parse_number(value)?);
                Ok(parsed)
            }
            COLD_VOLUME_OPTION => {
                check_absent(parsed.cold_volume.is_some(), REPEATED_COLD_VOLUME)?;
                parsed.cold_volume = Some(value.clone());
                Ok(parsed)
            }
            TIER_OPTION => {
                let tier = parse_tier(value)?;
                check_absent(parsed.tiers.iter().any(|known| known.tier == tier.tier), REPEATED_TIER)?;
                parsed.tiers.push(tier);
                Ok(parsed)
            }
            _ => Err(SchemaError::InvalidArgument(UNKNOWN_OPTION)),
        },
        _ => Err(SchemaError::InvalidArgument(MISSING_VALUE)),
    }
}


/// Parses the retention, tiers and moves of `print_modify_ttl`; nothing is defaulted and no refusal repeats an argument.
pub fn parse_ttl_args(args: &[String]) -> Result<TtlSettings, SchemaError> {
    check_count(args.len())?;
    let parsed = args.chunks(WORDS_PER_OPTION).try_fold(ParsedArgs::default(), apply_option)?;
    let settings = TtlSettings {
        default_days: parsed.days.ok_or(SchemaError::InvalidArgument(MISSING_DAYS))?,
        default_move_after_days: parsed.move_after,
        tiers: parsed.tiers,
        storage_policy: None,
        cold_volume: parsed.cold_volume,
    };
    if settings.cold_volume.is_some() && !has_move(&settings) {
        Err(SchemaError::InvalidArgument(UNUSED_COLD_VOLUME))
    } else {
        Ok(settings)
    }
}


/// Renders the retention upgrade of the events table, one statement per line, in the order to run them; the last line is the read-back.
pub fn render_upgrade(settings: &TtlSettings) -> Result<String, SchemaError> {
    Ok([
        render_recalculate_only(EVENTS_TABLE)?,
        render_modify_ttl(EVENTS_TABLE, settings)?,
        render_materialize_ttl(EVENTS_TABLE)?,
        render_ttl_readback(EVENTS_TABLE, settings)?,
    ]
    .concat())
}


/// Writes the retention upgrade of the events table for the retention given in the arguments.
pub fn run(args: &[OsString], out: &mut impl Write) -> Result<(), TtlArgsError> {
    check_count(args.len())?;
    let words = args
        .iter()
        .map(|word| word.clone().into_string().map_err(|_| SchemaError::InvalidArgument(NOT_UTF8)))
        .collect::<Result<Vec<_>, _>>()?;
    let upgrade = render_upgrade(&parse_ttl_args(&words)?)?;
    out.write_all(upgrade.as_bytes())?;
    Ok(())
}
