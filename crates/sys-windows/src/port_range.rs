use crate::isolation_types::{IsolationError, PortRange, PortRangeFault, PortRanges};
use crate::types::{BoundedError, SettingRow};


/// The lowest first port `netsh int ipv4 set dynamicport` accepts.
pub const MIN_RANGE_START: u32 = 1_025;


/// The smallest number of ports `netsh int ipv4 set dynamicport` accepts.
pub const MIN_RANGE_COUNT: u32 = 255;


/// One past the last port: `start + count` may not exceed it.
pub const PORT_LIMIT: u32 = 65_536;


/// The range Windows uses by default; the stand-in for a family whose installed range is not a range `netsh` accepts.
pub const PLACEHOLDER_RANGE: PortRange = PortRange { low: 49_152, high: 65_535 };


/// The `MSFT_NetTCPSetting` rows read at most: a machine has a handful of templates.
pub const MAX_SETTING_ROWS: usize = 32;


/// The `VARIANT` type tags a CIM `uint32` property arrives as (`VT_I4`, `VT_UI4`), and the two that mean no value (`VT_EMPTY`, `VT_NULL`).
pub const VARIANT_EMPTY: u16 = 0;


pub const VARIANT_NULL: u16 = 1;


pub const VARIANT_I4: u16 = 3;


pub const VARIANT_UI4: u16 = 19;


fn refused(fault: PortRangeFault) -> IsolationError {
    IsolationError::PortRange(fault)
}


/// The range a start and a port count name, under the `netsh` grammar: start at least 1025, count at least 255, start plus count at most 65536.
pub fn validate_range(start: u32, count: u32) -> Result<PortRange, IsolationError> {
    let end = start.checked_add(count).ok_or(refused(PortRangeFault::Invalid))?;
    if start < MIN_RANGE_START || count < MIN_RANGE_COUNT || end > PORT_LIMIT {
        Err(refused(PortRangeFault::Invalid))
    } else {
        Ok(PortRange {
            low: u16::try_from(start).unwrap_or(u16::MAX),
            high: u16::try_from(end - 1).unwrap_or(u16::MAX),
        })
    }
}


/// The range every template row that holds one agrees on; a lone value, a differing row, no row or too many rows is refused.
pub fn agreed_range(rows: &[SettingRow]) -> Result<PortRange, IsolationError> {
    if rows.len() > MAX_SETTING_ROWS {
        Err(refused(PortRangeFault::Unreadable))
    } else {
        let pairs = rows
            .iter()
            .filter(|row| row.0.is_some() || row.1.is_some())
            .map(|row| row.0.zip(row.1).ok_or(refused(PortRangeFault::Unreadable)))
            .collect::<Result<Vec<_>, _>>()?;
        let first = pairs.first().ok_or(refused(PortRangeFault::NoRows))?;
        if pairs.iter().any(|pair| pair != first) {
            Err(refused(PortRangeFault::Disagree))
        } else {
            validate_range(first.0, first.1)
        }
    }
}


/// The per-family ranges: Windows keeps one dynamic range for both families (measured: `netsh int ipv6 set dynamicport` also changed the IPv4 answer), so both carry it.
pub fn ranges_from_rows(rows: &[SettingRow]) -> Result<PortRanges, IsolationError> {
    agreed_range(rows).map(|range| PortRanges { v4: range, v6: range })
}


/// A property value: no value is `None`, a 32-bit number its bits, any other type unreadable and never an absent value.
pub fn variant_number(tag: u16, bits: u32) -> Result<Option<u32>, IsolationError> {
    match tag {
        VARIANT_EMPTY | VARIANT_NULL => Ok(None),
        VARIANT_I4 | VARIANT_UI4 => Ok(Some(bits)),
        _other => Err(refused(PortRangeFault::Unreadable)),
    }
}


/// The error of a bounded read that gave no answer.
pub fn bounded_fault(error: BoundedError) -> IsolationError {
    match error {
        BoundedError::Timeout { .. } => refused(PortRangeFault::Timeout),
        BoundedError::WorkerFailed => refused(PortRangeFault::Unreadable),
    }
}
