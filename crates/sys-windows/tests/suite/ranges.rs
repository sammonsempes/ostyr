use sys_windows::isolation_types::{PortRange, PortRanges};


pub const V4_RANGE: PortRange = PortRange {
    low: DYNAMIC_LOW,
    high: DYNAMIC_HIGH,
};


pub const V6_RANGE: PortRange = PortRange {
    low: OTHER_LOW,
    high: OTHER_HIGH,
};


pub const DOCUMENTATION_SEGMENT: u16 = 0x2001;


pub const DOCUMENTATION_SECOND_SEGMENT: u16 = 0xdb8;


pub const DYNAMIC_START: u32 = 49_152;


pub const DYNAMIC_COUNT: u32 = 16_384;


pub const DYNAMIC_LOW: u16 = 49_152;


pub const DYNAMIC_HIGH: u16 = 65_535;


pub const OTHER_START: u32 = 40_000;


pub const OTHER_COUNT: u32 = 5_000;


pub const OTHER_LOW: u16 = 40_000;


pub const OTHER_HIGH: u16 = 44_999;


pub const FIRST_LOW: u16 = 1_025;


pub const FIRST_HIGH: u16 = 1_279;


pub const TINY_LOW: u16 = 1;


pub const TINY_HIGH: u16 = 2;


pub const RANGES: PortRanges = PortRanges { v4: V4_RANGE, v6: V6_RANGE };
