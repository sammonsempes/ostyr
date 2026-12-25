//! Every bound and every fixed refusal text of the table.

pub const VERSION: u32 = 1;


pub const MAX_FILE_BYTES: u64 = 131_072;


pub const MAX_ENTRIES: usize = 512;


/// The `MAX_RULE_ID_CHARS` of the alerts store, by value: the store would bring PostgreSQL into this crate.
pub const MAX_RULE_ID_CHARS: usize = 128;


pub const MAX_TITLE_CHARS: usize = 100;


pub const MAX_MEANING_CHARS: usize = 160;


pub const MAX_ACTION_CHARS: usize = 180;


pub const INVALID_SYNTAX: &str = "the table of alert meanings is not valid YAML";


pub const BAD_VERSION: &str = "version must be 1";


pub const ONE_KEY: &str = "exactly one of rule and family is required";


pub const LISTED_TWICE: &str = "this rule or family is listed twice";


pub const TITLE_REFUSED: &str = "is refused when keep_title is true";


pub const TITLE_REQUIRED: &str = "is required when keep_title is false";


pub const INVISIBLE: &str = "holds a line break, a control character or an invisible character";


pub const NO_LETTER: &str = "must hold at least one letter";


pub const NUL_BYTE: &str = "holds a NUL character";
