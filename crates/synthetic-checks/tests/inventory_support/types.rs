use core_config::reload::ReloadEngine;
use std::cell::RefCell;
use synthetic_checks::inventory::Pending;
use synthetic_checks::serve::LiveConfig;


pub type Calls = RefCell<Vec<Vec<Pending>>>;


pub type Between<'a> = dyn Fn(usize, &ReloadEngine<LiveConfig>) + 'a;
