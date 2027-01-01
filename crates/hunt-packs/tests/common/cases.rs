use alerts::store::{MIGRATIONS as ALERTS_MIGRATIONS, MIGRATION_NAMESPACE as ALERTS_NAMESPACE};
use cases::store::{ATTACH_KEYED_SQL, INSERT_KEYED_SQL, MIGRATIONS as CASES_MIGRATIONS, MIGRATION_NAMESPACE as CASES_NAMESPACE};
use core_pg::migrate::{digest_of, Migration};
use hunt_packs::publish::{CASE_ADD_SQL, CASE_LOCK_SQL, CASE_PRUNE_SQL, CASE_USED_SQL};
use pg_fake::fake::{int8_cell, Reply, INT8_OID, TEXT_OID};


pub const CASES_MARK: &str = "namespace OPERATOR(pg_catalog.=) 'cases'";


pub const ALERTS_MARK: &str = "namespace OPERATOR(pg_catalog.=) 'alerts'";


const SIX_TEXTS: usize = 6;


const THREE_TEXTS: usize = 3;


const ATTACH_COLUMNS: usize = 5;


fn applied(namespace: &str, migrations: &[Migration], count: usize) -> Reply {
    Reply::Rows(
        migrations
            .iter()
            .take(count)
            .map(|migration| vec![namespace.to_owned(), migration.version.to_owned(), digest_of(migration.sql)])
            .collect(),
    )
}


pub fn alerts_applied() -> Reply {
    applied(ALERTS_NAMESPACE, &ALERTS_MIGRATIONS, ALERTS_MIGRATIONS.len())
}


pub fn cases_applied(count: usize) -> Reply {
    applied(CASES_NAMESPACE, &CASES_MIGRATIONS, count)
}


/// The answer of a clean case step: the tenant's lock, no case opened yet that day, a new case opened and the alert attached.
pub fn case_reply(sql: &str) -> Option<Reply> {
    if sql == CASE_LOCK_SQL {
        Some(typed(&[TEXT_OID], vec![INT8_OID], vec![vec![int8_cell(1)]]))
    } else if sql == CASE_USED_SQL {
        Some(typed(&[TEXT_OID, INT8_OID], vec![INT8_OID], Vec::new()))
    } else if sql == INSERT_KEYED_SQL {
        Some(typed(&[TEXT_OID; THREE_TEXTS], vec![TEXT_OID], vec![vec![Some(b"hunt-case".to_vec())]]))
    } else if sql == ATTACH_KEYED_SQL {
        let row = ["1", "1", "1", "0", "0"].iter().map(|text| Some(text.as_bytes().to_vec())).collect();
        Some(typed(&[TEXT_OID; SIX_TEXTS], vec![TEXT_OID; ATTACH_COLUMNS], vec![row]))
    } else if sql == CASE_ADD_SQL {
        Some(typed(&[TEXT_OID, INT8_OID, INT8_OID], vec![INT8_OID], vec![vec![int8_cell(1)]]))
    } else if sql == CASE_PRUNE_SQL {
        Some(typed(&[TEXT_OID, INT8_OID], vec![INT8_OID], vec![vec![int8_cell(0)]]))
    } else {
        None
    }
}


fn typed(parameters: &[i32], columns: Vec<i32>, rows: Vec<Vec<Option<Vec<u8>>>>) -> Reply {
    Reply::Typed {
        parameters: parameters.to_vec(),
        columns,
        rows,
    }
}
