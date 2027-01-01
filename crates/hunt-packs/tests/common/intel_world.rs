use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use core_pg::transaction::{BEGIN_SQL, COMMIT_SQL, ROLLBACK_SQL};
use hunt_packs::intel_run::{BUDGET_RETURN_SQL, RECORD_SQL};
use hunt_packs::intel_store::{
    BUDGET_PRUNE_SQL, BUDGET_RESERVE_SQL, BUDGET_USED_SQL, COUNT_SQL, DELETE_SQL, INSERT_SQL, LOCK_SQL, NEW_SQL, UNHUNTED_SQL,
};
use hunt_packs::publish::IDLE_SQL;
use hunt_packs::store::Param;
use hunt_packs::types::{ControlFuture, ExecFuture};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;
use std::rc::Rc;
use std::sync::LazyLock;
use tracing::Dispatch;


#[derive(Clone, Default)]
pub struct Snapshot {
    pub rows: BTreeMap<(String, String, String), (i64, bool)>,
    pub budget: BTreeMap<(String, i64), i64>,
    pub alerts: BTreeSet<String>,
}


#[derive(Default)]
pub struct World {
    pub rows: BTreeMap<(String, String, String), (i64, bool)>,
    pub budget: BTreeMap<(String, i64), i64>,
    pub log: Vec<&'static str>,
    pub tenants: Vec<String>,
    pub fail_at: Option<&'static str>,
    pub wrong_reply: Option<&'static str>,
    pub count_override: Option<i64>,
    pub budget_reply: Option<i64>,
    pub used_override: Option<Vec<i64>>,
    pub fail_control: Option<(&'static str, bool)>,
    pub alerts: BTreeSet<String>,
    pub snapshot: Option<Snapshot>,
}


pub const LABELS: [(&str, &str); 15] = [
    (LOCK_SQL, "lock"),
    (BUDGET_USED_SQL, "budget_used"),
    (DELETE_SQL, "delete"),
    (INSERT_SQL, "insert"),
    (NEW_SQL, "new"),
    (UNHUNTED_SQL, "unhunted"),
    (COUNT_SQL, "count"),
    (BUDGET_RESERVE_SQL, "budget_add"),
    (BUDGET_PRUNE_SQL, "prune"),
    (BEGIN_SQL, "BEGIN"),
    (IDLE_SQL, "idle"),
    (COMMIT_SQL, "COMMIT"),
    (ROLLBACK_SQL, "ROLLBACK"),
    (RECORD_SQL, "record"),
    (BUDGET_RETURN_SQL, "return"),
];


pub fn label_of(sql: &str) -> &'static str {
    LABELS.iter().find(|(text, _)| *text == sql).map_or("unknown", |(_, label)| label)
}


pub fn live(values: &[(&'static str, &str)]) -> BTreeSet<(&'static str, String)> {
    values.iter().map(|(ioc_type, value)| (*ioc_type, (*value).to_owned())).collect()
}


pub fn pairs(params: &[Param]) -> Vec<(String, String)> {
    match params {
        [Param::TextArray(types), Param::TextArray(values), ..] => types.iter().cloned().zip(values.iter().cloned()).collect(),
        _ => Vec::new(),
    }
}


pub fn last_int(params: &[Param]) -> i64 {
    match params.last() {
        Some(Param::Int(number)) => *number,
        _ => 0,
    }
}


pub fn unhunted_positions(world: &World, tenant: &str, params: &[Param]) -> Vec<i64> {
    let listed = pairs(params);
    let positions = listed.iter().enumerate().filter(|(_, (ioc_type, value))| {
        !world
            .rows
            .get(&(tenant.to_owned(), ioc_type.clone(), value.clone()))
            .is_some_and(|(_, hunted)| *hunted)
    });
    positions.map(|(index, _)| i64::try_from(index + 1).unwrap_or(i64::MAX)).collect()
}


pub fn answer(world: &mut World, tenant: &str, label: &'static str, params: &[Param]) -> Result<Vec<i64>, PgError> {
    let listed = pairs(params);
    let count = |number: usize| vec![i64::try_from(number).unwrap_or(i64::MAX)];
    match label {
        "lock" => Ok(vec![1]),
        "delete" => {
            let gone: Vec<(String, String, String)> = world
                .rows
                .keys()
                .filter(|(row_tenant, ioc_type, value)| row_tenant == tenant && !listed.contains(&(ioc_type.clone(), value.clone())))
                .cloned()
                .collect();
            gone.iter().for_each(|key| {
                world.rows.remove(key);
            });
            Ok(count(gone.len()))
        }
        "insert" => {
            let now = last_int(params);
            let before = world.rows.len();
            listed.iter().for_each(|(ioc_type, value)| {
                world
                    .rows
                    .entry((tenant.to_owned(), ioc_type.clone(), value.clone()))
                    .or_insert((now, false));
            });
            Ok(count(world.rows.len() - before))
        }
        "new" => {
            let limit = usize::try_from(last_int(params)).unwrap_or(0);
            Ok(unhunted_positions(world, tenant, params).into_iter().take(limit).collect())
        }
        "unhunted" => {
            let cap = usize::try_from(last_int(params)).unwrap_or(0);
            Ok(count(unhunted_positions(world, tenant, params).len().min(cap)))
        }
        "count" => Ok(world
            .count_override
            .map_or_else(|| count(world.rows.keys().filter(|key| key.0 == tenant).count()), |forced| vec![forced])),
        "record" => {
            let marked = listed
                .iter()
                .filter(|(ioc_type, value)| {
                    world
                        .rows
                        .get_mut(&(tenant.to_owned(), ioc_type.clone(), value.clone()))
                        .is_some_and(|row| {
                            !row.1 && {
                                row.1 = true;
                                true
                            }
                        })
                })
                .count();
            Ok(count(marked))
        }
        "return" => {
            if let [Param::Int(day), Param::Int(back)] = params {
                if let Some(total) = world.budget.get_mut(&(tenant.to_owned(), *day)) {
                    *total = (*total - *back).max(0);
                }
            }
            Ok(Vec::new())
        }
        "budget_used" => Ok(world.used_override.clone().unwrap_or_else(|| match params {
            [Param::Int(day)] => world.budget.get(&(tenant.to_owned(), *day)).map_or_else(Vec::new, |total| vec![*total]),
            _ => Vec::new(),
        })),
        "budget_add" if world.budget_reply.is_some() => Ok(world.budget_reply.into_iter().collect()),
        "budget_add" => match params {
            [Param::Int(day), Param::Int(reserve), Param::Int(cap)] => {
                let total = world.budget.entry((tenant.to_owned(), *day)).or_insert(0);
                if *total + *reserve > *cap {
                    Ok(Vec::new())
                } else {
                    *total += *reserve;
                    Ok(vec![*total])
                }
            }
            _ => Ok(Vec::new()),
        },
        _ => {
            let oldest = last_int(params);
            let before = world.budget.len();
            world.budget.retain(|(row_tenant, day), _| row_tenant != tenant || *day >= oldest);
            Ok(count(before - world.budget.len()))
        }
    }
}


pub fn run_of(shared: &Rc<RefCell<World>>) -> impl FnMut(&TenantScope, &'static str, Vec<Param>) -> ExecFuture<'static> {
    let world = Rc::clone(shared);
    move |scope, sql, params| {
        let label = label_of(sql);
        let mut held = world.borrow_mut();
        held.log.push(label);
        held.tenants.push(tenant_of(scope).to_owned());
        let result = if held.fail_at == Some(label) {
            Err(PgError::InvalidTenant)
        } else if held.wrong_reply == Some(label) {
            Ok(vec![0, 0])
        } else {
            answer(&mut held, tenant_of(scope), label, &params)
        };
        Box::pin(ready(result))
    }
}


pub fn control_of(shared: &Rc<RefCell<World>>) -> impl FnMut(&'static str) -> ControlFuture<'static> {
    let world = Rc::clone(shared);
    move |sql| {
        let label = label_of(sql);
        let mut held = world.borrow_mut();
        held.log.push(label);
        match label {
            "BEGIN" => {
                held.snapshot = Some(Snapshot {
                    rows: held.rows.clone(),
                    budget: held.budget.clone(),
                    alerts: held.alerts.clone(),
                });
            }
            "ROLLBACK" => {
                if let Some(saved) = held.snapshot.take() {
                    held.rows = saved.rows;
                    held.budget = saved.budget;
                    held.alerts = saved.alerts;
                }
            }
            "COMMIT" => held.snapshot = None,
            _ => {}
        }
        let result = match held.fail_control {
            Some((failing, deadline)) if failing == label => Err(if deadline {
                PgError::ClientDeadline { seconds: 1 }
            } else {
                PgError::InvalidTenant
            }),
            _ => Ok(()),
        };
        Box::pin(ready(result))
    }
}


pub fn world() -> Rc<RefCell<World>> {
    LazyLock::force(&ANCHOR);
    Rc::new(RefCell::new(World::default()))
}


pub static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));
