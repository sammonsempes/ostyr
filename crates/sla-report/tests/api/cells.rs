use crate::fixture::{body_of, fixture, report, seed_row, READER, TENANT};
use crate::http::login;
use crate::types::{CellMutation, TestResult};
use axum::http::StatusCode;


const CELL_MUTATIONS: [CellMutation; 4] = [
    ("=HYPERLINK(1)", |line| line.name = "=HYPERLINK(1)".to_owned()),
    ("=HYPERLINK(1)", |line| line.objective_percent = "=HYPERLINK(1)".to_owned()),
    ("@SUM(1,2)", |line| line.availability_percent = Some("@SUM(1,2)".to_owned())),
    ("+cmd", |line| line.method = "+cmd".to_owned()),
];


#[tokio::test]
async fn every_text_cell_of_a_stored_body_is_neutralised_on_the_csv_route() -> TestResult {
    let fx = fixture()?;
    let token = login(&fx.router, READER).await?;
    for (index, (formula, mutate)) in CELL_MUTATIONS.iter().enumerate() {
        let mut value = report(TENANT, &["web"]);
        value.lines.iter_mut().for_each(mutate);
        let day = u32::try_from(index)? + 1;
        seed_row(&fx.db, TENANT, "weekly", day, body_of(&value)?);
        let path = format!("/sla/reports/weekly_{}/csv", crate::fixture::stamp(day));
        let response = crate::http::get(&fx.router, &path, Some(&token)).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), crate::http::BODY_READ_LIMIT).await?;
        let text = String::from_utf8(bytes.to_vec())?;
        let record = text.lines().nth(1).ok_or("no record")?;
        assert!(
            record.contains(&format!("'{formula}")) || record.contains(&format!("\"'{formula}\"")),
            "{index}: {record}"
        );
        assert!(!record.starts_with(['=', '+', '@']), "{index}: {record}");
        assert!(
            ![",=", ",+", ",@", ",\"@", ",\"="].iter().any(|raw| record.contains(raw)),
            "{index}: {record}"
        );
    }
    Ok(())
}
