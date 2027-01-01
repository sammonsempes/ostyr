use crate::types::TestResult;
use oncall::stack_model::{Container, ContainerState, Health, Parsed, RestartPolicy};
use oncall::stack_read::{is_container_id, is_service_name, parse_containers, parse_line};


const FIXTURE: &str = include_str!("../fixtures/stack_lines.txt");


const ID: &str = "22402fb3b000a9a40631a7785585afdf92fc16b8b32179da8712fa2b226ceb38";


const OTHER: &str = "0a5126d794b4d54aaf1bbd1d102fa3ec1bbc05b6b3516629af9f5b0cdec2167a";


const BOTH: usize = 2;


const LINE_CAP: usize = 128;


const LONGEST_NAME: usize = 64;


const FLOOD_FIELDS: usize = 100_000;


const FLOOD_BYTES: usize = 1_000_000;


const RESTARTS: u64 = 9;


const ONFAIL_RESTARTS: u64 = 5;


const KILLED: i64 = -137;


fn asked(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_string()).collect()
}


fn numbered(index: usize) -> String {
    format!("{index:064x}")
}


fn good(id: &str, service: &str) -> String {
    format!("{id} running healthy 0 0 always {service}")
}


fn services(parsed: &Parsed) -> Vec<&str> {
    parsed.containers.iter().map(|container| container.service.as_str()).collect()
}


#[test]
fn the_saved_docker_lines_are_read() -> TestResult {
    let ids: Vec<String> = FIXTURE.lines().filter_map(|line| line.split(' ').next()).map(str::to_string).collect();
    let parsed = parse_containers(FIXTURE, &ids);
    let row = |state, health, exit_code, restarts, policy, service: &str| (state, health, exit_code, restarts, policy, service.to_string());
    let expected = vec![
        row(
            ContainerState::Running,
            Health::Unhealthy,
            0,
            0,
            RestartPolicy::UnlessStopped,
            "unhealthy",
        ),
        row(
            ContainerState::Restarting,
            Health::Absent,
            1,
            RESTARTS,
            RestartPolicy::UnlessStopped,
            "loop",
        ),
        row(ContainerState::Running, Health::Healthy, 0, 0, RestartPolicy::UnlessStopped, "healthy"),
        row(
            ContainerState::Exited,
            Health::Absent,
            1,
            ONFAIL_RESTARTS,
            RestartPolicy::OnFailure,
            "onfail",
        ),
        row(ContainerState::Paused, Health::Unhealthy, 0, 0, RestartPolicy::UnlessStopped, "paused"),
        row(ContainerState::Running, Health::Absent, 0, 0, RestartPolicy::Always, "nocheck"),
        row(ContainerState::Exited, Health::Absent, 0, 0, RestartPolicy::No, "shot-ok"),
        row(ContainerState::Exited, Health::Absent, 1, 0, RestartPolicy::No, "shot-bad"),
    ];
    let read: Vec<_> = parsed
        .containers
        .iter()
        .map(|item| (item.state, item.health, item.exit_code, item.restarts, item.policy, item.service.clone()))
        .collect();
    assert_eq!(read, expected);
    assert_eq!(parsed.refused, 0);
    assert_eq!(parsed.containers.iter().map(|item| item.id.clone()).collect::<Vec<_>>(), ids);
    Ok(())
}


#[test]
fn every_word_of_docker_has_its_own_value() -> TestResult {
    let states = [
        ("created", ContainerState::Created),
        ("removing", ContainerState::Removing),
        ("dead", ContainerState::Dead),
    ];
    states.iter().try_for_each(|(word, state)| -> TestResult {
        let container = parse_line(&format!("{ID} {word} starting -137 0 no web")).ok_or("refused")?;
        assert_eq!(
            container,
            Container {
                id: ID.to_string(),
                state: *state,
                health: Health::Starting,
                exit_code: KILLED,
                restarts: 0,
                policy: RestartPolicy::No,
                service: "web".to_string(),
            }
        );
        Ok(())
    })
}


#[test]
fn a_bad_line_is_refused_alone() -> TestResult {
    let long = "a".repeat(LONGEST_NAME + 1);
    let short_id = ID.get(1..).ok_or("short id")?;
    let bad = [
        format!("{ID} running healthy 0 0 always"),
        format!("{ID} running healthy 0 0 always "),
        format!("{ID} running healthy 0 0 always web more"),
        format!("{ID} running healthy 0 0 always web "),
        format!("{ID}  running healthy 0 0 always web"),
        format!(" {ID} running healthy 0 0 always web"),
        format!("{ID} Running healthy 0 0 always web"),
        format!("{ID} running well 0 0 always web"),
        format!("{ID} running healthy +1 0 always web"),
        format!("{ID} running healthy - 0 always web"),
        format!("{ID} running healthy --1 0 always web"),
        format!("{ID} running healthy 9223372036854775808 0 always web"),
        format!("{ID} running healthy 0 -1 always web"),
        format!("{ID} running healthy 0 +1 always web"),
        format!("{ID} running healthy 0  always web"),
        format!("{ID} running healthy 0 18446744073709551616 always web"),
        format!("{ID} running healthy 0 0 sometimes web"),
        format!("{ID} running healthy 0 0 always {long}"),
        format!("{ID} running healthy 0 0 always -web"),
        format!("{ID} running healthy 0 0 always .web"),
        format!("{ID} running healthy 0 0 always (docker)"),
        format!("{ID} running healthy 0 0 always @everyone"),
        format!("{ID} running healthy 0 0 always [x](https://e.example)"),
        format!("{ID} running healthy 0 0 always w\u{1b}[31meb"),
        format!("{ID} running healthy 0 0 always w\u{202e}eb"),
        format!("{ID} running healthy 0 0 always w\u{e9}b"),
        format!("{ID} running healthy 0 0 always web\r"),
        String::new(),
        "template parsing error".to_string(),
    ];
    bad.iter().try_for_each(|line| -> TestResult {
        let text = format!("{}\n{line}\n", good(OTHER, "sla"));
        let parsed = parse_containers(&text, &asked(&[ID, OTHER]));
        assert_eq!((services(&parsed), parsed.refused), (vec!["sla"], 1), "{line:?}");
        Ok(())
    })?;
    [short_id.to_string(), format!("{ID}0"), ID.to_uppercase(), ID.replace('f', "g")]
        .iter()
        .try_for_each(|id| -> TestResult {
            let parsed = parse_containers(&good(id, "web"), std::slice::from_ref(id));
            assert_eq!((parsed.containers.len(), parsed.refused), (0, 1), "{id}");
            assert!(!is_container_id(id));
            Ok(())
        })
}


#[test]
fn an_id_that_was_not_asked_for_is_refused() -> TestResult {
    let text = format!("{}\n{}\n", good(ID, "web"), good(OTHER, "oncall"));
    let parsed = parse_containers(&text, &asked(&[ID]));
    assert_eq!((services(&parsed), parsed.refused), (vec!["web"], 1));
    Ok(())
}


#[test]
fn one_id_on_two_lines_refuses_both() -> TestResult {
    let forged = format!("{ID} running healthy 0 0 always web\n{}", good(OTHER, "oncall"));
    let real = format!("{OTHER} restarting unhealthy 1 9 always oncall");
    let parsed = parse_containers(&format!("{forged}\n{real}\n"), &asked(&[ID, OTHER]));
    assert_eq!((services(&parsed), parsed.refused), (vec!["web"], BOTH));
    let own = format!("{ID} exited none 1 0 always bad name\n{}", good(ID, "oncall"));
    let parsed_own = parse_containers(&own, &asked(&[ID]));
    assert_eq!((services(&parsed_own), parsed_own.refused), (vec![], BOTH));
    Ok(())
}


#[test]
fn a_real_line_pushed_past_the_cap_still_refuses_the_forged_one() -> TestResult {
    let filler = "x\n".repeat(LINE_CAP);
    let text = format!("{}\n{filler}{OTHER} exited none 1 0 always oncall\n", good(OTHER, "oncall"));
    let parsed = parse_containers(&text, &asked(&[OTHER]));
    assert_eq!((parsed.containers.len(), parsed.refused), (0, LINE_CAP + 1 + 1));
    Ok(())
}


#[test]
fn the_129th_line_is_counted_as_refused() -> TestResult {
    let ids: Vec<String> = (0..=LINE_CAP).map(numbered).collect();
    let lines: Vec<String> = ids.iter().enumerate().map(|(i, id)| good(id, &format!("s{i}"))).collect();
    let full = parse_containers(&lines.iter().take(LINE_CAP).cloned().collect::<Vec<_>>().join("\n"), &ids);
    assert_eq!((full.containers.len(), full.refused), (LINE_CAP, 0));
    let over = parse_containers(&lines.join("\n"), &ids);
    assert_eq!((over.containers.len(), over.refused), (LINE_CAP, 1));
    assert_eq!(over.containers.last().map(|item| item.service.as_str()), Some("s127"));
    Ok(())
}


#[test]
fn the_grammar_of_a_name_holds_its_bounds() -> TestResult {
    assert!(is_service_name("a"));
    assert!(is_service_name("9.A_b-c"));
    assert!(is_service_name(&"a".repeat(LONGEST_NAME)));
    assert!(!is_service_name(&"a".repeat(LONGEST_NAME + 1)));
    assert!(!is_service_name(""));
    assert!(!is_service_name("_a"));
    Ok(())
}


#[test]
fn no_line_is_no_container() -> TestResult {
    let parsed = parse_containers("", &[]);
    assert_eq!((parsed.containers.len(), parsed.refused), (0, 0));
    Ok(())
}


#[test]
fn a_flood_is_counted_and_nothing_is_kept() -> TestResult {
    let many = parse_containers(&"x\n".repeat(FLOOD_BYTES), &asked(&[ID]));
    assert_eq!((many.containers.len(), many.refused), (0, FLOOD_BYTES));
    let wide = parse_containers(&good(ID, &"a ".repeat(FLOOD_FIELDS)), &asked(&[ID]));
    assert_eq!((wide.containers.len(), wide.refused), (0, 1));
    let long = parse_containers(&"a".repeat(FLOOD_BYTES), &asked(&[ID]));
    assert_eq!((long.containers.len(), long.refused), (0, 1));
    Ok(())
}
