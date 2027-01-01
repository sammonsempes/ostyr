use ebpf_probes::drain::MAX_DRAIN_PER_POLL;
use ebpf_probes::loader::{attach_probes, poll_exec, prepare_exec_probe_from_bytes, ProbeDrained};
use ebpf_probes::object::{read_object, EXEC_OBJECT_PATH};
use std::error::Error;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::AtomicBool;


const DEFAULT_POLLS: u32 = 20;


const SHOWN_RECORDS: usize = 4;


fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let mut arguments = std::env::args().skip(1);
    let path = arguments.next().unwrap_or_else(|| EXEC_OBJECT_PATH.to_string());
    let polls = arguments.next().map_or(Ok(DEFAULT_POLLS), |text| text.parse())?;
    let bytes = read_object(Path::new(&path))?;
    let mut probe = prepare_exec_probe_from_bytes(&bytes, 0)?;
    attach_probes(&mut probe)?;
    let stop = AtomicBool::new(false);
    let mut stdout = std::io::stdout();
    writeln!(stdout, "loaded {path}, {polls} polls")?;
    let done = poll_exec(&mut probe, &stop, polls, MAX_DRAIN_PER_POLL, &mut || None, &mut |drains| {
        drains.iter().for_each(|entry| match &entry.drained {
            ProbeDrained::Exec(drained) => {
                let shown: Vec<String> = drained
                    .records
                    .iter()
                    .take(SHOWN_RECORDS)
                    .map(|record| {
                        format!(
                            " [pid={} ppid={} uid={} comm={} filename_status={:?} filename_length={} filename={} cgroup_id={}]",
                            record.pid,
                            record.ppid,
                            record.uid,
                            record.comm,
                            record.filename_status,
                            record.filename_length,
                            record.filename,
                            record.cgroup_id
                        )
                    })
                    .collect();
                if let Err(error) = writeln!(std::io::stdout(), "report {:?}{}", drained.report, shown.concat()) {
                    tracing::warn!("stdout closed: {error}");
                }
            }
            ProbeDrained::File(_) => (),
            ProbeDrained::Cgroup(drained) => {
                drained.records.iter().take(SHOWN_RECORDS).for_each(|record| {
                    if let Err(error) = writeln!(
                        std::io::stdout(),
                        "cgroup id={} level={} status={:?} length={} path={} report={:?}",
                        record.id,
                        record.level,
                        record.path_status,
                        record.path_length,
                        record.path,
                        drained.report
                    ) {
                        tracing::warn!("stdout closed: {error}");
                    }
                });
            }
        });
    });
    writeln!(stdout, "polled {done} times")?;
    Ok(())
}
