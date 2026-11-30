use ebpf_probes::btf::VMLINUX_BTF_PATH;
use ebpf_probes::btf_file::read_exec_filename_offset;
use std::io::Write;
use std::path::Path;


fn main() -> Result<(), Box<dyn std::error::Error>> {
    let offset = read_exec_filename_offset(Path::new(VMLINUX_BTF_PATH))?;
    let mut stdout = std::io::stdout();
    writeln!(stdout, "__data_loc_filename {offset}")?;
    Ok(())
}
