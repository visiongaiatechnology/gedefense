//! CLI configuration surface: compiled-in defaults, the resolved `Cli`,
//! usage text and the strict reject-not-repair argv parser. Flags, accepted
//! value ranges and the `--help`/`--check` handling are unchanged.

use crate::types::MAX_ACTIVE_CELLS;
use std::path::PathBuf;

pub(crate) const DEFAULT_SOCKET: &str = "/run/vgt-gedefense/cell-helper.sock";
pub(crate) const DEFAULT_KEY: &str = "/etc/vgt/gedefense/secrets/cell-helper.key";
pub(crate) const DEFAULT_PROFILES: &str = "/etc/vgt/gedefense/parser-profiles.conf";
pub(crate) const DEFAULT_INPUTS: &str = "/var/lib/vgt/gedefense/parser-inputs";
pub(crate) const DEFAULT_EXPORTS: &str = "/var/lib/vgt/gedefense/parser-exports";
pub(crate) const DEFAULT_LEDGER: &str = "/var/lib/vgt/gedefense/parser-burn-ledger.jsonl";
pub(crate) const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup/vgt-cells";
pub(crate) const DEFAULT_CELL_ROOT: &str = "/run/vgt-gedefense/cells";
pub(crate) const DEFAULT_MAX_CELLS: usize = 16;
pub(crate) const CONTROL_USER: &str = "gedefense";

/// Fully resolved CLI configuration.
#[derive(Clone, Debug)]
pub struct Cli {
    pub socket: PathBuf,
    pub key_file: PathBuf,
    pub profiles: PathBuf,
    pub staging_inputs: PathBuf,
    pub staging_exports: PathBuf,
    pub ledger: PathBuf,
    pub cgroup_root: PathBuf,
    pub cell_root: PathBuf,
    pub max_cells: usize,
    pub peer_uid: Option<u32>,
}
impl Default for Cli {
    fn default() -> Self {
        Cli {
            socket: DEFAULT_SOCKET.into(),
            key_file: DEFAULT_KEY.into(),
            profiles: DEFAULT_PROFILES.into(),
            staging_inputs: DEFAULT_INPUTS.into(),
            staging_exports: DEFAULT_EXPORTS.into(),
            ledger: DEFAULT_LEDGER.into(),
            cgroup_root: DEFAULT_CGROUP_ROOT.into(),
            cell_root: DEFAULT_CELL_ROOT.into(),
            max_cells: DEFAULT_MAX_CELLS,
            peer_uid: None,
        }
    }
}
pub(crate) fn usage() -> String {
    format!(
        "gedefense-cell-helper {}\n--socket <path> --key-file <path> --profiles <path> \
             --staging-inputs <path> --staging-exports <path> --ledger <path> --cgroup-root <path> \
             --cell-root <path> --max-cells <1..=64> --peer-uid <uid> --check",
        env!("CARGO_PKG_VERSION")
    )
}
/// Parse argv (without program name). Reject-not-repair: unknown args and
/// out-of-range values are hard errors (returns usage text for `--help`).
pub fn parse_args(args: &[String]) -> Result<(Cli, bool), String> {
    let mut cli = Cli::default();
    let mut check = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--check" {
            check = true;
            i += 1;
            continue;
        }
        if arg == "--help" || arg == "-h" {
            return Err(usage());
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (arg.as_str(), None),
        };
        if !matches!(
            name,
            "--socket"
                | "--key-file"
                | "--profiles"
                | "--staging-inputs"
                | "--staging-exports"
                | "--ledger"
                | "--cgroup-root"
                | "--cell-root"
                | "--max-cells"
                | "--peer-uid"
        ) {
            return Err(format!("unknown argument: {}", arg));
        }
        let value = match inline {
            Some(v) => v,
            None => {
                i += 1;
                args.get(i)
                    .cloned()
                    .ok_or_else(|| format!("missing value for {}", name))?
            }
        };
        match name {
            "--socket" => cli.socket = value.into(),
            "--key-file" => cli.key_file = value.into(),
            "--profiles" => cli.profiles = value.into(),
            "--staging-inputs" => cli.staging_inputs = value.into(),
            "--staging-exports" => cli.staging_exports = value.into(),
            "--ledger" => cli.ledger = value.into(),
            "--cgroup-root" => cli.cgroup_root = value.into(),
            "--cell-root" => cli.cell_root = value.into(),
            "--max-cells" => {
                cli.max_cells = value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=MAX_ACTIVE_CELLS).contains(n))
                    .ok_or_else(|| format!("invalid --max-cells: {}", value))?;
            }
            "--peer-uid" => {
                cli.peer_uid = Some(
                    value
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --peer-uid: {}", value))?,
                )
            }
            _ => unreachable!(),
        }
        i += 1;
    }
    Ok((cli, check))
}
