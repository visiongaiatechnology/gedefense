//! Namespace and rootfs plan for one parser cell: display-socket policy,
//! validated argv/env, the tmpfs/mount operation list, input materialisation,
//! `pivot_root` and the permanent unprivileged credentials. Decisions and
//! allocations happen in the parent; the child only executes the `Plan`.

use super::*;

/// Unprivileged cell credentials; `0` (unset) maps to the spec default.
pub(super) fn cell_ids(uid: u32, gid: u32) -> (u32, u32) {
    (
        if uid == 0 { DEFAULT_CELL_UID } else { uid },
        if gid == 0 { DEFAULT_CELL_GID } else { gid },
    )
}

pub(super) fn unix_socket(dir: &Path, name: &OsStr, uid: u32) -> Result<PathBuf, ErrorCode> {
    let err = ErrorCode::display_unavailable();
    let b = name.as_bytes();
    if b.is_empty()
        || b.len() > 64
        || b.iter()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')))
    {
        return Err(err);
    }
    let p = dir.join(name);
    let md = std::fs::symlink_metadata(&p).map_err(|_| err)?;
    if md.file_type().is_symlink() || !md.file_type().is_socket() || md.uid() != uid {
        return Err(err);
    }
    Ok(p)
}
/// Display policy: X11 always refused; Wayland/PipeWire only when requested and
/// a verified AF_UNIX socket owned by the cell UID exists.
pub(super) fn display_from(
    wayland: bool,
    pipewire: bool,
    allow: &[String],
    uid: u32,
    rt: Option<OsString>,
    wl: Option<OsString>,
) -> Result<Display, ErrorCode> {
    let err = ErrorCode::display_unavailable();
    if allow.iter().any(|n| n == "DISPLAY" || n == "XAUTHORITY") {
        return Err(err);
    }
    if !wayland && !pipewire {
        return Ok(Display::default());
    }
    let rt = PathBuf::from(rt.ok_or(err)?);
    let md = std::fs::symlink_metadata(&rt).map_err(|_| err)?;
    if !clean_abs(&rt) || md.file_type().is_symlink() || !md.is_dir() {
        return Err(err);
    }
    let mut d = Display::default();
    if wayland {
        d.wayland = Some(unix_socket(
            &rt,
            &wl.unwrap_or_else(|| OsString::from("wayland-0")),
            uid,
        )?);
    }
    if pipewire {
        d.pipewire = Some(unix_socket(&rt, OsStr::new("pipewire-0"), uid)?);
    }
    Ok(d)
}
pub(super) fn plan_display(spec: &CellSpec) -> Result<Display, ErrorCode> {
    if !spec.wayland && !spec.pipewire {
        return display_from(false, false, &spec.env_allow, spec.uid, None, None);
    }
    display_from(
        spec.wayland,
        spec.pipewire,
        &spec.env_allow,
        spec.uid,
        std::env::var_os("XDG_RUNTIME_DIR"),
        std::env::var_os("WAYLAND_DISPLAY"),
    )
}
pub(super) fn build_args(spec: &CellSpec) -> Result<Vec<CString>, ErrorCode> {
    let mut out = Vec::with_capacity(spec.argv.len());
    for a in &spec.argv {
        let v = if a.contains("{input}") {
            a.replace("{input}", CELL_INPUT)
        } else {
            a.replace("{export}", "/proc/self/fd/3")
        };
        out.push(CString::new(v).map_err(|_| ErrorCode::ProfileInvalid)?);
    }
    Ok(out)
}
pub(super) fn build_env(spec: &CellSpec, display: &Display) -> Result<Vec<CString>, ErrorCode> {
    let mut v: Vec<CString> = [
        "HOME=/home/parser",
        "USER=parser",
        "LOGNAME=parser",
        "PATH=/usr/bin:/bin",
        "TMPDIR=/tmp",
        "GEDEFENSE_EXPORT_FD=3",
    ]
    .iter()
    .map(|s| CString::new(*s).expect("static env"))
    .collect();
    if display.any() {
        v.push(CString::new("XDG_RUNTIME_DIR=/run/cell").expect("static"));
    }
    if display.wayland.is_some() {
        v.push(CString::new("WAYLAND_DISPLAY=wayland-0").expect("static"));
    }
    if display.pipewire.is_some() {
        v.push(CString::new("PIPEWIRE_REMOTE=pipewire-0").expect("static"));
    }
    for name in &spec.env_allow {
        if name == "DISPLAY" || name == "XAUTHORITY" {
            return Err(ErrorCode::display_unavailable());
        }
        if RESERVED_ENV.contains(&name.as_str()) {
            continue;
        }
        if let Some(val) = std::env::var_os(name) {
            let mut kv = name.as_bytes().to_vec();
            kv.push(b'=');
            kv.extend_from_slice(val.as_bytes());
            if kv.len() <= 4096 {
                v.push(CString::new(kv).map_err(|_| ErrorCode::ProfileInvalid)?);
            }
        }
    }
    Ok(v)
}
pub(super) fn mirror_dirs(ops: &mut Vec<Op>, root: &Path, abs: &Path) -> Result<(), ErrorCode> {
    let mut cur = root.to_path_buf();
    for c in abs.components() {
        if let Component::Normal(n) = c {
            cur.push(n);
            ops.push(Op::Mkdir(cp(&cur)?, 0o755));
        }
    }
    Ok(())
}

pub(super) fn mount_ops(
    ops: &mut Vec<Op>,
    spec: &CellSpec,
    root: &Path,
    display: &Display,
) -> Result<(), ErrorCode> {
    let rel = |s: &str| root.join(s.trim_start_matches('/'));
    let tmp = |size: u32| CString::new(format!("size={size},mode=0700")).expect("tmpfs opts");
    ops.push(Op::Tmpfs(
        cp(root)?,
        CString::new(format!("size={},mode=0755", 16 << 20)).expect("tmpfs opts"),
        NOEXEC,
    ));
    for d in ["tmp", "home", "home/parser", "run", "dev", "proc", "input"] {
        ops.push(Op::Mkdir(cp(&rel(d))?, 0o755));
    }
    ops.push(Op::Tmpfs(cp(&rel("tmp"))?, tmp(64 << 20), NOEXEC));
    ops.push(Op::Tmpfs(cp(&rel("home/parser"))?, tmp(8 << 20), NOEXEC));
    ops.push(Op::Tmpfs(cp(&rel("run"))?, tmp(8 << 20), NOEXEC));
    ops.push(Op::Mkdir(cp(&rel("run/cell"))?, 0o755));
    for d in ["tmp", "home/parser", "run/cell"] {
        ops.push(Op::Chown(cp(&rel(d))?, spec.uid, spec.gid));
    }
    for dev in ["null", "zero", "urandom"] {
        let dst = cp(&rel(&format!("dev/{dev}")))?;
        ops.push(Op::CreateFile(dst.clone()));
        ops.push(Op::File {
            src: cp(Path::new(&format!("/dev/{dev}")))?,
            dst,
            ro: false,
            exec: false,
        });
    }
    let parent = spec.binary.parent().ok_or(ErrorCode::ProfileInvalid)?;
    mirror_dirs(ops, root, parent)?;
    let bin_dst = cp(&rel(spec
        .binary
        .to_str()
        .ok_or(ErrorCode::ProfileInvalid)?))?;
    ops.push(Op::CreateFile(bin_dst.clone()));
    ops.push(Op::File {
        src: cp(&spec.binary)?,
        dst: bin_dst,
        ro: true,
        exec: true,
    });
    let mut bound: Vec<PathBuf> = Vec::new();
    for lib in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
        let src = Path::new(lib);
        let (Ok(md), Ok(real)) = (std::fs::symlink_metadata(src), std::fs::canonicalize(src))
        else {
            continue;
        };
        if md.file_type().is_symlink() {
            let Ok(target) = std::fs::read_link(src) else {
                continue;
            };
            if let Some(p) = src.parent() {
                mirror_dirs(ops, root, p)?;
            }
            ops.push(Op::Symlink(cp(&target)?, cp(&rel(lib))?));
        }
        if !bound.contains(&real) {
            mirror_dirs(ops, root, &real)?;
            ops.push(Op::Dir(
                cp(&real)?,
                cp(&rel(real.to_str().ok_or(ErrorCode::Internal)?))?,
            ));
            bound.push(real);
        }
    }
    for (sock, name) in [
        (&display.wayland, "wayland-0"),
        (&display.pipewire, "pipewire-0"),
    ] {
        if let Some(src) = sock {
            let dst = cp(&rel(&format!("run/cell/{name}")))?;
            ops.push(Op::CreateFile(dst.clone()));
            ops.push(Op::File {
                src: cp(src)?,
                dst,
                ro: true,
                exec: false,
            });
        }
    }
    ops.push(Op::Proc(cp(&rel("proc"))?));
    Ok(())
}
pub(super) fn build_plan(spec: &CellSpec) -> Result<Plan, ErrorCode> {
    validate_spec(spec)?;
    check_export_fd(spec.export_fd)?;
    let display = plan_display(spec)?;
    let (uid, gid) = cell_ids(spec.uid, spec.gid);
    std::fs::create_dir_all(&spec.root_dir).map_err(|_| ErrorCode::Internal)?;
    let root = spec.root_dir.join("root");
    std::fs::create_dir_all(&root).map_err(|_| ErrorCode::Internal)?;
    let md = std::fs::symlink_metadata(&root).map_err(|_| ErrorCode::Internal)?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(ErrorCode::Internal);
    }
    let input = open_input(spec)?;
    let export = dup_high(spec.export_fd)?;
    let seccomp = crate::seccomp::build_program()?;
    let mut ops = Vec::new();
    mount_ops(&mut ops, spec, &root, &display)?;
    Ok(Plan {
        ops,
        args: build_args(spec)?,
        envs: build_env(spec, &display)?,
        binary: cp(&spec.binary)?,
        newroot: cp(&root)?,
        input_target: cp(&root.join("input/document.bin"))?,
        seccomp,
        input,
        export,
        input_size: spec.input_size,
        uid,
        gid,
        limits: spec.limits,
        err_w: -1,
        pipe_r: -1,
        gate_r: -1,
    })
}
pub(super) fn remount(dst: &CString, noexec: bool) -> bool {
    let mut flags =
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;
    if noexec {
        flags |= libc::MS_NOEXEC;
    }
    unsafe {
        libc::mount(
            std::ptr::null(),
            dst.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        ) == 0
    }
}
pub(super) fn bind(src: &CString, dst: &CString) -> bool {
    unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ) == 0
    }
}
/// Run one plan op in the child; allocation-free.
pub(super) unsafe fn run_op(op: &Op) -> bool {
    match op {
        Op::Mkdir(p, mode) => {
            libc::mkdir(p.as_ptr(), *mode) == 0
                || std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST)
        }
        Op::CreateFile(p) => {
            let fd = libc::open(
                p.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC,
                0o600,
            );
            if fd < 0 {
                return false;
            }
            libc::close(fd);
            true
        }
        Op::Symlink(t, l) => libc::symlink(t.as_ptr(), l.as_ptr()) == 0,
        Op::Tmpfs(dst, data, flags) => {
            libc::mount(
                c"tmpfs".as_ptr(),
                dst.as_ptr(),
                c"tmpfs".as_ptr(),
                *flags,
                data.as_ptr().cast(),
            ) == 0
        }
        Op::Chown(p, uid, gid) => libc::chown(p.as_ptr(), *uid, *gid) == 0,
        Op::Proc(dst) => {
            libc::mount(
                c"proc".as_ptr(),
                dst.as_ptr(),
                c"proc".as_ptr(),
                NOEXEC,
                c"hidepid=2".as_ptr().cast(),
            ) == 0
        }
        Op::Dir(src, dst) => bind(src, dst) && remount(dst, false),
        Op::File { src, dst, ro, exec } => bind(src, dst) && (!*ro || remount(dst, !*exec)),
    }
}
/// Copy the validated input FD into the private tmpfs, then bind it read-only.
pub(super) unsafe fn materialize_input(plan: &Plan) -> bool {
    let fd = libc::open(
        plan.input_target.as_ptr(),
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
        0o400,
    );
    if fd < 0 {
        return false;
    }
    let mut ok = libc::lseek(plan.input.as_raw_fd(), 0, libc::SEEK_SET) >= 0;
    let mut buf = [0u8; 8192];
    let mut left = plan.input_size;
    while ok && left > 0 {
        let n = libc::read(
            plan.input.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            left.min(buf.len() as u64) as usize,
        );
        if n <= 0 {
            ok = false;
            break;
        }
        let mut off = 0usize;
        while ok && off < n as usize {
            let w = libc::write(fd, buf.as_ptr().add(off).cast(), n as usize - off);
            if w <= 0 {
                ok = false;
            } else {
                off += w as usize;
            }
        }
        left -= n as u64;
    }
    libc::close(fd);
    ok && left == 0 && libc::chown(plan.input_target.as_ptr(), plan.uid, plan.gid) == 0
}
pub(super) unsafe fn pivot(plan: &Plan) -> bool {
    if libc::chdir(plan.newroot.as_ptr()) != 0 {
        return false;
    }
    if libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) != 0 {
        return false;
    }
    libc::umount2(c".".as_ptr(), libc::MNT_DETACH);
    libc::chdir(c"/".as_ptr()) == 0
}
/// Drop all capabilities/groups and make the unprivileged identity permanent.
pub(super) unsafe fn creds(plan: &Plan) -> bool {
    for cap in 0..=63 {
        libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
    }
    if libc::setgroups(0, std::ptr::null()) != 0
        || libc::setresgid(plan.gid, plan.gid, plan.gid) != 0
        || libc::setresuid(plan.uid, plan.uid, plan.uid) != 0
    {
        return false;
    }
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut h = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut d = [Data {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    if libc::syscall(libc::SYS_capset, &mut h as *mut Header, d.as_mut_ptr()) != 0 {
        return false;
    }
    libc::prctl(47, 4 as libc::c_ulong, 0, 0, 0); // PR_CAP_AMBIENT / CLEAR_ALL
    libc::setresuid(0, 0, 0) != 0 && libc::setresgid(0, 0, 0) != 0
}
