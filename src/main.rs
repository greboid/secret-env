#[cfg(not(target_os = "linux"))]
compile_error!("secret-env requires Linux");

use std::collections::BTreeMap;
use std::env;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;

const LIMIT: usize = 64 * 1024;
const MAX_SECRETS: usize = 1024;
const MAX_SECRET_BYTES: usize = 1024 * 1024;
const CONFIG_DIR: &str = "/etc/secret-env";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Debug)]
struct Config {
    path: String,
    directory: Option<String>,
    required: bool,
    secrets: Vec<(String, String)>,
}

fn valid_path(path: &[u8]) -> bool {
    path.len() > 1
        && path.len() < 4096
        && path[0] == b'/'
        && !path.iter().any(|b| *b < 32 || *b == 127)
        && path[1..]
            .split(|b| *b == b'/')
            .all(|part| !part.is_empty() && part.len() <= 255 && part != b"." && part != b"..")
}

fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 255
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn valid_app(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && (name[0].is_ascii_alphanumeric() || name[0] == b'_')
        && name
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(c))
}

fn parse_config(bytes: &[u8]) -> Result<Config> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid configuration encoding")?;
    if bytes
        .iter()
        .any(|b| (*b < 32 && !b"\n\r\t".contains(b)) || *b == 127)
    {
        return Err("invalid configuration character");
    }
    let mut section = "";
    let mut seen_exec = false;
    let mut seen_secrets = false;
    let mut seen_discovery = false;
    let mut path = None;
    let mut directory = None;
    let mut required = None;
    let mut secrets = Vec::new();
    for line in text.split('\n') {
        let line = line.trim_matches([' ', '\t', '\r']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line {
            "[exec]" if !seen_exec => {
                section = "exec";
                seen_exec = true;
                continue;
            }
            "[secrets]" if !seen_secrets => {
                section = "secrets";
                seen_secrets = true;
                continue;
            }
            "[discovery]" if !seen_discovery => {
                section = "discovery";
                seen_discovery = true;
                continue;
            }
            _ if line.starts_with('[') => return Err("invalid configuration section"),
            _ => {}
        }
        let (key, value) = line.split_once('=').ok_or("invalid configuration entry")?;
        let key = key.trim_matches([' ', '\t']);
        let value = value.trim_matches([' ', '\t']);
        let path_value = || {
            if valid_path(value.as_bytes()) {
                Ok(value.to_owned())
            } else {
                Err("invalid configuration path")
            }
        };
        match section {
            "exec" if key == "path" && path.is_none() => path = Some(path_value()?),
            "discovery" if key == "directory" && directory.is_none() => {
                directory = Some(path_value()?);
            }
            "discovery" if key == "required" && required.is_none() => {
                required = Some(match value {
                    "true" => true,
                    "false" => false,
                    _ => return Err("invalid configuration value"),
                });
            }
            "secrets" if valid_name(key) => {
                if secrets.len() == MAX_SECRETS || secrets.iter().any(|(name, _)| name == key) {
                    return Err("duplicate or excessive secret mapping");
                }
                secrets.push((key.to_owned(), path_value()?));
            }
            _ => return Err("invalid configuration key"),
        }
    }
    if seen_discovery && directory.is_none() {
        return Err("missing discovery directory");
    }
    Ok(Config {
        path: path.ok_or("missing executable path")?,
        directory,
        required: required.unwrap_or(false),
        secrets,
    })
}

fn openat(dir: i32, name: &std::ffi::CStr, flags: i32) -> Result<OwnedFd> {
    loop {
        // name is NUL-terminated; no creation flags, so no mode argument is required.
        let fd = unsafe { libc::openat(dir, name.as_ptr(), flags) };
        if fd >= 0 {
            // A successful openat transfers this new descriptor to OwnedFd exactly once.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err("cannot open input file");
        }
    }
}

fn trusted(metadata: &std::fs::Metadata) -> bool {
    // geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    (metadata.uid() == 0 || metadata.uid() == uid) && metadata.mode() & 0o022 == 0
}

// Checks the type through an O_PATH descriptor first, so device or other
// special files are never opened for reading.
fn open_entry(dir: i32, name: &CStr, is_directory: bool) -> Result<File> {
    let flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let probe = File::from(openat(dir, name, libc::O_PATH | flags)?)
        .metadata()
        .map_err(|_| "cannot inspect input file")?;
    if is_directory && !probe.is_dir() {
        return Err("input must be a directory");
    }
    if !is_directory && !probe.is_file() {
        return Err("input must be a regular file");
    }
    let kind = if is_directory { libc::O_DIRECTORY } else { 0 };
    let file = File::from(openat(
        dir,
        name,
        libc::O_RDONLY | libc::O_NONBLOCK | kind | flags,
    )?);
    let opened = file.metadata().map_err(|_| "cannot inspect input file")?;
    if (opened.dev(), opened.ino()) != (probe.dev(), probe.ino()) {
        return Err("input changed while opening");
    }
    Ok(file)
}

fn open_path(path: &OsStr, is_directory: bool) -> Result<File> {
    let bytes = path.as_bytes();
    if !valid_path(bytes) {
        return Err("invalid input path");
    }
    let directory = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut fd = openat(libc::AT_FDCWD, c"/", directory)?;
    let mut parts = bytes[1..].split(|b| *b == b'/').peekable();
    while let Some(part) = parts.next() {
        let part = CString::new(part).map_err(|_| "invalid input path")?;
        if parts.peek().is_none() {
            return open_entry(fd.as_raw_fd(), &part, is_directory);
        }
        fd = openat(fd.as_raw_fd(), &part, directory)?;
    }
    Err("invalid input path")
}

fn open_file(path: &OsStr, config: bool) -> Result<File> {
    let file = open_path(path, false)?;
    let metadata = file.metadata().map_err(|_| "cannot inspect input file")?;
    if config && !trusted(&metadata) {
        return Err("unsafe configuration ownership or permissions");
    }
    Ok(file)
}

fn read_bounded(file: impl Read, prefix: &[u8]) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(prefix.len() + LIMIT + 1)
        .map_err(|_| "allocation failed")?;
    buf.extend_from_slice(prefix);
    // Capacity covers every byte take() can produce, so read_to_end never reallocates.
    file.take(LIMIT as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "cannot read input file")?;
    if buf.len() - prefix.len() > LIMIT {
        return Err("input exceeds size limit");
    }
    Ok(buf)
}

struct Directory(*mut libc::DIR);

impl Directory {
    fn open(path: &OsStr) -> Result<Self> {
        let dir = open_path(path, true)?;
        if !trusted(&dir.metadata().map_err(|_| "cannot inspect input file")?) {
            return Err("unsafe discovery ownership or permissions");
        }
        let fd = OwnedFd::from(dir);
        // fdopendir takes ownership only on success; otherwise OwnedFd closes fd.
        let stream = unsafe { libc::fdopendir(fd.as_raw_fd()) };
        if stream.is_null() {
            return Err("cannot read discovery directory");
        }
        let _ = fd.into_raw_fd();
        Ok(Self(stream))
    }

    fn next_name(&mut self) -> Result<Option<CString>> {
        // readdir borrows storage from the live stream. Copy it before the next call.
        // Clearing errno distinguishes end-of-directory from an error.
        unsafe {
            *libc::__errno_location() = 0;
            let entry = libc::readdir(self.0);
            if entry.is_null() {
                return if *libc::__errno_location() == 0 {
                    Ok(None)
                } else {
                    Err("cannot read discovery directory")
                };
            }
            Ok(Some(CStr::from_ptr((*entry).d_name.as_ptr()).to_owned()))
        }
    }

    fn open_file(&self, name: &CStr) -> Result<File> {
        // The stream owns a live directory descriptor until Drop.
        let fd = unsafe { libc::dirfd(self.0) };
        let file = open_entry(fd, name, false)?;
        // Any owner is accepted: the trusted directory controls which names exist.
        if file
            .metadata()
            .map_err(|_| "cannot inspect input file")?
            .mode()
            & 0o022
            != 0
        {
            return Err("unsafe discovery permissions");
        }
        Ok(file)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        // This stream was returned by fdopendir and is closed exactly once.
        unsafe { libc::closedir(self.0) };
    }
}

fn insert_secret(
    secrets: &mut BTreeMap<String, CString>,
    total: &mut usize,
    name: &str,
    file: File,
) -> Result<()> {
    if secrets.len() == MAX_SECRETS {
        return Err("excessive secret count");
    }
    let mut value = read_bounded(file, format!("{name}=").as_bytes())?;
    value.push(0);
    *total += value.len();
    if *total > MAX_SECRET_BYTES {
        return Err("secrets exceed aggregate size limit");
    }
    secrets.insert(
        name.to_owned(),
        CString::from_vec_with_nul(value).map_err(|_| "secret contains a NUL byte")?,
    );
    Ok(())
}

fn load_secrets(config: &Config) -> Result<BTreeMap<String, CString>> {
    let mut secrets = BTreeMap::new();
    let mut total = 0;
    // A missing discovery directory supplies no secrets, so one image config
    // serves containers with and without them.
    let directory = match &config.directory {
        Some(path) if matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound) =>
        {
            if config.required {
                return Err("discovery directory not found");
            }
            None
        }
        other => other.as_ref(),
    };
    if let Some(path) = directory {
        let mut directory = Directory::open(OsStr::new(path))?;
        let mut count = 0;
        while let Some(entry) = directory.next_name()? {
            if matches!(entry.to_bytes(), b"." | b"..") {
                continue;
            }
            count += 1;
            if count > MAX_SECRETS {
                return Err("excessive discovery entry count");
            }
            let name = entry
                .to_str()
                .map_err(|_| "invalid discovered secret name")?;
            if !valid_name(name) {
                return Err("invalid discovered secret name");
            }
            let file = directory.open_file(&entry)?;
            if config.secrets.iter().any(|(key, _)| key == name) {
                continue;
            }
            if secrets.contains_key(name) {
                return Err("duplicate discovered secret name");
            }
            insert_secret(&mut secrets, &mut total, name, file)?;
        }
    }
    for (name, path) in &config.secrets {
        insert_secret(
            &mut secrets,
            &mut total,
            name,
            open_file(OsStr::new(path), false)?,
        )?;
    }
    Ok(secrets)
}

fn build_environment(
    secrets: BTreeMap<String, CString>,
    inherited: impl Iterator<Item = (OsString, OsString)>,
) -> Result<Vec<CString>> {
    let mut environment = Vec::new();
    for (key, value) in inherited {
        if key.to_str().is_some_and(|name| secrets.contains_key(name)) {
            continue;
        }
        let mut entry = key.into_vec();
        entry.push(b'=');
        entry.extend(value.into_vec());
        environment.push(CString::new(entry).map_err(|_| "invalid inherited environment")?);
    }
    environment.extend(secrets.into_values());
    Ok(environment)
}

fn harden() -> Result<()> {
    // These Linux APIs take no borrowed pointers except the initialized rlimit.
    unsafe {
        // AT_SECURE covers setuid, setgid and file capabilities.
        if libc::getauxval(libc::AT_SECURE) != 0 {
            return Err("privileged invocation is unsupported");
        }
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0
            || libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) != 0
        {
            return Err("cannot apply process hardening");
        }
    }
    Ok(())
}

fn invocation(args: &[OsString]) -> Result<(OsString, Vec<OsString>, bool)> {
    let original = args.first().ok_or("missing invocation name")?;
    let name = original
        .as_bytes()
        .rsplit(|b| *b == b'/')
        .next()
        .unwrap_or_default();
    if name == b"secret-env" {
        if args.len() < 4 || args[1] != "--config" || args[3] != "--" {
            return Err("usage: secret-env --config /absolute/app.conf -- [arguments]");
        }
        Ok((args[2].clone(), args[4..].to_vec(), false))
    } else {
        if !valid_app(name) {
            return Err("invalid invocation name");
        }
        let name = std::str::from_utf8(name).map_err(|_| "invalid invocation name")?;
        Ok((
            format!("{CONFIG_DIR}/{name}.conf").into(),
            args[1..].to_vec(),
            true,
        ))
    }
}

fn run() -> Result<()> {
    harden()?;
    let args: Vec<OsString> = env::args_os().collect();
    let (config_path, app_args, native) = invocation(&args)?;
    let config = parse_config(&read_bounded(open_file(&config_path, true)?, b"")?)?;
    let target = CString::new(config.path.as_bytes()).map_err(|_| "invalid executable path")?;
    let mut argv = Vec::new();
    let name = if native {
        args[0].clone()
    } else {
        OsString::from(
            config
                .path
                .rsplit('/')
                .next()
                .ok_or("invalid executable path")?,
        )
    };
    for arg in std::iter::once(name).chain(app_args) {
        argv.push(CString::new(arg.into_vec()).map_err(|_| "invalid argument")?);
    }
    let environment = build_environment(load_secrets(&config)?, env::vars_os())?;
    let mut argv_ptrs: Vec<_> = argv.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let mut env_ptrs: Vec<_> = environment.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());
    let error = loop {
        // Both vectors are terminated; CString storage stays live through execve.
        unsafe { libc::execve(target.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr()) };
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            break error;
        }
    };
    Err(match error.raw_os_error() {
        Some(libc::E2BIG) => "exec failed: argument/environment limit exceeded",
        Some(libc::ENOENT) => "exec failed: executable or interpreter missing",
        Some(libc::EACCES) => "exec failed: permission denied",
        Some(libc::ENOEXEC) => "exec failed: unsupported executable format",
        _ => "exec failed",
    })
}

fn main() {
    if let Err(message) = run() {
        eprintln!("secret-env: {message}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests;
