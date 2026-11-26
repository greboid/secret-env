use super::*;

#[test]
fn grammar() {
    assert!(parse_config(b"# comment\n[exec]\npath = /bin/app\n[secrets]\nA = /run/a\n").is_ok());
    let config = parse_config(
        b"[discovery]\ndirectory=/run/secrets\n[exec]\npath=/bin/app\n[secrets]\nA=/run/a",
    )
    .unwrap();
    assert_eq!(config.directory.as_deref(), Some("/run/secrets"));
    assert_eq!(config.secrets, vec![("A".to_owned(), "/run/a".to_owned())]);
    assert!(parse_config(b"[exec]\npath=/bin/app\n[discovery]\ndirectory=/run/secrets").is_ok());
    assert!(!config.required);
    for (value, expected) in [("true", true), ("false", false)] {
        let text = format!("[exec]\npath=/a\n[discovery]\ndirectory=/d\nrequired={value}");
        assert_eq!(parse_config(text.as_bytes()).unwrap().required, expected);
    }
    for text in [
        "",
        "[exec]\npath=/a\npath=/b",
        "[exec]\npath=/a\n[exec]",
        "[exec]\nother=/a",
        "[exec]\npath=relative",
        "[exec]\npath=\"/a\"",
        "[exec]\npath=/a\n[secrets]\nA=/a\nA=/b",
        "[exec]\npath=/a\n[unknown]",
        "[exec]\npath=/a\n[secrets]\n1A=/a",
        "[exec]\npath=/a\0",
        "[exec]\npath=/a\n[discovery]",
        "[exec]\npath=/a\n[discovery]\ndirectory=relative",
        "[exec]\npath=/a\n[discovery]\nother=/run/secrets",
        "[exec]\npath=/a\n[discovery]\ndirectory=/a\ndirectory=/b",
        "[exec]\npath=/a\n[discovery]\ndirectory=/a\n[discovery]",
        "[exec]\npath=/a\n[discovery]\ndirectory=/a/../b",
        "[exec]\npath=/a\n[discovery]\ndirectory=/a\nrequired=yes",
        "[exec]\npath=/a\n[discovery]\ndirectory=/a\nrequired=true\nrequired=true",
        "[exec]\npath=/a\n[discovery]\nrequired=true",
        "[exec]\npath=/a\n[secrets]\nA=relative",
    ] {
        assert!(parse_config(text.as_bytes()).is_err());
    }
}

#[test]
fn bounded_short_and_interrupted_reads() {
    struct ShortRead {
        interrupted: bool,
        remaining: usize,
    }
    impl Read for ShortRead {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = self.remaining.min(buf.len()).min(7);
            buf[..n].fill(b'x');
            self.remaining -= n;
            Ok(n)
        }
    }
    for length in [0, 1, LIMIT, LIMIT + 1] {
        let result = read_bounded(
            ShortRead {
                interrupted: false,
                remaining: length,
            },
            b"KEY=",
        );
        if length > LIMIT {
            assert!(result.is_err());
        } else {
            let result = result.unwrap();
            assert_eq!(result.len(), length + 4);
            assert_eq!(&result[..4], b"KEY=");
            assert!(result[4..].iter().all(|b| *b == b'x'));
        }
    }
}

#[test]
fn mapping_limit() {
    let mut text = String::from("[exec]\npath=/bin/app\n[secrets]\n");
    for n in 0..MAX_SECRETS {
        text.push_str(&format!("KEY{n}=/run/secret\n"));
    }
    assert!(parse_config(text.as_bytes()).is_ok());
    text.push_str("EXTRA=/run/secret\n");
    assert!(parse_config(text.as_bytes()).is_err());
}

#[test]
fn arbitrary_parser_input_does_not_panic() {
    let mut state = 1_u64;
    for length in 0..2048 {
        let mut bytes = vec![0; length];
        for byte in &mut bytes {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *byte = (state >> 32) as u8;
        }
        let _ = parse_config(&bytes);
    }
}

#[test]
fn names_and_paths() {
    for path in [
        b"/".as_slice(),
        b"relative",
        b"/a/..",
        b"/a/./b",
        b"/a//b",
        b"/a/",
    ] {
        assert!(!valid_path(path));
    }
    for name in [b"..".as_slice(), b"../app", b".app", b"a/b", b""] {
        assert!(!valid_app(name));
    }
    assert!(valid_app(b"app-name_1.0"));
    assert!(valid_name("_TOKEN1"));
    assert!(!valid_name("TOKEN-1"));
}

struct Fixture(std::path::PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let base = std::fs::canonicalize(env::temp_dir()).unwrap();
        loop {
            let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = base.join(format!("secret-env-test-{}-{id}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create fixture: {error}"),
            }
        }
    }

    fn write(&self, name: &str, value: &[u8]) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, value).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn config(&self) -> Config {
        Config {
            path: "/bin/app".to_owned(),
            directory: Some(self.0.to_str().unwrap().to_owned()),
            required: false,
            secrets: Vec::new(),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn discovery_values_precedence_and_inheritance() {
    let directory = Fixture::new();
    directory.write("TOKEN", b"discovered\n");
    directory.write("EMPTY", b"");
    directory.write("OVERRIDE", &vec![0; LIMIT + 1]);
    directory.write("BINARY", &[0xff]);
    let explicit = Fixture::new();
    let mut config = directory.config();
    config
        .secrets
        .push(("OVERRIDE".to_owned(), explicit.write("mapped", b"explicit")));
    config
        .secrets
        .push(("MAPPED".to_owned(), explicit.write("additional", b"value")));
    let inherited = [
        ("TOKEN", "old"),
        ("EMPTY", "old"),
        ("OVERRIDE", "old"),
        ("ABSENT", "preserved"),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value.into()));
    let environment = build_environment(load_secrets(&config).unwrap(), inherited).unwrap();
    let entries: Vec<_> = environment.iter().map(|entry| entry.to_bytes()).collect();
    assert_eq!(entries.len(), 6);
    for expected in [
        b"TOKEN=discovered\n".as_slice(),
        b"EMPTY=",
        b"OVERRIDE=explicit",
        b"MAPPED=value",
        b"BINARY=\xff",
        b"ABSENT=preserved",
    ] {
        assert!(entries.contains(&expected));
    }
}

#[test]
fn explicit_only_and_required_mappings() {
    let fixture = Fixture::new();
    let mut config = fixture.config();
    config.directory = None;
    config
        .secrets
        .push(("TOKEN".to_owned(), fixture.write("value", b"explicit")));
    assert_eq!(
        load_secrets(&config).unwrap()["TOKEN"].to_bytes(),
        b"TOKEN=explicit"
    );
    std::fs::remove_file(fixture.0.join("value")).unwrap();
    assert!(load_secrets(&config).is_err());
    fixture.write("TOKEN", b"cannot replace missing explicit mapping");
    config.directory = fixture.config().directory;
    assert!(load_secrets(&config).is_err());
}

#[test]
fn empty_and_missing_discovery_directories() {
    let fixture = Fixture::new();
    assert!(load_secrets(&fixture.config()).unwrap().is_empty());
    let mut config = fixture.config();
    config.directory = Some(fixture.0.join("missing").to_str().unwrap().to_owned());
    assert!(load_secrets(&config).unwrap().is_empty());
    config.required = true;
    assert!(load_secrets(&config).is_err());
    config.required = false;
    config.directory = Some(
        fixture
            .0
            .join("missing/nested")
            .to_str()
            .unwrap()
            .to_owned(),
    );
    assert!(load_secrets(&config).unwrap().is_empty());
    config.secrets = vec![(
        "TOKEN".to_owned(),
        fixture.0.join("absent").to_str().unwrap().to_owned(),
    )];
    assert!(load_secrets(&config).is_err());
    config.secrets.clear();
    config.directory = Some(fixture.write("file", b"not a directory"));
    assert!(load_secrets(&config).is_err());
}

#[test]
fn discovery_rejects_invalid_names() {
    for name in [b"bad-name".as_slice(), b"1TOKEN", b".hidden", b"\xff"] {
        let fixture = Fixture::new();
        std::fs::write(fixture.0.join(OsStr::from_bytes(name)), b"value").unwrap();
        assert!(load_secrets(&fixture.config()).is_err());
    }
}

#[test]
fn discovery_rejects_nonregular_entries_and_symlink_paths() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let target = Fixture::new();
    target.write("TOKEN", b"value");
    symlink(target.0.join("TOKEN"), fixture.0.join("TOKEN")).unwrap();
    assert!(load_secrets(&fixture.config()).is_err());
    let mut overridden = fixture.config();
    overridden.secrets.push((
        "TOKEN".to_owned(),
        target.0.join("TOKEN").to_str().unwrap().to_owned(),
    ));
    assert!(load_secrets(&overridden).is_err());
    std::fs::remove_file(target.0.join("TOKEN")).unwrap();
    assert!(load_secrets(&fixture.config()).is_err());
    std::fs::remove_file(fixture.0.join("TOKEN")).unwrap();
    std::fs::create_dir(fixture.0.join("CHILD")).unwrap();
    assert!(load_secrets(&fixture.config()).is_err());
    std::fs::remove_dir(fixture.0.join("CHILD")).unwrap();
    let fifo = CString::new(fixture.0.join("FIFO").as_os_str().as_bytes()).unwrap();
    // fifo is a NUL-terminated pathname in the isolated fixture directory.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(load_secrets(&fixture.config()).is_err());
    std::fs::remove_file(fixture.0.join("FIFO")).unwrap();
    symlink(&target.0, fixture.0.join("LINK")).unwrap();
    let mut config = fixture.config();
    config.directory = Some(fixture.0.join("LINK").to_str().unwrap().to_owned());
    assert!(load_secrets(&config).is_err());
    std::fs::create_dir(target.0.join("CHILD")).unwrap();
    config.directory = Some(fixture.0.join("LINK/CHILD").to_str().unwrap().to_owned());
    assert!(load_secrets(&config).is_err());
}

#[test]
fn discovery_reads_relative_to_open_directory() {
    let fixture = Fixture::new();
    let path = fixture.0.join("original");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("TOKEN"), b"original").unwrap();
    let directory = Directory::open(path.as_os_str()).unwrap();
    std::fs::rename(&path, fixture.0.join("moved")).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("TOKEN"), b"replacement").unwrap();
    assert_eq!(
        read_bounded(directory.open_file(c"TOKEN").unwrap(), b"").unwrap(),
        b"original"
    );
}

#[test]
fn discovery_count_and_combined_count_limits() {
    assert_eq!(MAX_SECRETS, 1024);
    let fixture = Fixture::new();
    for index in 0..MAX_SECRETS {
        fixture.write(&format!("KEY{index}"), b"");
    }
    let mut config = fixture.config();
    assert_eq!(load_secrets(&config).unwrap().len(), MAX_SECRETS);
    config.secrets.push((
        "KEY0".to_owned(),
        fixture.0.join("KEY1").to_str().unwrap().to_owned(),
    ));
    assert_eq!(load_secrets(&config).unwrap().len(), MAX_SECRETS);
    config.secrets.push((
        "EXTRA".to_owned(),
        fixture.0.join("KEY1").to_str().unwrap().to_owned(),
    ));
    assert!(load_secrets(&config).is_err());
    fixture.write("EXCESS", b"");
    assert!(load_secrets(&fixture.config()).is_err());
}

#[test]
fn secret_content_and_aggregate_limits() {
    let fixture = Fixture::new();
    fixture.write("TOKEN", b"nul\0byte");
    assert!(load_secrets(&fixture.config()).is_err());
    fixture.write("TOKEN", &vec![b'x'; LIMIT + 1]);
    assert!(load_secrets(&fixture.config()).is_err());
    fixture.write("TOKEN", &vec![b'x'; LIMIT]);
    assert!(load_secrets(&fixture.config()).is_ok());
    std::fs::remove_file(fixture.0.join("TOKEN")).unwrap();
    for index in 0..MAX_SECRET_BYTES / LIMIT {
        let name = format!("KEY{index}");
        fixture.write(&name, &vec![b'x'; LIMIT - name.len() - 2]);
    }
    assert!(load_secrets(&fixture.config()).is_ok());
    fixture.write("KEY0", &vec![b'x'; LIMIT - "KEY0".len() - 1]);
    assert!(load_secrets(&fixture.config()).is_err());
    let mut config = fixture.config();
    config.directory = None;
    for entry in std::fs::read_dir(&fixture.0).unwrap() {
        let entry = entry.unwrap();
        config.secrets.push((
            entry.file_name().into_string().unwrap(),
            entry.path().to_str().unwrap().to_owned(),
        ));
    }
    assert!(load_secrets(&config).is_err());
}

#[test]
fn discovery_rejects_unsafe_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    let path = fixture.write("TOKEN", b"value");
    assert!(load_secrets(&fixture.config()).is_ok());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o622)).unwrap();
    assert!(load_secrets(&fixture.config()).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(load_secrets(&fixture.config()).is_err());
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(load_secrets(&fixture.config()).is_ok());
}

#[test]
fn special_files_are_not_opened() {
    // Opening a FIFO for reading without O_NONBLOCK would block; the O_PATH probe never opens it.
    let fixture = Fixture::new();
    let fifo = CString::new(fixture.0.join("FIFO").as_os_str().as_bytes()).unwrap();
    // fifo is a NUL-terminated pathname in the isolated fixture directory.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(open_file(OsStr::new(fixture.0.join("FIFO").to_str().unwrap()), false).is_err());
    assert!(open_file(OsStr::new("/dev/null"), false).is_err());
}
