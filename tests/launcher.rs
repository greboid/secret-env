use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn launcher_discovers_merges_and_executes() {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap();
    let fixture = Fixture(base.join(format!(
        "secret-env-launcher-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    fs::create_dir(&fixture.0).unwrap();
    let directory = fixture.0.join("secrets");
    fs::create_dir(&directory).unwrap();
    fs::write(directory.join("TOKEN"), b"discovered").unwrap();
    fs::write(directory.join("EMPTY"), b"").unwrap();
    fs::write(directory.join("OVERRIDE"), b"ignored").unwrap();
    let mapped = fixture.0.join("mapped");
    fs::write(&mapped, b"explicit").unwrap();
    let config = fixture.0.join("app.conf");
    fs::write(
        &config,
        format!(
            "[exec]\npath=/bin/sh\n[discovery]\ndirectory={}\n[secrets]\nOVERRIDE={}\nMAPPED={}\n",
            directory.display(),
            mapped.display(),
            mapped.display()
        ),
    )
    .unwrap();
    let launch = || -> Output {
        Command::new(env!("CARGO_BIN_EXE_secret-env"))
            .args(["--config", config.to_str().unwrap(), "--", "-c"])
            .arg("printf '%s\\n' \"$TOKEN\" \"${EMPTY+x}:$EMPTY\" \"$OVERRIDE\" \"$INHERITED\" \"${ABSENT+x}\" \"$MAPPED\"")
            .env_clear()
            .env("TOKEN", "old")
            .env("EMPTY", "old")
            .env("OVERRIDE", "old")
            .env("INHERITED", "preserved")
            .output()
            .unwrap()
    };
    let output = launch();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        b"discovered\nx:\nexplicit\npreserved\n\nexplicit\n"
    );

    fs::remove_file(&mapped).unwrap();
    let output = launch();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"secret-env: cannot open input file\n");

    fs::write(&mapped, b"explicit").unwrap();
    fs::write(directory.join("TOKEN"), b"invalid\0secret").unwrap();
    let output = launch();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"secret-env: secret contains a NUL byte\n");

    fs::write(
        &config,
        format!(
            "[exec]\npath=/bin/sh\n[secrets]\nTOKEN={}\n",
            mapped.display()
        ),
    )
    .unwrap();
    let output = launch();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout, b"explicit\nx:old\nold\npreserved\n\n\n");
}
