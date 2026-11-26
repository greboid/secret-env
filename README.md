# secret-env

A small Linux launcher that reads files into environment variables, then directly
executes an application. Rust, one dependency (`libc` bindings), no runtime shell,
supervisor, network access or secret-provider integration.

File-backed container secrets stay out of Docker's configured environment.
**Runtime environment values are still secrets in process memory** and can be
exposed by the application, privileged inspection or crash handlers. The launcher
neither encrypts nor manages secrets.

## Configuration and invocation

`/etc/secret-env/myapp.conf`:

```ini
[exec]
path = /usr/bin/myapp

[secrets]
API_KEY = /run/secrets/api_key
DATABASE_PASSWORD = /run/secrets/db_password
```

### Directory discovery

To avoid listing each secret, add a discovery directory. Explicit mappings remain
supported, either alone or alongside discovery:

```ini
[exec]
path = /usr/bin/myapp

[discovery]
directory = /run/secrets/myapp
required = true

[secrets]
DATABASE_PASSWORD = /run/secrets/legacy_db_password
```

Each file directly inside the directory supplies a variable with the same name:
`/run/secrets/myapp/API_KEY` becomes `API_KEY`. Names are case-sensitive and must
match `[A-Za-z_][A-Za-z0-9_]*`, with a maximum length of 255 bytes. No recursion or
filename conversion occurs. Use a trusted, application-specific directory because
its filenames determine which environment variables are overwritten, including
ones such as `LD_PRELOAD` or `PATH`.

- Explicit mappings take precedence over discovered values and remain required.
- An absent discovered name leaves any inherited variable unchanged.
- An empty file sets an empty value, replacing any inherited value.
- Values are read verbatim, including trailing newlines; NUL bytes are rejected.
- A missing directory supplies no secrets, so the same configuration works for
  containers without any. Set `required = true` to fail startup instead. An
  existing directory must be readable, and an empty one is valid.
- The directory must be owned by root or the invoking effective UID. Neither the
  directory nor its entries may be group- or world-writable; entries may have
  any owner.
- Invalid filenames, symlinks, subdirectories, other non-regular entries and file
  open errors fail startup, including entries whose names have explicit mappings.
- Discovery runs once at startup. Do not modify the directory during loading;
  discovery does not provide an atomic snapshot.

Omit `[secrets]` when no explicit mappings are needed. Omit `[discovery]` to keep
the original mapping-only behavior.

### Explicit mode

```sh
secret-env --config /etc/secret-env/myapp.conf -- --verbose
```

Everything after the mandatory `--` is passed through

### Native name mode
 - Move the application to `/usr/libexec/<name>.real`
 - Install `/usr/bin/<name>` -> `/usr/bin/secret-env`

```sh
/usr/bin/myapp --verbose
```

Invoking the app performs the secret configuration, then executes the application
as if it were the entrypoint - all arguments are passed through.

## Notes
 - Named secrets overwrite named variables
 - Other environment variables are passed through
 - At most 1,024 discovery entries and 1,024 resolved secrets (explicit and discovered combined).
 - At most 64 KiB per secret, 1 MiB of resolved secret environment entries (including names, `=` and NUL terminators), and 64 KiB of UTF-8 configuration.
 - Linux's argument/environment size limit also applies, including inherited variables and application arguments.
 - Symlinks are refused in configuration and secret input paths, including discovery directories and entries.
  Kubernetes secret volumes use symlinked entries (`KEY -> ..data/KEY`) and are therefore not supported.
- Non-regular files (devices, FIFOs) are never opened for reading.
 - Only absolute paths are supported
 - Config files must be owned by root or the invoking effective UID
 - No path searching or shell fallback occurs on paths.

Core dumps are disabled for the launcher and, because the limit is inherited, for
the application. `PR_SET_DUMPABLE` is reset by `execve`, so the application's
`/proc/<pid>/environ` remains readable by the same UID and root. Child processes
of the application inherit the secrets.

Setuid, setgid and file-capability invocations are refused.

Failures return 1 with a generic diagnostic to avoid leaking secrets.
A success preserves the PID and signal behaviours and when used as an entrypoint
will be PID.

## Build and test

```sh
cargo build --release --locked
cargo build --release --locked --target x86_64-unknown-linux-musl
cargo test --locked
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
```
