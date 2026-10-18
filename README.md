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

### Explicit mode

```sh
secret-env --config /etc/secret-env/myapp.conf -- --verbose
```

Everything after the mandatory `--` is passed through

### Native name mode
 - Move the application to `/usr/libexec/<name>.real`
 - Install `/usr/bin/<name>` -> `/usr/bin/secret-end`

```sh
/usr/bin/myapp --verbose
```

Invoking the app performs the secret confiration, then executes the application
as if it were the entrypoint - all arguments are passed through.

## Notes
 - Named secrets overwrite named variables
 - Other environment variables are passed through
 - At most 128 secrets, 64 KiB each, and 64 KiB of UTF-8 configuration.
 - Symlinks are refused
 - Only absolute paths are supported
 - Config files must be owned by root or the invoking effective UID
 - No path searching or shell fallback occurs on paths.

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
