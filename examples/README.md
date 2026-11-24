# Phoenix Runnable Examples

These examples are end-to-end shell scripts you can run locally.

## Prerequisites

- Either an installed Phoenix (`phoenix` and `phoenix-server` on `PATH`, see
  `scripts/install.sh`) or Go 1.25+ to build it
- `python3`
- A checkout of `github.com/phoenixsec-dev/phoenix`

Each script will:
- build `bin/phoenix` + `bin/phoenix-server` if missing, or without Go use the
  installed ones
- initialize an isolated temp data dir
- start a local Phoenix server on a random localhost port
- clean up on exit

## Examples

1. **Local quickstart (prefers `phoenix exec`)**
   ```bash
   ./examples/01-local-quickstart/run.sh
   ```

2. **Run a command with secrets in its environment (`phoenix exec`, `--redact-output`)**
   ```bash
   ./examples/02-exec/run.sh
   ```

3. **ACL strict parsing + enforcement**
   ```bash
   ./examples/03-acl-strictness/run.sh
   ```
