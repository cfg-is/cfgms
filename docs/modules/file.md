# File Module

## Overview

The file module manages files, directories, and symlinks on managed endpoints. The resource type is selected with the `type:` field (`file` (default), `directory`, `symlink`). It enforces path-traversal protection via a required `allowed_base_path` field.

## Implementation References

- Schema: [`features/modules/stdlib/file/module.yaml`](../../features/modules/stdlib/file/module.yaml)
- Implementation: [`features/modules/stdlib/file/implementation.go`](../../features/modules/stdlib/file/implementation.go)

## Platform Support

| Platform | `type: file` | `type: directory` | `type: symlink` | Unix permissions | Windows ACL |
|----------|-------------|-------------------|-----------------|------------------|-------------|
| Linux    | ✓ | ✓ | stub | ✓ (mode bits) | — |
| macOS    | ✓ | ✓ | stub | ✓ (mode bits) | — |
| Windows  | ✓ | ✓ | stub | — (use `windows_acl`) | ✓ (NTFS DACL) |

`type: symlink` returns `ErrNotImplemented` on all platforms and is reserved for a future release.

## Configuration

| Field | Type | Applies to | Required | Description |
|-------|------|-----------|----------|-------------|
| `type` | string | all | No | `"file"` (default), `"directory"`, or `"symlink"` |
| `state` | string | all | No | `"present"` (default) or `"absent"` |
| `allowed_base_path` | string | all | **Yes** | Absolute path constraining all filesystem operations |
| `content` | string | file | No | File content (when `state: present`) |
| `permissions` | int | file, directory | No | Unix permission bits (e.g. `0644`); see [Permission values](#permission-values). **Not supported on Windows** — mutually exclusive with `windows_acl`. |
| `mode` | string or int | file, directory | No | Alias of `permissions` that also accepts an octal string (e.g. `"0644"` or `"644"`). |
| `owner` | string | file, directory | No | Owner username |
| `group` | string | file, directory | No | Group name |
| `windows_acl` | object | file, directory | No | Windows NTFS ACL. **Windows only** — mutually exclusive with `permissions`. |
| `path` | string | directory | No | Path to create when `type: directory` |
| `recursive` | bool | directory | No | Create missing parent directories (default: false) |

### Permission values

`permissions` and `mode` declare the same thing. These forms are accepted:

| Form | Example | Meaning |
|------|---------|---------|
| `permissions` or `mode` as a number with a leading zero | `permissions: 0640` | octal |
| `mode` as a string of octal digits, with or without a leading zero | `mode: "0640"`, `mode: "640"` | octal |
| `permissions` or `mode` as a number without a leading zero | `416` | **decimal**: 416 is `0640` |

The largest value is `0777`; the setuid, setgid and sticky bits are not accepted. A value of `0` has the same effect as not declaring a mode: no mode is enforced.

Always write the leading zero on a number. Without it, `750` is decimal 750, which is above `0777` (decimal 511), so it is refused. `400` is decimal 400, which is in range, so it is accepted and sets mode `0620`, not `0400`. A number is judged after the config is parsed, so the module does not see how it was written. A `mode` string is judged as written, which makes `mode: "0640"` the safest form: a digit in it that is not octal, for example `"0648"`, is always refused.

Every other value is refused, for example `mode: "rwxr-x"`, `mode: "0999"`, `mode: "0o640"`, `mode: ""` or `permissions: "0640"` (a string). Declaring both `permissions` and `mode` is refused when their values differ. The resource then fails with an error that names the field, in apply and in monitor mode, and nothing on the host is written.

## `type: file` (default)

When `type` is absent or `"file"`, the module manages file content, permissions, and ownership. The resource ID passed by the framework is the file path.

On Linux and macOS, when `permissions` (or the `mode` alias) is set, the file has exactly that mode after apply, for new and existing files, whatever the steward's umask. On Windows `permissions` is rejected (see the field table).

On Linux and macOS a file that has more than one hard link is always refused, whether or not `permissions` is set: the apply reports the error `file has more than one hard link`, and the file keeps its content and mode under every one of its names.

On Linux and macOS, when `permissions` is not set, a new file is created with mode `0644` reduced by the process umask, and the mode of an existing file is left as it is. The module reads the steward's umask and expects a file it creates to have mode `0644` with the umask bits cleared; the steward's debug log states the umask and that expected mode. When the module creates a file whose mode is different (for example because the directory has a default ACL), that apply reports an error naming the umask, the expected mode and the actual mode. The file stays in place with its content and ownership; declaring `permissions` enforces a mode.

### Example: deploy a configuration file

```yaml
modules:
  app_config:
    type: file
    config:
      allowed_base_path: /etc/myapp
      path: /etc/myapp/settings.yaml
      state: present
      content: |
        log_level: info
        listen_addr: 0.0.0.0:8080
      permissions: 0640
      owner: myapp
      group: myapp
```

When `state: absent`, the module manages only that the file does not exist: a declared `content`, `permissions`, `mode`, `owner` or `group` has no effect on the result. A `permissions` or `mode` value the module cannot use is still refused, and the file is then not removed.

### Example: remove a legacy file

```yaml
modules:
  remove_legacy_conf:
    type: file
    config:
      allowed_base_path: /etc/myapp
      path: /etc/myapp/legacy.conf
      state: absent
```

## `type: directory`

When `type: directory`, the module manages directory existence, permissions, and ownership. The `path` field (or the resource ID) identifies the target directory. When `recursive: true`, missing parent directories are created with the same mode, reduced by the steward's umask; the mode of a parent that already exists is left as it is.

On Linux and macOS, when `permissions` (or the `mode` alias) is set, the directory has exactly those permission bits after apply, whether it is new or already existed. When no mode is declared, an existing directory keeps its mode, also when the apply changes its owner or group, and a new directory is created with exactly `0755`, whatever the steward's umask. `recursive` makes no difference to this. A directory that already exists is accepted with the mode it has, so declare a mode when access to the directory must be limited.

### Example: create a directory with permissions

```yaml
modules:
  app_data_dir:
    type: file
    config:
      type: directory
      allowed_base_path: /var/myapp
      path: /var/myapp/data
      state: present
      permissions: 0750
      owner: myapp
      group: myapp
```

### Example: create a directory hierarchy

```yaml
modules:
  log_dir:
    type: file
    config:
      type: directory
      allowed_base_path: /var/log/myapp
      path: /var/log/myapp/archive/2026
      state: present
      recursive: true
      permissions: 0755
```

## `allowed_base_path`

`allowed_base_path` is a required security field. Every OS call (read, write, remove, chown, mkdir) is validated against this path to prevent path-traversal attacks. The value must be an absolute path set by the operator in YAML — there is no default.

If the field is absent or not an absolute path, the module returns `ErrAllowedBasePathRequired` and performs no filesystem operations.

`allowed_base_path` uses `filepath.Clean` + `filepath.Abs` internally. A symlink or Windows reparse point that resolves outside the base path, a dangling link, and a link at the final path component are all refused. Writes open the final component without following links (`O_NOFOLLOW` on Unix; an `Lstat` check on Windows), and post-write ownership, mode and ACL changes refuse a link leaf.

### Initialization via `Configure()`

`fileModule` implements the `modules.Configurable` interface. The execution engine calls `Configure(desiredState)` before the `Get→Compare→Set→Verify` cycle. `Configure()` extracts `allowed_base_path` and stores it in `configuredBasePath`, allowing `Get()` to validate resource paths before any `Set()` has run.

## Windows ACL

The `windows_acl` field declares NTFS access control on Windows endpoints. It is mutually exclusive with `permissions` and applies to both `type: file` and `type: directory`.

### Schema

```yaml
windows_acl:
  owner: "DOMAIN\\User"
  entries:
    - principal: "DOMAIN\\User"
      access: "FullControl"   # FullControl | ReadAndExecute | Modify | Write | Read
```

### Example: restrict a config file to Administrators (Windows)

```yaml
modules:
  app_config_windows:
    type: file
    config:
      allowed_base_path: C:\ProgramData\MyApp
      path: C:\ProgramData\MyApp\settings.json
      state: present
      content: |
        {"log_level": "info"}
      windows_acl:
        owner: "BUILTIN\\Administrators"
        entries:
          - principal: "BUILTIN\\Administrators"
            access: FullControl
          - principal: "NT AUTHORITY\\SYSTEM"
            access: FullControl
```

## `module: "directory"` alias

In a steward config, `module: "directory"` is an alias for the file module. The alias does **not** imply `type: directory`: an empty `type` resolves to `file`, so a `directory` resource without `type: directory` describes a regular file. Always set `type: directory` explicitly, together with `allowed_base_path`:

```yaml
resources:
  - name: app-data-dir
    module: directory
    config:
      type: directory
      allowed_base_path: /var/myapp
      path: /var/myapp/data
      permissions: 0750
```

## Migration from standalone `directory` module

The `directory` module has been merged into the `file` module. Existing configs using `type: directory` in the framework continue to work — the factory maps the `"directory"` module name to the file module. To update configs explicitly:

Before:
```yaml
modules:
  data_dir:
    type: directory
    config:
      path: /var/myapp/data
      permissions: 0750
```

After:
```yaml
modules:
  data_dir:
    type: file
    config:
      type: directory
      allowed_base_path: /var/myapp
      path: /var/myapp/data
      state: present
      permissions: 0750
```
