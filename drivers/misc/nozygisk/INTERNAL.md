# NoZygisk (Kernel-Assisted Zygisk) | ReZygisk based
## HEAVILY AI ASSISTED, expect issues.

NoZygisk moves Zygote lifecycle tracking, payload injection, companion/module FD handoff, and mount namespace unmounting into the kernel (`drivers/misc/nozygisk/`), removing the need for userspace `ptrace` injection or `init.rc` / `app_process` hijacking.

## Kconfig Options

- `CONFIG_KSU_NOZYGISK`: Enables the self-contained driver (`drivers/misc/nozygisk/`).
- `CONFIG_KSU_NOZYGISK_DEBUG`: Enables verbose `pr_info`/`pr_warn`/`pr_err` logging (`nozygisk:` prefix) in `dmesg`. Keep disabled (`n`) in release builds.

## Runtime Hooks Reference

NoZygisk hooks the kernel purely at runtime from `drivers/misc/nozygisk/runtime_hook.c` (no core kernel source edits or `include/linux/nozygisk.h` required):

### 1. Syscall Table Hooks (`sys_call_table` / `compat_sys_call_table`)
- **`__NR_prctl` (167 arm64 / 172 compat)** → `nozygisk_dispatch_prctl`:
  - Handles daemon/helper configuration, KSU allow/deny/umount-path syncing, module FD delivery, companion socket bridging, and child mount unmounting. Returns `-EINVAL` to unauthorized callers.
- **`__NR_setreuid` (145), `__NR_setuid` (146), `__NR_setresuid` (147)** → `nozygisk_on_setuid_uids`:
  - Safety net for `zygote_next` children transitioning to unprivileged app/isolated UIDs (`appid >= 10000`): if `nozygisk_needs_umount()` detects any exposed root mount in the child's namespace, calls `nozygisk_do_umount_mnt_ns()`.

### 2. ARM64 Branch-Link (`bl`) Callsite Hooks
- **`load_elf_binary` → `bl setup_new_exec`** → `nozygisk_on_exec`:
  - For `/system/bin/zygote_next` spawned by `init`, immediately unshares and unmounts root-managed mounts at boot so child processes inherit older boot-time mount IDs (`shared:1` preserved, zero root mount exposure).
  - For `/system/bin/app_process*` (and optionally `tango_translator`), registers the process as a Zygote injection candidate.
- **`comm_write` / `__arm64_sys_prctl` → `bl __set_task_comm`** → `nozygisk_on_set_comm`:
  - Matches Zygote process renames (`zygote64`, `zygote`, `main`) and attempts injection once runtime libraries are mapped.
- **`ksys_mmap_pgoff` → `bl vm_mmap_pgoff`** → `nozygisk_on_mmap`:
  - Watches tracked Zygote candidates mapping `libandroid_runtime.so` or `libdl.so` to schedule ptrace-free `task_work` injection (`nozygisk_schedule_injection`).
- **`do_exit` → `bl exit_signals`** → `nozygisk_on_task_exit`:
  - Cleans up candidate tracking, specialization state, and per-task injection contexts when a tracked process exits.

### 3. Isolated Mount Namespace Helpers (`drivers/misc/nozygisk/umount.c`)
- Resolves `namespace_sem`, `mount_lock`, `umount_tree`, and `namespace_unlock` via `kallsyms` (using `fs/mount.h` types directly):
  - Unmounts entries matching `"KSU"`, `/data/adb/*`, `mnt_root` `/adb/*`, or synced `extra_paths` using `umount_tree(mnt, 0)` (no `UMOUNT_PROPAGATE`) so unmounting inside an unshared `shared:*` namespace never propagates back to `init`.

## Notes for Kernel Porters

- `drivers/misc/nozygisk/umount.c` elevates via `nozygisk_get_priv_cred()`, which resolves KernelSU's `ksu_cred` (`u:r:ksu:s0`) via `kallsyms` (falling back to `nz_state.kern_cred`) so SELinux permits `ksys_unshare(CLONE_NEWNS)` and unmounting under enforcing mode.
- The NoZygisk userspace helper (`nozygisk-helper`) and `libzygisk.so` module package are required alongside a `CONFIG_KSU_NOZYGISK=y` kernel.
