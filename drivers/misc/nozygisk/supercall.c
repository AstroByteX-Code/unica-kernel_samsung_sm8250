// SPDX-License-Identifier: GPL-2.0
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "nozygisk.h"

static bool is_root_caller(void)
{
	return uid_eq(current_uid(), GLOBAL_ROOT_UID) ||
	       uid_eq(current_euid(), GLOBAL_ROOT_UID);
}

static bool caller_is_64bit(void)
{
#ifdef CONFIG_COMPAT
	return !is_compat_task();
#else
	return true;
#endif
}

static long cmd_set_config(void __user *uarg)
{
	struct nozygisk_config cfg;

	if (!is_root_caller())
		return -EPERM;
	if (!uarg || copy_from_user(&cfg, uarg, sizeof(cfg)))
		return -EFAULT;

	cfg.companion64_path[NOZYGISK_MAX_PATH_LEN - 1] = '\0';
	cfg.companion32_path[NOZYGISK_MAX_PATH_LEN - 1] = '\0';

	if (cfg.flags & NOZYGISK_CFG_ENABLED) {
		const struct cred *saved = override_creds(nozygisk_get_priv_cred());
		struct file *marker = filp_open("/data/adb/ksu/noz", O_RDONLY, 0);
		int hook_ret;

		revert_creds(saved);
		if (IS_ERR(marker)) {
			nz_warn("marker /data/adb/ksu/noz missing (%ld); hooks stay inactive\n",
				PTR_ERR(marker));
			return PTR_ERR(marker);
		}
		filp_close(marker, NULL);

		hook_ret = nozygisk_runtime_hooks_activate();
		if (hook_ret)
			return hook_ret;
	}

	mutex_lock(&nz_state.lock);
	WRITE_ONCE(nz_state.config_flags, cfg.flags);
	if (cfg.companion64_path[0])
		strscpy(nz_state.companion64_path, cfg.companion64_path,
			sizeof(nz_state.companion64_path));
	if (cfg.companion32_path[0])
		strscpy(nz_state.companion32_path, cfg.companion32_path,
			sizeof(nz_state.companion32_path));
	mutex_unlock(&nz_state.lock);

	nz_info("config updated: flags=0x%x\n", cfg.flags);
	return 0;
}

static long cmd_register_lib(void __user *uarg)
{
	struct nozygisk_lib_reg reg;
	struct file *f = NULL;

	if (!is_root_caller())
		return -EPERM;
	if (!uarg || copy_from_user(&reg, uarg, sizeof(reg)))
		return -EFAULT;

	reg.lib_path[NOZYGISK_MAX_PATH_LEN - 1] = '\0';

	if (reg.lib_fd >= 0) {
		f = fget(reg.lib_fd);
		if (!f)
			return -EBADF;
	} else if (reg.lib_path[0]) {
		f = filp_open(reg.lib_path, O_RDONLY, 0);
		if (IS_ERR(f))
			return PTR_ERR(f);
	} else {
		return -EINVAL;
	}

	mutex_lock(&nz_state.lock);
	if (reg.is_64bit) {
		if (nz_state.lib64_file)
			fput(nz_state.lib64_file);
		nz_state.lib64_file = f;
		strscpy(nz_state.lib64_path, reg.lib_path, sizeof(nz_state.lib64_path));
	} else {
		if (nz_state.lib32_file)
			fput(nz_state.lib32_file);
		nz_state.lib32_file = f;
		strscpy(nz_state.lib32_path, reg.lib_path, sizeof(nz_state.lib32_path));
	}
	mutex_unlock(&nz_state.lock);

	nz_info("registered %s libzygisk (%s)\n", reg.is_64bit ? "64-bit" : "32-bit", reg.lib_path);
	return 0;
}

static long cmd_add_module(void __user *uarg)
{
	struct nozygisk_module_reg reg;
	struct nozygisk_module_entry *m;
	struct file *f64 = NULL, *f32 = NULL, *fdir = NULL;
	long err = 0;

	if (!is_root_caller())
		return -EPERM;
	if (!uarg || copy_from_user(&reg, uarg, sizeof(reg)))
		return -EFAULT;

	reg.name[NOZYGISK_MAX_NAME_LEN - 1] = '\0';
	reg.so64_path[NOZYGISK_MAX_PATH_LEN - 1] = '\0';
	reg.so32_path[NOZYGISK_MAX_PATH_LEN - 1] = '\0';
	reg.dir_path[NOZYGISK_MAX_PATH_LEN - 1] = '\0';

	if (!reg.name[0])
		return -EINVAL;

	if (reg.so64_fd >= 0) {
		f64 = fget(reg.so64_fd);
		if (!f64)
			return -EBADF;
	} else if ((reg.arch_flags & NOZYGISK_MOD_ARCH_64) && reg.so64_path[0]) {
		f64 = filp_open(reg.so64_path, O_RDONLY, 0);
		if (IS_ERR(f64)) {
			err = PTR_ERR(f64);
			f64 = NULL;
			goto out_err;
		}
	}

	if (reg.so32_fd >= 0) {
		f32 = fget(reg.so32_fd);
		if (!f32) {
			err = -EBADF;
			goto out_err;
		}
	} else if ((reg.arch_flags & NOZYGISK_MOD_ARCH_32) && reg.so32_path[0]) {
		f32 = filp_open(reg.so32_path, O_RDONLY, 0);
		if (IS_ERR(f32)) {
			err = PTR_ERR(f32);
			f32 = NULL;
			goto out_err;
		}
	}

	if (reg.dir_fd >= 0) {
		fdir = fget(reg.dir_fd);
		if (!fdir) {
			err = -EBADF;
			goto out_err;
		}
	} else if (reg.dir_path[0]) {
		fdir = filp_open(reg.dir_path, O_RDONLY | O_DIRECTORY, 0);
		if (IS_ERR(fdir)) {
			err = PTR_ERR(fdir);
			fdir = NULL;
			goto out_err;
		}
	}

	mutex_lock(&nz_state.lock);
	if (nz_state.modules_count >= NOZYGISK_MAX_MODULES) {
		mutex_unlock(&nz_state.lock);
		err = -ENOSPC;
		goto out_err;
	}

	m = &nz_state.modules[nz_state.modules_count];
	m->active = true;
	m->arch_flags = reg.arch_flags;
	strscpy(m->name, reg.name, sizeof(m->name));
	strscpy(m->so64_path, reg.so64_path, sizeof(m->so64_path));
	strscpy(m->so32_path, reg.so32_path, sizeof(m->so32_path));
	strscpy(m->dir_path, reg.dir_path, sizeof(m->dir_path));
	m->so64_file = f64;
	m->so32_file = f32;
	m->dir_file = fdir;
	nz_state.modules_count++;
	mutex_unlock(&nz_state.lock);

	nz_info("registered module[%u]: %s (arch=0x%x)\n",
		nz_state.modules_count - 1, reg.name, reg.arch_flags);
	return 0;

out_err:
	if (f64)
		fput(f64);
	if (f32)
		fput(f32);
	if (fdir)
		fput(fdir);
	return err;
}

static long cmd_set_ksu_state(void __user *uarg)
{
	struct nozygisk_ksu_state ksu;
	u32 *new_allow = NULL;
	u32 *new_deny = NULL;
	u32 *old_allow;
	u32 *old_deny;

	if (!is_root_caller())
		return -EPERM;
	if (!uarg || copy_from_user(&ksu, uarg, sizeof(ksu)))
		return -EFAULT;

	if (ksu.allow_count > NOZYGISK_MAX_UID_LIST || ksu.deny_count > NOZYGISK_MAX_UID_LIST)
		return -EINVAL;

	if (ksu.allow_count && ksu.allow_uids_ptr) {
		new_allow = kcalloc(ksu.allow_count, sizeof(u32), GFP_KERNEL);
		if (!new_allow)
			return -ENOMEM;
		if (copy_from_user(new_allow, (const void __user *)(uintptr_t)ksu.allow_uids_ptr,
				   ksu.allow_count * sizeof(u32))) {
			kfree(new_allow);
			return -EFAULT;
		}
	}

	if (ksu.deny_count && ksu.deny_uids_ptr) {
		new_deny = kcalloc(ksu.deny_count, sizeof(u32), GFP_KERNEL);
		if (!new_deny) {
			kfree(new_allow);
			return -ENOMEM;
		}
		if (copy_from_user(new_deny, (const void __user *)(uintptr_t)ksu.deny_uids_ptr,
				   ksu.deny_count * sizeof(u32))) {
			kfree(new_allow);
			kfree(new_deny);
			return -EFAULT;
		}
	}

	write_lock(&nz_state.ksu_lock);
	old_allow = nz_state.allow_uids;
	old_deny = nz_state.deny_uids;
	nz_state.manager_appid = ksu.manager_appid;
	nz_state.has_manager_appid = (ksu.manager_appid != (u32)-1);
	nz_state.allow_uids = new_allow;
	nz_state.allow_count = new_allow ? ksu.allow_count : 0;
	nz_state.deny_uids = new_deny;
	nz_state.deny_count = new_deny ? ksu.deny_count : 0;
	write_unlock(&nz_state.ksu_lock);

	kfree(old_allow);
	kfree(old_deny);
	return 0;
}

static long cmd_add_umount_path(void __user *uarg)
{
	struct nozygisk_umount_path entry;
	struct nozygisk_umount_entry *new_arr;
	u32 i;

	if (!is_root_caller())
		return -EPERM;
	if (!uarg || copy_from_user(&entry, uarg, sizeof(entry)))
		return -EFAULT;

	entry.path[NOZYGISK_MAX_PATH_LEN - 1] = '\0';
	if (!entry.path[0])
		return -EINVAL;

	mutex_lock(&nz_state.umount_lock);
	if (nz_state.umount_count >= NOZYGISK_MAX_UMOUNT_PATHS) {
		mutex_unlock(&nz_state.umount_lock);
		return -ENOSPC;
	}
	for (i = 0; i < nz_state.umount_count; i++) {
		if (strcmp(nz_state.umount_paths[i].path, entry.path) == 0) {
			mutex_unlock(&nz_state.umount_lock);
			return 0;
		}
	}
	new_arr = krealloc(nz_state.umount_paths,
			   (nz_state.umount_count + 1) * sizeof(*new_arr), GFP_KERNEL);
	if (!new_arr) {
		mutex_unlock(&nz_state.umount_lock);
		return -ENOMEM;
	}
	nz_state.umount_paths = new_arr;
	nz_state.umount_paths[nz_state.umount_count].flags = entry.flags;
	strscpy(nz_state.umount_paths[nz_state.umount_count].path, entry.path,
		NOZYGISK_MAX_PATH_LEN);
	nz_state.umount_count++;
	mutex_unlock(&nz_state.umount_lock);

	return 0;
}

static long cmd_get_info(void __user *uarg)
{
	struct nozygisk_info *info;
	u32 i;
	long ret = 0;

	if (!is_root_caller())
		return -EPERM;
	if (!uarg)
		return -EINVAL;

	info = kzalloc(sizeof(*info), GFP_KERNEL);
	if (!info)
		return -ENOMEM;

	mutex_lock(&nz_state.lock);
	info->uapi_version = NOZYGISK_UAPI_VERSION;
	info->config_flags = nz_state.config_flags;
	info->zygote64_injected = nz_state.zygote64_injected ? 1 : 0;
	info->zygote32_injected = nz_state.zygote32_injected ? 1 : 0;
	info->zygote64_pid = nz_state.zygote64_pid;
	info->zygote32_pid = nz_state.zygote32_pid;
	info->modules_count = nz_state.modules_count;
	for (i = 0; i < nz_state.modules_count && i < NOZYGISK_MAX_MODULES; i++) {
		strscpy(info->module_names[i], nz_state.modules[i].name,
			NOZYGISK_MAX_NAME_LEN);
		info->module_arch_flags[i] = nz_state.modules[i].active ?
			nz_state.modules[i].arch_flags : 0;
	}
	mutex_unlock(&nz_state.lock);

	if (copy_to_user(uarg, info, sizeof(*info)))
		ret = -EFAULT;

	kfree(info);
	return ret;
}

static long cmd_get_module_info(unsigned long idx, void __user *uarg)
{
	struct nozygisk_module_query q;
	bool is64 = caller_is_64bit();

	if (!uarg || idx >= NOZYGISK_MAX_MODULES)
		return -EINVAL;

	memset(&q, 0, sizeof(q));
	q.index = (u32)idx;
	q.is_64bit = is64 ? 1 : 0;

	mutex_lock(&nz_state.lock);
	if (idx < nz_state.modules_count) {
		struct nozygisk_module_entry *m = &nz_state.modules[idx];
		bool arch_ok = is64 ? (m->so64_file != NULL) : (m->so32_file != NULL);

		q.active = (m->active && arch_ok) ? 1 : 0;
		strscpy(q.name, m->name, sizeof(q.name));
	}
	mutex_unlock(&nz_state.lock);

	if (copy_to_user(uarg, &q, sizeof(q)))
		return -EFAULT;
	return 0;
}

static long install_pinned_file_fd(struct file *pinned, int open_flags)
{
	struct file *dup;
	int fd;

	if (!pinned)
		return -ENOENT;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		return fd;

	dup = dentry_open(&pinned->f_path, open_flags, nz_state.kern_cred);
	if (IS_ERR(dup)) {
		put_unused_fd(fd);
		return PTR_ERR(dup);
	}

	fd_install(fd, dup);
	return fd;
}

static long cmd_get_module_fd(unsigned long idx)
{
	struct file *pinned = NULL;
	bool is64 = caller_is_64bit();
	long ret;

	if (idx >= NOZYGISK_MAX_MODULES)
		return -EINVAL;

	mutex_lock(&nz_state.lock);
	if (idx < nz_state.modules_count && nz_state.modules[idx].active) {
		pinned = is64 ? nz_state.modules[idx].so64_file
			      : nz_state.modules[idx].so32_file;
		if (pinned)
			get_file(pinned);
	}
	mutex_unlock(&nz_state.lock);

	if (!pinned)
		return -ENOENT;

	ret = install_pinned_file_fd(pinned, O_RDONLY);
	fput(pinned);
	return ret;
}

static long cmd_get_module_dir(unsigned long idx)
{
	struct file *pinned = NULL;
	long ret;

	if (idx >= NOZYGISK_MAX_MODULES)
		return -EINVAL;

	mutex_lock(&nz_state.lock);
	if (idx < nz_state.modules_count && nz_state.modules[idx].active) {
		pinned = nz_state.modules[idx].dir_file;
		if (pinned)
			get_file(pinned);
	}
	mutex_unlock(&nz_state.lock);

	if (!pinned)
		return -ENOENT;

	ret = install_pinned_file_fd(pinned, O_RDONLY | O_DIRECTORY);
	fput(pinned);
	return ret;
}

long nozygisk_dispatch_prctl(unsigned long cmd, unsigned long arg3,
			     unsigned long arg4, unsigned long arg5)
{
	bool root = is_root_caller();

	if (cmd == NOZYGISK_CMD_INJECT_DONE)
		return nozygisk_handle_inject_done(arg3, arg4);

	if (cmd == NOZYGISK_CMD_GET_MODULE_DIR ||
	    cmd == NOZYGISK_CMD_CONNECT_COMPANION ||
	    cmd == NOZYGISK_CMD_END_SPECIALIZE) {
		if (!root && !nozygisk_is_specializing(current->tgid))
			return -EINVAL;
	} else if (!root) {
		return -EINVAL;
	}

	switch (cmd) {
	case NOZYGISK_CMD_PING:
		if (arg3) {
			__u32 ver = NOZYGISK_UAPI_VERSION;
			if (copy_to_user((void __user *)arg3, &ver, sizeof(ver)))
				return -EFAULT;
		}
		return 0;

	case NOZYGISK_CMD_SET_CONFIG:
		return cmd_set_config((void __user *)arg3);

	case NOZYGISK_CMD_REGISTER_LIB:
		return cmd_register_lib((void __user *)arg3);

	case NOZYGISK_CMD_CLEAR_MODULES:
		mutex_lock(&nz_state.lock);
		nozygisk_clear_modules_locked();
		mutex_unlock(&nz_state.lock);
		return 0;

	case NOZYGISK_CMD_ADD_MODULE:
		return cmd_add_module((void __user *)arg3);

	case NOZYGISK_CMD_SET_KSU_STATE:
		return cmd_set_ksu_state((void __user *)arg3);

	case NOZYGISK_CMD_CLEAR_UMOUNT_PATHS:
		nozygisk_clear_umount_paths();
		return 0;

	case NOZYGISK_CMD_ADD_UMOUNT_PATH:
		return cmd_add_umount_path((void __user *)arg3);

	case NOZYGISK_CMD_GET_INFO:
		return cmd_get_info((void __user *)arg3);

	case NOZYGISK_CMD_CLAIM_COMPANION: {
		struct nozygisk_companion_claim claim;
		long ret;

		if (!arg4)
			return -EINVAL;
		memset(&claim, 0, sizeof(claim));
		ret = nozygisk_claim_companion((u64)arg3, &claim);
		if (ret)
			return ret;
		if (copy_to_user((void __user *)arg4, &claim, sizeof(claim)))
			return -EFAULT;
		return 0;
	}

	case NOZYGISK_CMD_WAIT_COMPANION: {
		int sock_fd = -1;
		long ret;

		if (!arg5)
			return -EINVAL;
		ret = nozygisk_wait_companion((u32)arg3, arg4 != 0, &sock_fd);
		if (ret)
			return ret;
		if (put_user((__s32)sock_fd, (__s32 __user *)arg5)) {
			ksys_close(sock_fd);
			return -EFAULT;
		}
		return 0;
	}

	case NOZYGISK_CMD_ZYGOTE_INJECTED: {
		bool is64 = caller_is_64bit();

		mutex_lock(&nz_state.lock);
		if (is64) {
			nz_state.zygote64_injected = true;
			nz_state.zygote64_pid = current->tgid;
		} else {
			nz_state.zygote32_injected = true;
			nz_state.zygote32_pid = current->tgid;
		}
		mutex_unlock(&nz_state.lock);
		nz_info("zygote%s injected confirmed (pid=%d)\n",
			is64 ? "64" : "32", current->tgid);
		return 0;
	}

	case NOZYGISK_CMD_GET_PROCESS_FLAGS: {
		__u32 flags = nozygisk_get_process_flags((uid_t)arg3);

		if (!arg4)
			return -EINVAL;
		if ((flags & NOZYGISK_FLAG_PROCESS_ON_DENYLIST) == 0)
			nozygisk_mark_specializing(current->tgid);
		if (put_user(flags, (__u32 __user *)arg4))
			return -EFAULT;
		return 0;
	}

	case NOZYGISK_CMD_GET_MODULES_COUNT: {
		__u32 count;

		if (!arg3)
			return -EINVAL;
		mutex_lock(&nz_state.lock);
		count = nz_state.modules_count;
		mutex_unlock(&nz_state.lock);
		if (put_user(count, (__u32 __user *)arg3))
			return -EFAULT;
		return 0;
	}

	case NOZYGISK_CMD_GET_MODULE_INFO:
		return cmd_get_module_info(arg3, (void __user *)arg4);

	case NOZYGISK_CMD_GET_MODULE_FD:
		return cmd_get_module_fd(arg3);

	case NOZYGISK_CMD_GET_MODULE_DIR:
		return cmd_get_module_dir(arg3);

	case NOZYGISK_CMD_REMOVE_MODULE: {
		bool is64 = caller_is_64bit();

		if (arg3 >= NOZYGISK_MAX_MODULES)
			return -EINVAL;
		mutex_lock(&nz_state.lock);
		if (arg3 < nz_state.modules_count) {
			if (is64)
				nz_state.modules[arg3].arch_flags &= ~NOZYGISK_MOD_ARCH_64;
			else
				nz_state.modules[arg3].arch_flags &= ~NOZYGISK_MOD_ARCH_32;
			if (nz_state.modules[arg3].arch_flags == 0)
				nz_state.modules[arg3].active = false;
		}
		mutex_unlock(&nz_state.lock);
		return 0;
	}

	case NOZYGISK_CMD_UMOUNT_MNT_NS:
		return nozygisk_do_umount_mnt_ns();

	case NOZYGISK_CMD_CONNECT_COMPANION:
		return nozygisk_connect_companion((u32)arg3, caller_is_64bit(), (int)arg4);

	case NOZYGISK_CMD_ZYGOTE_RESTART:
		nozygisk_reset_companions(caller_is_64bit());
		return 0;

	case NOZYGISK_CMD_END_SPECIALIZE:
		nozygisk_unmark_specializing(current->tgid);
		return 0;

	default:
		return -EINVAL;
	}
}
