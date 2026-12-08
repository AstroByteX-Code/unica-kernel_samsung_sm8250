// SPDX-License-Identifier: GPL-2.0
#include <linux/cred.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kallsyms.h>
#include <linux/kmod.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "nozygisk.h"

struct nozygisk_state nz_state;

typedef bool (*ksu_uid_fn_t)(uid_t uid);
static ksu_uid_fn_t ksu_granted_root_fn;
static ksu_uid_fn_t ksu_should_umount_fn;
static uid_t *ksu_mgr_appid_ptr;
static struct cred **ksu_cred_ptr;
static bool ksu_syms_resolved;

static void resolve_ksu_syms_once(void)
{
	if (READ_ONCE(ksu_syms_resolved))
		return;

#ifdef CONFIG_KALLSYMS
	ksu_granted_root_fn = (ksu_uid_fn_t)kallsyms_lookup_name("ksu_is_uid_granted_root");
	ksu_should_umount_fn = (ksu_uid_fn_t)kallsyms_lookup_name("ksu_uid_should_umount");
	ksu_mgr_appid_ptr = (uid_t *)kallsyms_lookup_name("ksu_manager_appid");
	ksu_cred_ptr = (struct cred **)kallsyms_lookup_name("ksu_cred");
#endif
	smp_wmb();
	WRITE_ONCE(ksu_syms_resolved, true);
}

const struct cred *nozygisk_get_priv_cred(void)
{
	const struct cred *cred = NULL;

	resolve_ksu_syms_once();
	if (ksu_cred_ptr)
		cred = READ_ONCE(*ksu_cred_ptr);

	return cred ? cred : nz_state.kern_cred;
}

static bool uid_in_sorted_or_array(uid_t uid, const u32 *arr, u32 count)
{
	u32 i;

	if (!arr || !count)
		return false;

	for (i = 0; i < count; i++) {
		if (arr[i] == (u32)uid)
			return true;
	}
	return false;
}

bool nozygisk_is_enabled(void)
{
	return (READ_ONCE(nz_state.config_flags) & NOZYGISK_CFG_ENABLED) != 0;
}

static u32 resolve_uid_flags(uid_t uid)
{
	u32 flags = 0;
	u32 appid = (u32)uid % 100000U;
	bool is_manager = false;
	bool granted_root = false;
	bool should_umount = false;

	resolve_ksu_syms_once();

	read_lock(&nz_state.ksu_lock);
	if (nz_state.has_manager_appid && appid == nz_state.manager_appid)
		is_manager = true;
	else if (ksu_mgr_appid_ptr && READ_ONCE(*ksu_mgr_appid_ptr) != (uid_t)-1 &&
		 appid == (u32)READ_ONCE(*ksu_mgr_appid_ptr))
		is_manager = true;
	read_unlock(&nz_state.ksu_lock);

	if (!is_manager) {
		if (ksu_granted_root_fn) {
			granted_root = ksu_granted_root_fn(uid);
		} else {
			read_lock(&nz_state.ksu_lock);
			granted_root = uid_in_sorted_or_array(uid, nz_state.allow_uids,
							      nz_state.allow_count);
			read_unlock(&nz_state.ksu_lock);
		}

		if (ksu_should_umount_fn) {
			should_umount = ksu_should_umount_fn(uid);
		} else {
			read_lock(&nz_state.ksu_lock);
			should_umount = uid_in_sorted_or_array(uid, nz_state.deny_uids,
							       nz_state.deny_count);
			read_unlock(&nz_state.ksu_lock);
		}
	}

	if (is_manager) {
		flags |= NOZYGISK_FLAG_PROCESS_IS_MANAGER;
	} else {
		if (granted_root)
			flags |= NOZYGISK_FLAG_PROCESS_GRANTED_ROOT;
		if (should_umount)
			flags |= NOZYGISK_FLAG_PROCESS_ON_DENYLIST;
	}

	return flags;
}

u32 nozygisk_get_process_flags(uid_t uid)
{
	u32 flags = NOZYGISK_FLAG_PROCESS_ROOT_IS_KSU;

	mutex_lock(&nz_state.lock);
	if (!nz_state.first_app_started) {
		flags |= NOZYGISK_FLAG_PROCESS_IS_FIRST_STARTED;
		nz_state.first_app_started = true;
	}
	mutex_unlock(&nz_state.lock);

	return flags | resolve_uid_flags(uid);
}

bool nozygisk_should_umount_uid(uid_t uid)
{
	u32 appid = (u32)uid % 100000U;
	u32 flags;

	/* Isolated processes always run unprivileged and must never see root mounts. */
	if (appid >= 90000U && appid <= 99999U)
		return true;

	flags = resolve_uid_flags(uid);
	if (flags & (NOZYGISK_FLAG_PROCESS_IS_MANAGER |
		     NOZYGISK_FLAG_PROCESS_GRANTED_ROOT))
		return false;

	return true;
}

void nozygisk_clear_modules_locked(void)
{
	u32 i;

	for (i = 0; i < NOZYGISK_MAX_MODULES; i++) {
		struct nozygisk_module_entry *m = &nz_state.modules[i];

		if (m->so64_file) {
			fput(m->so64_file);
			m->so64_file = NULL;
		}
		if (m->so32_file) {
			fput(m->so32_file);
			m->so32_file = NULL;
		}
		if (m->dir_file) {
			fput(m->dir_file);
			m->dir_file = NULL;
		}
		m->active = false;
		m->arch_flags = 0;
		memset(m->name, 0, sizeof(m->name));
		memset(m->so64_path, 0, sizeof(m->so64_path));
		memset(m->so32_path, 0, sizeof(m->so32_path));
		memset(m->dir_path, 0, sizeof(m->dir_path));
	}
	nz_state.modules_count = 0;
}

void nozygisk_clear_umount_paths(void)
{
	mutex_lock(&nz_state.umount_lock);
	kfree(nz_state.umount_paths);
	nz_state.umount_paths = NULL;
	nz_state.umount_count = 0;
	mutex_unlock(&nz_state.umount_lock);
}

static void drain_companion_slot_locked(struct nozygisk_companion_slot *slot)
{
	struct nozygisk_companion_sock_item *item, *tmp;

	slot->active = false;
	slot->generation++;
	list_for_each_entry_safe(item, tmp, &slot->pending_socks, list) {
		list_del(&item->list);
		if (item->sock_file)
			fput(item->sock_file);
		kfree(item);
	}
	wake_up_interruptible_all(&slot->wq);
}

void nozygisk_reset_companions(bool is_64bit)
{
	u32 i;
	struct nozygisk_companion_req *req, *tmp;
	struct nozygisk_companion_slot *slots = is_64bit ? nz_state.slots64 : nz_state.slots32;

	mutex_lock(&nz_state.companion_lock);
	for (i = 0; i < NOZYGISK_MAX_MODULES; i++)
		drain_companion_slot_locked(&slots[i]);

	list_for_each_entry_safe(req, tmp, &nz_state.companion_reqs, list) {
		if ((bool)req->is_64bit != is_64bit)
			continue;
		if (!req->claimed) {
			list_del(&req->list);
			if (req->sock_file)
				fput(req->sock_file);
			if (req->lib_file)
				fput(req->lib_file);
			req->sock_file = NULL;
			req->lib_file = NULL;
		}
	}
	mutex_unlock(&nz_state.companion_lock);
}

static void nozygisk_spawn_companion_work(struct work_struct *work)
{
	struct nozygisk_companion_req *req =
		container_of(work, struct nozygisk_companion_req, spawn_work);
	char helper_path[NOZYGISK_MAX_PATH_LEN];
	char req_id_str[32];
	char *argv[4];
	static char *envp[] = {
		"HOME=/",
		"PATH=/sbin:/system/bin:/system/xbin:/vendor/bin",
		NULL
	};
	struct nozygisk_companion_slot *slot;
	int ret;

	mutex_lock(&nz_state.lock);
	strscpy(helper_path,
		req->is_64bit ? nz_state.companion64_path : nz_state.companion32_path,
		sizeof(helper_path));
	mutex_unlock(&nz_state.lock);

	if (!helper_path[0]) {
		nz_err("companion%s path not configured\n", req->is_64bit ? "64" : "32");
		goto cleanup;
	}

	snprintf(req_id_str, sizeof(req_id_str), "%llu", (unsigned long long)req->req_id);
	argv[0] = helper_path;
	argv[1] = "companion";
	argv[2] = req_id_str;
	argv[3] = NULL;

	ret = call_usermodehelper(helper_path, argv, envp, UMH_WAIT_PROC);
	if (ret != 0)
		nz_warn("companion %s exited/failed: %d\n", req->name, ret);

cleanup:
	mutex_lock(&nz_state.companion_lock);
	slot = req->is_64bit ? &nz_state.slots64[req->module_index]
			     : &nz_state.slots32[req->module_index];
	drain_companion_slot_locked(slot);
	if (!list_empty(&req->list))
		list_del(&req->list);
	if (req->sock_file)
		fput(req->sock_file);
	if (req->lib_file)
		fput(req->lib_file);
	mutex_unlock(&nz_state.companion_lock);

	kfree(req);
}

int nozygisk_connect_companion(u32 module_index, bool is_64bit, int sock_fd)
{
	struct file *sock_file;
	struct file *lib_file = NULL;
	char mod_name[NOZYGISK_MAX_NAME_LEN];
	struct nozygisk_companion_slot *slot;
	struct nozygisk_companion_req *req;

	if (module_index >= NOZYGISK_MAX_MODULES)
		return -EINVAL;

	mutex_lock(&nz_state.lock);
	if (module_index >= nz_state.modules_count || !nz_state.modules[module_index].active) {
		mutex_unlock(&nz_state.lock);
		return -ENOENT;
	}
	lib_file = is_64bit ? nz_state.modules[module_index].so64_file
			    : nz_state.modules[module_index].so32_file;
	if (!lib_file) {
		mutex_unlock(&nz_state.lock);
		return -ENOENT;
	}
	get_file(lib_file);
	strscpy(mod_name, nz_state.modules[module_index].name, sizeof(mod_name));
	mutex_unlock(&nz_state.lock);

	sock_file = fget(sock_fd);
	if (!sock_file) {
		fput(lib_file);
		return -EBADF;
	}

	mutex_lock(&nz_state.companion_lock);
	slot = is_64bit ? &nz_state.slots64[module_index]
			: &nz_state.slots32[module_index];

	if (slot->active) {
		struct nozygisk_companion_sock_item *item;

		item = kzalloc(sizeof(*item), GFP_KERNEL);
		if (!item) {
			mutex_unlock(&nz_state.companion_lock);
			fput(sock_file);
			fput(lib_file);
			return -ENOMEM;
		}
		item->sock_file = sock_file;
		list_add_tail(&item->list, &slot->pending_socks);
		wake_up_interruptible(&slot->wq);
		mutex_unlock(&nz_state.companion_lock);
		fput(lib_file);
		return 0;
	}

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	if (!req) {
		mutex_unlock(&nz_state.companion_lock);
		fput(sock_file);
		fput(lib_file);
		return -ENOMEM;
	}

	req->req_id = ++nz_state.next_req_id;
	req->module_index = module_index;
	req->is_64bit = is_64bit ? 1 : 0;
	req->sock_file = sock_file;
	req->lib_file = lib_file;
	strscpy(req->name, mod_name, sizeof(req->name));
	req->claimed = false;
	INIT_WORK(&req->spawn_work, nozygisk_spawn_companion_work);

	slot->active = true;
	list_add_tail(&req->list, &nz_state.companion_reqs);
	mutex_unlock(&nz_state.companion_lock);

	schedule_work(&req->spawn_work);
	return 0;
}

int nozygisk_claim_companion(u64 req_id, struct nozygisk_companion_claim *out)
{
	struct nozygisk_companion_req *req, *found = NULL;
	struct file *lib_dup = NULL;
	int lib_fd = -1, sock_fd = -1;
	int err = -ENOENT;

	mutex_lock(&nz_state.companion_lock);
	list_for_each_entry(req, &nz_state.companion_reqs, list) {
		if (req->req_id == req_id && !req->claimed) {
			found = req;
			req->claimed = true;
			break;
		}
	}
	if (!found || !found->sock_file || !found->lib_file) {
		mutex_unlock(&nz_state.companion_lock);
		return -ENOENT;
	}

	lib_fd = get_unused_fd_flags(O_CLOEXEC);
	if (lib_fd < 0) {
		err = lib_fd;
		goto err_unlock;
	}
	sock_fd = get_unused_fd_flags(O_CLOEXEC);
	if (sock_fd < 0) {
		err = sock_fd;
		goto err_put_lib_fd;
	}

	lib_dup = dentry_open(&found->lib_file->f_path, O_RDONLY, nz_state.kern_cred);
	if (IS_ERR(lib_dup)) {
		err = PTR_ERR(lib_dup);
		goto err_put_sock_fd;
	}

	out->req_id = found->req_id;
	out->module_index = found->module_index;
	out->is_64bit = found->is_64bit;
	out->lib_fd = lib_fd;
	out->sock_fd = sock_fd;
	strscpy(out->name, found->name, sizeof(out->name));

	fd_install(lib_fd, lib_dup);
	fd_install(sock_fd, found->sock_file);
	found->sock_file = NULL; /* transferred to userspace helper */

	mutex_unlock(&nz_state.companion_lock);
	return 0;

err_put_sock_fd:
	put_unused_fd(sock_fd);
err_put_lib_fd:
	put_unused_fd(lib_fd);
err_unlock:
	found->claimed = false;
	mutex_unlock(&nz_state.companion_lock);
	return err;
}

int nozygisk_wait_companion(u32 module_index, bool is_64bit, int *out_sock_fd)
{
	struct nozygisk_companion_slot *slot;
	struct nozygisk_companion_sock_item *item;
	u64 gen;
	int fd;
	int ret;

	if (module_index >= NOZYGISK_MAX_MODULES)
		return -EINVAL;

	slot = is_64bit ? &nz_state.slots64[module_index]
			: &nz_state.slots32[module_index];

	mutex_lock(&nz_state.companion_lock);
	gen = slot->generation;

	for (;;) {
		if (!slot->active || slot->generation != gen) {
			mutex_unlock(&nz_state.companion_lock);
			return -ESHUTDOWN;
		}

		if (!list_empty(&slot->pending_socks)) {
			item = list_first_entry(&slot->pending_socks,
						struct nozygisk_companion_sock_item, list);
			list_del(&item->list);
			mutex_unlock(&nz_state.companion_lock);

			fd = get_unused_fd_flags(O_CLOEXEC);
			if (fd < 0) {
				fput(item->sock_file);
				kfree(item);
				return fd;
			}

			fd_install(fd, item->sock_file);
			kfree(item);
			*out_sock_fd = fd;
			return 0;
		}

		mutex_unlock(&nz_state.companion_lock);
		ret = wait_event_interruptible(slot->wq,
					       !list_empty(&slot->pending_socks) ||
					       !slot->active ||
					       READ_ONCE(slot->generation) != gen);
		if (ret)
			return ret;
		mutex_lock(&nz_state.companion_lock);
	}
}

#define NOZYGISK_MAX_SPECIALIZING 64
static pid_t nz_specializing_pids[NOZYGISK_MAX_SPECIALIZING];
static DEFINE_SPINLOCK(nz_specializing_lock);
static atomic_t nz_specializing_count = ATOMIC_INIT(0);

void nozygisk_mark_specializing(pid_t tgid)
{
	int i, free_idx = -1;

	if (tgid <= 0)
		return;

	spin_lock(&nz_specializing_lock);
	for (i = 0; i < NOZYGISK_MAX_SPECIALIZING; i++) {
		if (nz_specializing_pids[i] == tgid) {
			spin_unlock(&nz_specializing_lock);
			return;
		}
		if (free_idx < 0 && nz_specializing_pids[i] == 0)
			free_idx = i;
	}
	if (free_idx >= 0) {
		nz_specializing_pids[free_idx] = tgid;
		atomic_inc(&nz_specializing_count);
	}
	spin_unlock(&nz_specializing_lock);
}

void nozygisk_unmark_specializing(pid_t tgid)
{
	int i;

	if (likely(!atomic_read(&nz_specializing_count)) || tgid <= 0)
		return;

	spin_lock(&nz_specializing_lock);
	for (i = 0; i < NOZYGISK_MAX_SPECIALIZING; i++) {
		if (nz_specializing_pids[i] == tgid) {
			nz_specializing_pids[i] = 0;
			atomic_dec(&nz_specializing_count);
			break;
		}
	}
	spin_unlock(&nz_specializing_lock);
}

bool nozygisk_is_specializing(pid_t tgid)
{
	int i;
	bool found = false;

	if (likely(!atomic_read(&nz_specializing_count)) || tgid <= 0)
		return false;

	spin_lock(&nz_specializing_lock);
	for (i = 0; i < NOZYGISK_MAX_SPECIALIZING; i++) {
		if (nz_specializing_pids[i] == tgid) {
			found = true;
			break;
		}
	}
	spin_unlock(&nz_specializing_lock);
	return found;
}

int __init nozygisk_core_init(void)
{
	u32 i;

	mutex_init(&nz_state.lock);
	rwlock_init(&nz_state.ksu_lock);
	mutex_init(&nz_state.umount_lock);
	mutex_init(&nz_state.companion_lock);
	INIT_LIST_HEAD(&nz_state.companion_reqs);

	for (i = 0; i < NOZYGISK_MAX_MODULES; i++) {
		init_waitqueue_head(&nz_state.slots64[i].wq);
		INIT_LIST_HEAD(&nz_state.slots64[i].pending_socks);
		init_waitqueue_head(&nz_state.slots32[i].wq);
		INIT_LIST_HEAD(&nz_state.slots32[i].pending_socks);
	}

	nz_state.kern_cred = prepare_creds();
	if (!nz_state.kern_cred) {
		nz_err("failed to prepare kernel credentials\n");
		return -ENOMEM;
	}

	nz_state.config_flags = 0;
	nz_state.manager_appid = (u32)-1;
	nz_state.initialized = true;

	if (nozygisk_runtime_hooks_init())
		nz_err("failed to install runtime hooks\n");

	nz_info("kernel driver initialized (uapi v%d)\n", NOZYGISK_UAPI_VERSION);
	return 0;
}

device_initcall(nozygisk_core_init);

MODULE_LICENSE("GPL v2");
MODULE_DESCRIPTION("NoZygisk Kernel-Space Zygote Injector and Manager");
