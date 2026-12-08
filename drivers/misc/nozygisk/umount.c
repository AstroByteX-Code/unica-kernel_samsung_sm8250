// SPDX-License-Identifier: GPL-2.0
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/kallsyms.h>
#include <linux/limits.h>
#include <linux/nsproxy.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <uapi/linux/sched.h>

#include "../../../fs/mount.h"
#include "nozygisk.h"

static struct rw_semaphore *nz_namespace_sem;
static seqlock_t *nz_mount_lock;
static void (*nz_umount_tree)(struct mount *mnt, int how);
static void (*nz_namespace_unlock)(void);
static bool ns_syms_resolved;

static bool resolve_ns_syms_once(void)
{
	if (READ_ONCE(ns_syms_resolved))
		return nz_namespace_sem && nz_mount_lock &&
		       nz_umount_tree && nz_namespace_unlock;

#ifdef CONFIG_KALLSYMS
	nz_namespace_sem = (struct rw_semaphore *)kallsyms_lookup_name("namespace_sem");
	nz_mount_lock = (seqlock_t *)kallsyms_lookup_name("mount_lock");
	nz_umount_tree = (void (*)(struct mount *, int))kallsyms_lookup_name("umount_tree");
	nz_namespace_unlock = (void (*)(void))kallsyms_lookup_name("namespace_unlock");
#endif
	smp_wmb();
	WRITE_ONCE(ns_syms_resolved, true);

	return nz_namespace_sem && nz_mount_lock &&
	       nz_umount_tree && nz_namespace_unlock;
}

static bool nozygisk_mnt_matches(struct mount *mnt, const char *const *extra_paths,
				 size_t extra_count, char *buf, size_t bufsz)
{
	struct path mnt_path;
	char *target;
	char *root_str;
	size_t i;

	if (mnt->mnt_devname && strcmp(mnt->mnt_devname, "KSU") == 0)
		return true;

	mnt_path.mnt = &mnt->mnt;
	mnt_path.dentry = mnt->mnt.mnt_root;
	target = d_path(&mnt_path, buf, bufsz);
	if (!IS_ERR(target)) {
		if (strncmp(target, "/data/adb/", 10) == 0)
			return true;
		for (i = 0; i < extra_count; i++) {
			if (extra_paths[i] && strcmp(target, extra_paths[i]) == 0)
				return true;
		}
	}

	if (mnt->mnt.mnt_root) {
		root_str = dentry_path_raw(mnt->mnt.mnt_root, buf, bufsz);
		if (!IS_ERR(root_str) && strncmp(root_str, "/adb/", 5) == 0)
			return true;
	}

	return false;
}

static bool ns_has_mounts(const char *const *extra_paths, size_t extra_count)
{
	struct mnt_namespace *ns;
	struct mount *mnt;
	char *buf;
	bool found = false;

	if (!resolve_ns_syms_once())
		return false;

	if (!current->nsproxy || !current->nsproxy->mnt_ns)
		return false;

	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return true;

	ns = current->nsproxy->mnt_ns;

	down_write(nz_namespace_sem);
	list_for_each_entry(mnt, &ns->list, mnt_list) {
		if (mnt == ns->root)
			continue;
		if (mnt->mnt.mnt_flags & (MNT_UMOUNT | MNT_LOCKED))
			continue;
		if (nozygisk_mnt_matches(mnt, extra_paths, extra_count,
					 buf, PATH_MAX)) {
			found = true;
			break;
		}
	}
	nz_namespace_unlock();

	kfree(buf);
	return found;
}

static int umount_ns_mounts(const char *const *extra_paths, size_t extra_count)
{
	struct mnt_namespace *ns;
	struct mount *mnt;
	char *buf;
	bool found;
	int unmounted_cnt = 0;

	if (!resolve_ns_syms_once())
		return -ENOENT;

	if (!current->nsproxy || !current->nsproxy->mnt_ns)
		return -EINVAL;

	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	ns = current->nsproxy->mnt_ns;

	down_write(nz_namespace_sem);
	do {
		found = false;
		list_for_each_entry_reverse(mnt, &ns->list, mnt_list) {
			if (mnt == ns->root)
				continue;
			if (mnt->mnt.mnt_flags & (MNT_UMOUNT | MNT_LOCKED))
				continue;
			if (!nozygisk_mnt_matches(mnt, extra_paths, extra_count,
						  buf, PATH_MAX))
				continue;

			write_seqlock(nz_mount_lock);
			if (!list_empty(&mnt->mnt_list) &&
			    !(mnt->mnt.mnt_flags & (MNT_UMOUNT | MNT_LOCKED))) {
				nz_umount_tree(mnt, 0);
				unmounted_cnt++;
				found = true;
			}
			write_sequnlock(nz_mount_lock);

			if (found)
				break;
		}
	} while (found);
	nz_namespace_unlock();

	kfree(buf);
	nz_info("umounted %d mounts in ns for pid %d\n",
		unmounted_cnt, current->pid);
	return 0;
}

static void copy_umount_paths(const char ***out_paths, size_t *out_count)
{
	const char **paths = NULL;
	size_t count, i;

	mutex_lock(&nz_state.umount_lock);
	count = nz_state.umount_count;
	if (count > 0) {
		paths = kcalloc(count, sizeof(const char *), GFP_KERNEL);
		if (paths) {
			for (i = 0; i < count; i++)
				paths[i] = kstrdup(nz_state.umount_paths[i].path, GFP_KERNEL);
		} else {
			count = 0;
		}
	}
	mutex_unlock(&nz_state.umount_lock);

	*out_paths = paths;
	*out_count = count;
}

static void free_umount_paths(const char **paths, size_t count)
{
	size_t i;

	if (!paths)
		return;

	for (i = 0; i < count; i++)
		kfree(paths[i]);
	kfree(paths);
}

bool nozygisk_needs_umount(void)
{
	const char **paths = NULL;
	size_t count = 0;
	bool needed;

	copy_umount_paths(&paths, &count);
	needed = ns_has_mounts(paths, count);
	free_umount_paths(paths, count);
	return needed;
}

int nozygisk_do_umount_mnt_ns(void)
{
	const struct cred *saved;
	const char **paths = NULL;
	size_t count = 0;
	int ret;

	/*
	 * Ensure the child process gets its own private mount namespace before
	 * unmounting, so Zygote's shared mount namespace is never modified.
	 * Use KSU's unconfined credentials when available so SELinux permits
	 * unshare(CLONE_NEWNS) and unmounting across module paths.
	 */
	saved = override_creds(nozygisk_get_priv_cred());
	ret = ksys_unshare(CLONE_NEWNS);
	if (ret) {
		revert_creds(saved);
		nz_err("ksys_unshare(CLONE_NEWNS) failed for pid %d: %d\n",
		       current->pid, ret);
		return ret;
	}

	copy_umount_paths(&paths, &count);
	ret = umount_ns_mounts(paths, count);
	free_umount_paths(paths, count);

	revert_creds(saved);
	return ret;
}
