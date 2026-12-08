// SPDX-License-Identifier: GPL-2.0
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uidgid.h>

#include "nozygisk.h"

struct nz_candidate {
	struct list_head list;
	struct mm_struct *mm;
	pid_t tgid;
	bool is_64bit;
	bool is_tango;
	bool comm_matched;
	bool triggered;
};

static LIST_HEAD(nz_candidates);
static DEFINE_SPINLOCK(nz_candidates_lock);
DEFINE_STATIC_KEY_FALSE(nz_candidates_key);
EXPORT_SYMBOL(nz_candidates_key);
atomic_t nz_candidate_count = ATOMIC_INIT(0);
EXPORT_SYMBOL(nz_candidate_count);

static void sync_candidate_key(int delta)
{
	while (delta > 0) {
		static_branch_inc(&nz_candidates_key);
		delta--;
	}
	while (delta < 0) {
		static_branch_dec(&nz_candidates_key);
		delta++;
	}
}

[[clang::always_inline]]
static bool vma_basename_eq(struct vm_area_struct *vma, const char *target)
{
	const unsigned char *name;

	if (!vma->vm_file)
		return false;
	name = vma->vm_file->f_path.dentry->d_name.name;
	if (!name)
		return false;
	return strcmp((const char *)name, target) == 0;
}

static bool mm_has_zygote_libs(struct mm_struct *mm, bool is_64bit)
{
	struct vm_area_struct *vma;
	bool has_linker = false;
	bool has_runtime = false;
	bool has_libdl = false;
	const char *linker_name = is_64bit ? "linker64" : "linker";

	if (!mm)
		return false;

	mmap_read_lock(mm);
	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		if (!vma->vm_file)
			continue;
		if (!has_linker && vma_basename_eq(vma, linker_name))
			has_linker = true;
		else if (!has_runtime && vma_basename_eq(vma, "libandroid_runtime.so"))
			has_runtime = true;
		else if (!has_libdl && vma_basename_eq(vma, "libdl.so"))
			has_libdl = true;

		if (has_linker && has_runtime && has_libdl)
			break;
	}
	mmap_read_unlock(mm);

	return has_linker && has_runtime && has_libdl;
}

static void try_trigger_candidate(struct task_struct *tsk, struct mm_struct *mm)
{
	struct nz_candidate *cand, *tmp;
	bool is_64bit = false;
	bool is_tango = false;
	bool should_check = false;

	spin_lock(&nz_candidates_lock);
	list_for_each_entry(cand, &nz_candidates, list) {
		if (cand->mm == mm && !cand->triggered) {
			if (cand->comm_matched || cand->is_tango) {
				is_64bit = cand->is_64bit;
				is_tango = cand->is_tango;
				should_check = true;
			}
			break;
		}
	}
	spin_unlock(&nz_candidates_lock);

	if (!should_check)
		return;

	sync_candidate_key(-1);

	if (!mm_has_zygote_libs(mm, is_64bit))
		return;

	mutex_lock(&nz_state.lock);
	if (is_64bit ? !nz_state.lib64_file : !nz_state.lib32_file) {
		mutex_unlock(&nz_state.lock);
		nz_warn("zygote%s libs mapped (pid=%d) but payload lib not registered yet\n",
			is_64bit ? "64" : "32", tsk->pid);
		return;
	}
	mutex_unlock(&nz_state.lock);

	spin_lock(&nz_candidates_lock);
	should_check = false;
	list_for_each_entry_safe(cand, tmp, &nz_candidates, list) {
		if (cand->mm == mm && !cand->triggered) {
			cand->triggered = true;
			list_del(&cand->list);
			atomic_dec(&nz_candidate_count);
			kfree(cand);
			should_check = true;
			break;
		}
	}
	spin_unlock(&nz_candidates_lock);

	if (!should_check)
		return;

	sync_candidate_key(-1);

	nz_info("detected %s (pid=%d tgid=%d 64bit=%d tango=%d)\n",
		tsk->comm, tsk->pid, tsk->tgid, is_64bit, is_tango);

	nozygisk_reset_companions(is_64bit);
	nozygisk_schedule_injection(tsk, is_64bit, is_tango);
}

void nozygisk_on_exec(struct task_struct *tsk, const char *filename)
{
	bool is_64bit = false;
	bool is_tango = false;
	struct nz_candidate *cand, *tmp;
	struct nz_candidate *new_cand;

	if (!nz_state.initialized || !nozygisk_is_enabled())
		return;

	if (!tsk || !tsk->mm || !filename)
		return;

	if (!is_global_init(tsk->real_parent))
		return;

	if (tsk == current && strcmp(filename, "/system/bin/zygote_next") == 0) {
		nozygisk_do_umount_mnt_ns();
		return;
	}

	if (strcmp(filename, "/system/bin/app_process64") == 0) {
		is_64bit = true;
	} else if (strcmp(filename, "/system/bin/app_process32") == 0) {
		is_64bit = false;
	} else if (strcmp(filename, "/system/bin/app_process") == 0) {
#ifdef CONFIG_COMPAT
		is_64bit = !test_tsk_thread_flag(tsk, TIF_32BIT);
#else
		is_64bit = true;
#endif
	} else if ((READ_ONCE(nz_state.config_flags) & NOZYGISK_CFG_TANGO_ENABLED) &&
		   strcmp(filename, "/system_ext/bin/tango_translator") == 0) {
		is_64bit = false;
		is_tango = true;
	} else {
		return;
	}

	new_cand = kzalloc(sizeof(*new_cand), GFP_KERNEL);
	if (!new_cand)
		return;

	new_cand->mm = tsk->mm;
	new_cand->tgid = tsk->tgid;
	new_cand->is_64bit = is_64bit;
	new_cand->is_tango = is_tango;

	{
		int delta = 1;

		spin_lock(&nz_candidates_lock);
		list_for_each_entry_safe(cand, tmp, &nz_candidates, list) {
			if (cand->tgid == tsk->tgid || cand->mm == tsk->mm) {
				list_del(&cand->list);
				atomic_dec(&nz_candidate_count);
				kfree(cand);
				delta--;
			}
		}
		list_add(&new_cand->list, &nz_candidates);
		atomic_inc(&nz_candidate_count);
		spin_unlock(&nz_candidates_lock);
		sync_candidate_key(delta);
	}

	nz_info("tracking %s candidate (pid=%d 64bit=%d tango=%d)\n",
		filename, tsk->pid, is_64bit, is_tango);
}

void nozygisk_on_set_comm(struct task_struct *tsk, const char *comm)
{
	struct nz_candidate *cand, *tmp;
	bool matched = false;
	bool drop = false;

	if (likely(!atomic_read(&nz_candidate_count)))
		return;

	if (!tsk || !tsk->mm || !comm)
		return;

	if (tsk->pid != tsk->tgid)
		return;

	if (strcmp(comm, "zygote64") == 0 ||
	    strcmp(comm, "zygote") == 0 ||
	    strcmp(comm, "zygote32") == 0)
		matched = true;
	else if (strcmp(comm, "webview_zygote") == 0 ||
		 strncmp(comm, "usap", 4) == 0)
		drop = true;

	if (!matched && !drop)
		return;

	spin_lock(&nz_candidates_lock);
	list_for_each_entry_safe(cand, tmp, &nz_candidates, list) {
		if (cand->mm != tsk->mm)
			continue;
		if (drop) {
			list_del(&cand->list);
			atomic_dec(&nz_candidate_count);
			kfree(cand);
		} else if (matched) {
			if ((cand->is_64bit &&
			     (strcmp(comm, "zygote64") == 0 || strcmp(comm, "zygote") == 0)) ||
			    (!cand->is_64bit &&
			     (strcmp(comm, "zygote") == 0 || strcmp(comm, "zygote32") == 0))) {
				cand->comm_matched = true;
				nz_info("comm matched '%s' (pid=%d 64bit=%d)\n",
					comm, tsk->pid, cand->is_64bit);
			} else {
				/* ABI/name mismatch, ignore */
				nz_warn("dropping candidate pid=%d due to comm mismatch '%s'\n",
					tsk->pid, comm);
				list_del(&cand->list);
				atomic_dec(&nz_candidate_count);
				kfree(cand);
				matched = false;
			}
		}
		break;
	}
	spin_unlock(&nz_candidates_lock);

	if (matched)
		try_trigger_candidate(tsk, tsk->mm);
}

void nozygisk_on_mmap(struct file *file, unsigned long addr, unsigned long prot)
{
	const unsigned char *name;

	if (likely(!atomic_read(&nz_candidate_count)))
		return;

	if (!file || !current->mm)
		return;

	if (current->pid != current->tgid)
		return;

	name = file->f_path.dentry->d_name.name;
	if (!name)
		return;

	if (strcmp((const char *)name, "libandroid_runtime.so") != 0 &&
	    strcmp((const char *)name, "libdl.so") != 0)
		return;

	try_trigger_candidate(current, current->mm);
}

void nozygisk_on_task_exit(struct task_struct *tsk)
{
	struct nz_candidate *cand, *tmp;

	if (!tsk)
		return;

	if (unlikely(nozygisk_has_candidates())) {
		int removed = 0;

		spin_lock(&nz_candidates_lock);
		list_for_each_entry_safe(cand, tmp, &nz_candidates, list) {
			if (cand->tgid == tsk->tgid || (tsk->mm && cand->mm == tsk->mm)) {
				list_del(&cand->list);
				atomic_dec(&nz_candidate_count);
				kfree(cand);
				removed++;
			}
		}
		spin_unlock(&nz_candidates_lock);
		sync_candidate_key(-removed);
	}

	if (tsk->pid == tsk->tgid) {
		nozygisk_unmark_specializing(tsk->tgid);
		nozygisk_cleanup_inject_ctx(tsk);
	}
}

static bool is_zygote_next_exe(struct mm_struct *mm)
{
	struct file *exe_file;
	const unsigned char *name;
	bool match = false;

	exe_file = get_mm_exe_file(mm);
	if (!exe_file)
		return false;

	name = exe_file->f_path.dentry->d_name.name;
	if (name && strcmp((const char *)name, "zygote_next") == 0)
		match = true;

	fput(exe_file);
	return match;
}

/*
 * Android 17 spawns native/isolated processes via zygote_next instead of classic
 * app_process zygote, inheriting init's shared mount namespace without going
 * through libzygisk or KSU's is_zygote check. Unshare and unmount root paths
 * when a zygote_next child drops privileges to an unprivileged app/isolated UID.
 */
void nozygisk_on_setuid_uids(uid_t old_uid, uid_t new_uid)
{
	u32 appid;

	if (!nz_state.initialized || !nozygisk_is_enabled())
		return;

	if (!current->mm)
		return;

	if (old_uid == new_uid)
		return;

	appid = (u32)new_uid % 100000U;
	if (appid < 10000U)
		return;

	if (!is_zygote_next_exe(current->mm))
		return;

	if (!nozygisk_should_umount_uid(new_uid))
		return;

	if (!nozygisk_needs_umount())
		return;

	nozygisk_do_umount_mnt_ns();
}
