/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NOZYGISK_INTERNAL_H
#define _NOZYGISK_INTERNAL_H

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/jump_label.h>
#include <linux/list.h>
#include <linux/mm_types.h>
#include <linux/mutex.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/types.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "nozygisk_uapi.h"

#define NZ_LOG_PREFIX "nozygisk: "
#ifdef CONFIG_KSU_NOZYGISK_DEBUG
#define nz_info(fmt, ...)  pr_info(NZ_LOG_PREFIX fmt, ##__VA_ARGS__)
#define nz_warn(fmt, ...)  pr_warn(NZ_LOG_PREFIX fmt, ##__VA_ARGS__)
#define nz_err(fmt, ...)   pr_err(NZ_LOG_PREFIX fmt, ##__VA_ARGS__)
#else
#define nz_info(fmt, ...)  do { } while (0)
#define nz_warn(fmt, ...)  do { } while (0)
#define nz_err(fmt, ...)   do { } while (0)
#endif

#define NOZYGISK_MAX_UID_LIST 2048

struct nozygisk_module_entry {
	bool active;
	u32 arch_flags;
	char name[NOZYGISK_MAX_NAME_LEN];
	char so64_path[NOZYGISK_MAX_PATH_LEN];
	char so32_path[NOZYGISK_MAX_PATH_LEN];
	char dir_path[NOZYGISK_MAX_PATH_LEN];
	struct file *so64_file;
	struct file *so32_file;
	struct file *dir_file;
};

struct nozygisk_umount_entry {
	u32 flags;
	char path[NOZYGISK_MAX_PATH_LEN];
};

struct nozygisk_inject_ctx {
	struct list_head list;
	struct callback_head work;
	pid_t tgid;
	struct mm_struct *mm;
	bool is_64bit;
	bool is_tango;
	bool work_queued;
	bool executing_stub;
	unsigned long stub_addr;
	int lib_fd;
	struct pt_regs saved_regs;
};

struct nozygisk_companion_req {
	struct list_head list;
	struct work_struct spawn_work;
	u64 req_id;
	u32 module_index;
	u32 is_64bit;
	struct file *sock_file;
	struct file *lib_file;
	char name[NOZYGISK_MAX_NAME_LEN];
	bool claimed;
};

struct nozygisk_companion_slot {
	bool active;
	u64 generation;
	wait_queue_head_t wq;
	struct list_head pending_socks;
};

struct nozygisk_companion_sock_item {
	struct list_head list;
	struct file *sock_file;
};

struct nozygisk_state {
	struct mutex lock;
	bool initialized;
	u32 config_flags;

	const struct cred *kern_cred;

	struct file *lib64_file;
	struct file *lib32_file;
	char lib64_path[NOZYGISK_MAX_PATH_LEN];
	char lib32_path[NOZYGISK_MAX_PATH_LEN];

	char companion64_path[NOZYGISK_MAX_PATH_LEN];
	char companion32_path[NOZYGISK_MAX_PATH_LEN];

	bool zygote64_injected;
	bool zygote32_injected;
	pid_t zygote64_pid;
	pid_t zygote32_pid;
	bool first_app_started;

	struct nozygisk_module_entry modules[NOZYGISK_MAX_MODULES];
	u32 modules_count;

	/* Fallback / explicit KSU UID lists synced from userspace */
	rwlock_t ksu_lock;
	u32 manager_appid;
	bool has_manager_appid;
	u32 *allow_uids;
	u32 allow_count;
	u32 *deny_uids;
	u32 deny_count;

	/* Extra umount paths */
	struct mutex umount_lock;
	struct nozygisk_umount_entry *umount_paths;
	u32 umount_count;

	/* Companion management */
	struct mutex companion_lock;
	u64 next_req_id;
	u64 companion_generation;
	struct list_head companion_reqs;
	struct nozygisk_companion_slot slots64[NOZYGISK_MAX_MODULES];
	struct nozygisk_companion_slot slots32[NOZYGISK_MAX_MODULES];
};

extern struct nozygisk_state nz_state;

/* core.c */
int nozygisk_core_init(void);
void nozygisk_clear_modules_locked(void);
void nozygisk_clear_umount_paths(void);
bool nozygisk_is_enabled(void);
const struct cred *nozygisk_get_priv_cred(void);
u32 nozygisk_get_process_flags(uid_t uid);
bool nozygisk_should_umount_uid(uid_t uid);
int nozygisk_connect_companion(u32 module_index, bool is_64bit, int sock_fd);
int nozygisk_claim_companion(u64 req_id, struct nozygisk_companion_claim *out);
int nozygisk_wait_companion(u32 module_index, bool is_64bit, int *out_sock_fd);
void nozygisk_reset_companions(bool is_64bit);
void nozygisk_mark_specializing(pid_t tgid);
void nozygisk_unmark_specializing(pid_t tgid);
bool nozygisk_is_specializing(pid_t tgid);

/* hook.c */
DECLARE_STATIC_KEY_FALSE(nz_candidates_key);
extern atomic_t nz_candidate_count;

[[clang::always_inline]]
static inline bool nozygisk_has_candidates(void)
{
	return static_branch_unlikely(&nz_candidates_key);
}

void nozygisk_track_candidate(struct task_struct *tsk, bool is_tango);
void nozygisk_untrack_task(struct task_struct *tsk);
bool nozygisk_is_tracked_mm(struct mm_struct *mm);
void nozygisk_on_exec(struct task_struct *tsk, const char *filename);
void nozygisk_on_set_comm(struct task_struct *tsk, const char *comm);
void nozygisk_on_mmap(struct file *file, unsigned long addr, unsigned long prot);
void nozygisk_on_task_exit(struct task_struct *tsk);
void nozygisk_on_setuid_uids(uid_t old_uid, uid_t new_uid);

/* runtime_hook.c */
int nozygisk_runtime_hooks_init(void);
int nozygisk_runtime_hooks_activate(void);

/* injector.c */
int nozygisk_schedule_injection(struct task_struct *tsk, bool is_64bit, bool is_tango);
long nozygisk_handle_inject_done(unsigned long status, unsigned long stub_addr);
void nozygisk_cleanup_inject_ctx(struct task_struct *tsk);

/* supercall.c */
long nozygisk_dispatch_prctl(unsigned long cmd, unsigned long arg3,
			     unsigned long arg4, unsigned long arg5);

/* umount.c */
int nozygisk_do_umount_mnt_ns(void);
bool nozygisk_needs_umount(void);

#endif /* _NOZYGISK_INTERNAL_H */
