// SPDX-License-Identifier: GPL-2.0
#include <linux/binfmts.h>
#include <linux/cache.h>
#include <linux/cred.h>
#include <linux/kallsyms.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/smp.h>
#include <linux/string.h>
#include <linux/uidgid.h>
#include <linux/vmalloc.h>
#include <asm/insn.h>
#include <asm/ptrace.h>

#include "nozygisk.h"

#define NZ_AARCH64_SETREUID	145
#define NZ_AARCH64_SETUID	146
#define NZ_AARCH64_SETRESUID	147
#define NZ_AARCH64_PRCTL	167

#ifdef CONFIG_COMPAT
#define NZ_ARMEABI_PRCTL	172
#endif

typedef asmlinkage long (*nz_syscall_fn_t)(const struct pt_regs *regs);

static nz_syscall_fn_t orig_aarch64_prctl __read_mostly;
static nz_syscall_fn_t orig_aarch64_setreuid __read_mostly;
static nz_syscall_fn_t orig_aarch64_setuid __read_mostly;
static nz_syscall_fn_t orig_aarch64_setresuid __read_mostly;
#ifdef CONFIG_COMPAT
static nz_syscall_fn_t orig_armeabi_prctl __read_mostly;
#endif

static void (*orig_setup_new_exec)(struct linux_binprm *bprm) __read_mostly;
static void (*orig_set_task_comm)(struct task_struct *tsk, const char *buf, bool exec) __read_mostly;
static unsigned long (*orig_vm_mmap_pgoff)(struct file *file, unsigned long addr,
					   unsigned long len, unsigned long prot,
					   unsigned long flag, unsigned long pgoff) __read_mostly;
static void (*orig_exit_signals)(struct task_struct *tsk) __read_mostly;

static int patch_ro_slot(uintptr_t slot_ptr, uintptr_t new_ptr)
{
	uintptr_t base = slot_ptr & PAGE_MASK;
	uintptr_t offset = slot_ptr & ~PAGE_MASK;
	struct page *page;
	void *writable;
	volatile uintptr_t *target_slot;

	if (!slot_ptr || !new_ptr)
		return -EINVAL;

	page = phys_to_page(__pa(base));
	if (!page)
		return -EFAULT;

	writable = vmap(&page, 1, VM_MAP, PAGE_KERNEL);
	if (!writable)
		return -ENOMEM;

	target_slot = (volatile uintptr_t *)((uintptr_t)writable + offset);
	*target_slot = new_ptr;
	smp_wmb();
	kick_all_cpus_sync();

	vunmap(writable);
	smp_mb();
	return 0;
}

static int replace_syscall(nz_syscall_fn_t *orig_out, unsigned int nr,
			   nz_syscall_fn_t hook_fn, uintptr_t *table)
{
	uintptr_t slot;
	uintptr_t orig;

	if (!table || !hook_fn)
		return -EINVAL;

	slot = (uintptr_t)&table[nr];
	orig = *(volatile uintptr_t *)slot;
	if (!orig)
		return -ENOENT;

	*orig_out = (nz_syscall_fn_t)orig;
	return patch_ro_slot(slot, (uintptr_t)hook_fn);
}

static int patch_bl_callsites(uintptr_t caller_addr, unsigned long caller_size,
			      uintptr_t target_addr, uintptr_t hook_addr)
{
	const ptrdiff_t max_delta = (1L << 25) * sizeof(u32);
	uintptr_t curr = caller_addr;
	uintptr_t end = caller_addr + caller_size;
	unsigned int patched = 0;

	if (!caller_addr || !caller_size || !target_addr || !hook_addr)
		return -EINVAL;

	if (abs((ptrdiff_t)hook_addr - (ptrdiff_t)caller_addr) >= max_delta ||
	    abs((ptrdiff_t)hook_addr - (ptrdiff_t)end) >= max_delta)
		return -ERANGE;

	while (curr < end) {
		u32 raw_insn = 0;
		s32 offset;
		uintptr_t dest;
		u32 new_insn;
		void *addr_arr[1];
		u32 insn_arr[1];

		if (aarch64_insn_read((void *)curr, &raw_insn)) {
			curr += sizeof(u32);
			continue;
		}

		if (!aarch64_insn_is_bl(raw_insn)) {
			curr += sizeof(u32);
			continue;
		}

		offset = aarch64_get_branch_offset(raw_insn);
		dest = curr + offset;
		if (dest != target_addr) {
			curr += sizeof(u32);
			continue;
		}

		new_insn = aarch64_insn_gen_branch_imm(curr, hook_addr,
						       AARCH64_INSN_BRANCH_LINK);
		addr_arr[0] = (void *)curr;
		insn_arr[0] = new_insn;
		if (!aarch64_insn_patch_text(addr_arr, insn_arr, 1))
			patched++;

		curr += sizeof(u32);
	}

	return patched ? 0 : -ENOENT;
}

static int patch_bl_by_name(const char *caller_name, uintptr_t target_addr,
			    uintptr_t hook_addr)
{
	unsigned long addr;
	unsigned long size = 0;
	unsigned long offset = 0;

	addr = kallsyms_lookup_name(caller_name);
	if (!addr)
		return -ENOENT;

	if (!kallsyms_lookup_size_offset(addr, &size, &offset) || !size)
		size = 0x1000;

	return patch_bl_callsites((uintptr_t)addr, size, target_addr, hook_addr);
}

struct nz_sym_patch_ctx {
	const char *caller_name;
	uintptr_t target_addr;
	uintptr_t hook_addr;
	int patched_syms;
};

static int patch_all_matching_cb(void *data, const char *namebuf,
				 struct module *mod, unsigned long addr)
{
	struct nz_sym_patch_ctx *ctx = data;
	unsigned long size = 0;
	unsigned long offset = 0;

	if (mod || !namebuf || strcmp(namebuf, ctx->caller_name) != 0)
		return 0;

	if (!kallsyms_lookup_size_offset(addr, &size, &offset) || !size)
		size = 0x1800;

	if (!patch_bl_callsites((uintptr_t)addr, size, ctx->target_addr, ctx->hook_addr))
		ctx->patched_syms++;

	return 0;
}

static asmlinkage long nz_hook_aarch64_prctl(const struct pt_regs *regs)
{
	if (unlikely(regs->regs[0] == NOZYGISK_PRCTL_OPTION))
		return nozygisk_dispatch_prctl(regs->regs[1], regs->regs[2],
					       regs->regs[3], regs->regs[4]);

	return orig_aarch64_prctl(regs);
}

#ifdef CONFIG_COMPAT
static asmlinkage long nz_hook_armeabi_prctl(const struct pt_regs *regs)
{
	if (unlikely(regs->regs[0] == NOZYGISK_PRCTL_OPTION))
		return nozygisk_dispatch_prctl(regs->regs[1], regs->regs[2],
					       regs->regs[3], regs->regs[4]);

	return orig_armeabi_prctl(regs);
}
#endif

[[clang::always_inline]]
static long wrap_setuid_common(const struct pt_regs *regs,
			       nz_syscall_fn_t orig)
{
	kuid_t old_kuid = current_uid();
	long ret = orig(regs);
	kuid_t new_kuid;

	if (unlikely(ret != 0))
		return ret;

	new_kuid = current_uid();
	if (uid_eq(old_kuid, new_kuid) || __kuid_val(new_kuid) < 10000U)
		return ret;

	nozygisk_on_setuid_uids(from_kuid(&init_user_ns, old_kuid),
				from_kuid(&init_user_ns, new_kuid));
	return ret;
}

static asmlinkage long nz_hook_aarch64_setreuid(const struct pt_regs *regs)
{
	return wrap_setuid_common(regs, orig_aarch64_setreuid);
}

static asmlinkage long nz_hook_aarch64_setuid(const struct pt_regs *regs)
{
	return wrap_setuid_common(regs, orig_aarch64_setuid);
}

static asmlinkage long nz_hook_aarch64_setresuid(const struct pt_regs *regs)
{
	return wrap_setuid_common(regs, orig_aarch64_setresuid);
}

static void nz_hook_setup_new_exec(struct linux_binprm *bprm)
{
	orig_setup_new_exec(bprm);
	if (bprm && bprm->filename)
		nozygisk_on_exec(current, bprm->filename);
}

static void nz_hook_set_task_comm(struct task_struct *tsk, const char *buf, bool exec)
{
	orig_set_task_comm(tsk, buf, exec);
	if (unlikely(nozygisk_has_candidates()) && tsk)
		nozygisk_on_set_comm(tsk, tsk->comm);
}

static unsigned long nz_hook_vm_mmap_pgoff(struct file *file, unsigned long addr,
					   unsigned long len, unsigned long prot,
					   unsigned long flag, unsigned long pgoff)
{
	unsigned long ret = orig_vm_mmap_pgoff(file, addr, len, prot, flag, pgoff);

	if (unlikely(nozygisk_has_candidates()) && !IS_ERR_VALUE(ret) && file)
		nozygisk_on_mmap(file, ret, prot);
	return ret;
}

static void nz_hook_exit_signals(struct task_struct *tsk)
{
	orig_exit_signals(tsk);
	if (tsk)
		nozygisk_on_task_exit(tsk);
}

static DEFINE_MUTEX(nz_hooks_activate_lock);
static bool nz_hooks_activated;

int __init nozygisk_runtime_hooks_init(void)
{
	uintptr_t *native_sct;
#ifdef CONFIG_COMPAT
	uintptr_t *compat_sct;
#endif
	int ret;

	native_sct = (uintptr_t *)kallsyms_lookup_name("sys_call_table");
	if (!native_sct) {
		nz_err("sys_call_table not found\n");
		return -ENOENT;
	}

	ret = replace_syscall(&orig_aarch64_prctl, NZ_AARCH64_PRCTL,
			      nz_hook_aarch64_prctl, native_sct);
	if (ret) {
		nz_err("failed to hook prctl syscall: %d\n", ret);
		return ret;
	}

#ifdef CONFIG_COMPAT
	compat_sct = (uintptr_t *)kallsyms_lookup_name("compat_sys_call_table");
	if (compat_sct)
		replace_syscall(&orig_armeabi_prctl, NZ_ARMEABI_PRCTL,
				nz_hook_armeabi_prctl, compat_sct);
#endif

	nz_info("prctl syscall hook installed (awaiting /data/adb/ksu/noz)\n");
	return 0;
}

int nozygisk_runtime_hooks_activate(void)
{
	uintptr_t *native_sct;
	struct nz_sym_patch_ctx exec_ctx;
	int ret;

	mutex_lock(&nz_hooks_activate_lock);
	if (nz_hooks_activated) {
		mutex_unlock(&nz_hooks_activate_lock);
		return 0;
	}

	native_sct = (uintptr_t *)kallsyms_lookup_name("sys_call_table");
	if (!native_sct) {
		mutex_unlock(&nz_hooks_activate_lock);
		return -ENOENT;
	}

	replace_syscall(&orig_aarch64_setreuid, NZ_AARCH64_SETREUID,
			nz_hook_aarch64_setreuid, native_sct);
	replace_syscall(&orig_aarch64_setuid, NZ_AARCH64_SETUID,
			nz_hook_aarch64_setuid, native_sct);
	replace_syscall(&orig_aarch64_setresuid, NZ_AARCH64_SETRESUID,
			nz_hook_aarch64_setresuid, native_sct);

	orig_setup_new_exec = (void *)kallsyms_lookup_name("setup_new_exec");
	if (orig_setup_new_exec) {
		exec_ctx.caller_name = "load_elf_binary";
		exec_ctx.target_addr = (uintptr_t)orig_setup_new_exec;
		exec_ctx.hook_addr = (uintptr_t)nz_hook_setup_new_exec;
		exec_ctx.patched_syms = 0;
		kallsyms_on_each_symbol(patch_all_matching_cb, &exec_ctx);
		if (!exec_ctx.patched_syms)
			nz_err("failed to patch load_elf_binary->setup_new_exec\n");
	}

	orig_set_task_comm = (void *)kallsyms_lookup_name("__set_task_comm");
	if (orig_set_task_comm) {
		patch_bl_by_name("comm_write", (uintptr_t)orig_set_task_comm,
				 (uintptr_t)nz_hook_set_task_comm);
		patch_bl_by_name("__arm64_sys_prctl", (uintptr_t)orig_set_task_comm,
				 (uintptr_t)nz_hook_set_task_comm);
	}

	orig_vm_mmap_pgoff = (void *)kallsyms_lookup_name("vm_mmap_pgoff");
	if (orig_vm_mmap_pgoff) {
		ret = patch_bl_by_name("ksys_mmap_pgoff", (uintptr_t)orig_vm_mmap_pgoff,
				       (uintptr_t)nz_hook_vm_mmap_pgoff);
		if (ret)
			nz_err("failed to patch ksys_mmap_pgoff->vm_mmap_pgoff: %d\n", ret);
	}

	orig_exit_signals = (void *)kallsyms_lookup_name("exit_signals");
	if (orig_exit_signals) {
		ret = patch_bl_by_name("do_exit", (uintptr_t)orig_exit_signals,
				       (uintptr_t)nz_hook_exit_signals);
		if (ret)
			nz_err("failed to patch do_exit->exit_signals: %d\n", ret);
	}

	nz_hooks_activated = true;
	mutex_unlock(&nz_hooks_activate_lock);

	nz_info("runtime syscall/branch hooks activated\n");
	return 0;
}
