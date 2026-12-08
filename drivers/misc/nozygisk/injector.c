// SPDX-License-Identifier: GPL-2.0
#include <asm/cacheflush.h>
#include <asm/ptrace.h>
#include <linux/cred.h>
#include <linux/elf.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>

#include "nozygisk.h"

static LIST_HEAD(nz_inject_ctxs);
static DEFINE_SPINLOCK(nz_inject_lock);
static atomic_t nz_active_injects = ATOMIC_INIT(0);

/* Verified AArch64 (A64) stub machine code */
static const u32 nz_a64_stub[] = {
	0x10000013, /* adr  x19, #0               */
	0x91040260, /* add  x0, x19, #0x100       */
	0x52800041, /* mov  w1, #2 (RTLD_NOW)     */
	0xf9412e62, /* ldr  x2, [x19, #0x258]     */
	0xf9412270, /* ldr  x16, [x19, #0x240]    */
	0xd63f0200, /* blr  x16                   */
	0xb40001a0, /* cbz  x0, fail (0x4c)       */
	0xaa0003f4, /* mov  x20, x0               */
	0x91080261, /* add  x1, x19, #0x200       */
	0xf9412e62, /* ldr  x2, [x19, #0x258]     */
	0xf9412670, /* ldr  x16, [x19, #0x248]    */
	0xd63f0200, /* blr  x16                   */
	0xb40000e0, /* cbz  x0, fail (0x4c)       */
	0xaa0003f0, /* mov  x16, x0               */
	0xaa1403e0, /* mov  x0, x20               */
	0xf9412a61, /* ldr  x1, [x19, #0x250]     */
	0xd63f0200, /* blr  x16                   */
	0xd2800002, /* mov  x2, #0                */
	0x14000002, /* b    done (0x50)           */
	0x92800002, /* fail: mov x2, #-1          */
	0xd28b28e0, /* done: movz x0, #0x5947     */
	0xf2a9cb40, /* movk x0, #0x4e5a, lsl #16  */
	0xd2800801, /* mov  x1, #64 (INJECT_DONE) */
	0xaa1303e3, /* mov  x3, x19               */
	0xd2800004, /* mov  x4, #0                */
	0xd28014e8, /* mov  x8, #167 (__NR_prctl) */
	0xd4000001, /* svc  #0                    */
	0x14000000, /* hang: b hang               */
};

/* Verified ARM32 (A32) stub machine code */
static const u32 nz_a32_stub[] = {
	0xe24f4008, /* sub  r4, pc, #8            */
	0xe2840c01, /* add  r0, r4, #0x100        */
	0xe3a01002, /* mov  r1, #2 (RTLD_NOW)     */
	0xe5942258, /* ldr  r2, [r4, #0x258]      */
	0xe594c240, /* ldr  r12, [r4, #0x240]     */
	0xe12fff3c, /* blx  r12                   */
	0xe3500000, /* cmp  r0, #0                */
	0x0a00000c, /* beq  fail (0x54)           */
	0xe1a05000, /* mov  r5, r0                */
	0xe2841c02, /* add  r1, r4, #0x200        */
	0xe5942258, /* ldr  r2, [r4, #0x258]      */
	0xe594c248, /* ldr  r12, [r4, #0x248]     */
	0xe12fff3c, /* blx  r12                   */
	0xe3500000, /* cmp  r0, #0                */
	0x0a000005, /* beq  fail (0x54)           */
	0xe1a0c000, /* mov  r12, r0               */
	0xe1a00005, /* mov  r0, r5                */
	0xe5941250, /* ldr  r1, [r4, #0x250]      */
	0xe12fff3c, /* blx  r12                   */
	0xe3a02000, /* mov  r2, #0                */
	0xea000000, /* b    done (0x58)           */
	0xe3e02000, /* fail: mvn r2, #0           */
	0xe3050947, /* done: movw r0, #0x5947     */
	0xe3440e5a, /* movt r0, #0x4e5a           */
	0xe3a01040, /* mov  r1, #64 (INJECT_DONE) */
	0xe1a03004, /* mov  r3, r4                */
	0xe3a04000, /* mov  r4, #0                */
	0xe3a070ac, /* mov  r7, #172 (__NR_prctl) */
	0xef000000, /* svc  #0                    */
	0xeafffffe, /* hang: b hang               */
};

#ifndef DT_GNU_HASH
#define DT_GNU_HASH 0x6ffffef5
#endif
#ifndef DT_STRSZ
#define DT_STRSZ 10
#endif
#ifndef DT_SYMENT
#define DT_SYMENT 11
#endif
#ifndef DT_HASH
#define DT_HASH 4
#endif

static unsigned long find_vma_by_basename(struct mm_struct *mm, const char *basename)
{
	struct vm_area_struct *vma;
	unsigned long base = 0;

	mmap_read_lock(mm);
	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		if (!vma->vm_file)
			continue;
		if (vma->vm_pgoff != 0)
			continue;
		if (!vma->vm_file->f_path.dentry->d_name.name)
			continue;
		if (strcmp((const char *)vma->vm_file->f_path.dentry->d_name.name, basename) == 0) {
			base = vma->vm_start;
			break;
		}
	}
	mmap_read_unlock(mm);

	return base;
}

static u32 gnu_hash_str(const char *s)
{
	u32 h = 5381;
	const unsigned char *p = (const unsigned char *)s;

	while (*p) {
		h = (h << 5) + h + *p;
		p++;
	}
	return h;
}

static u32 sysv_hash_str(const char *s)
{
	u32 h = 0, g;
	const unsigned char *p = (const unsigned char *)s;

	while (*p) {
		h = (h << 4) + *p++;
		g = h & 0xf0000000U;
		if (g)
			h ^= g >> 24;
		h &= ~g;
	}
	return h;
}

static bool match_user_str(unsigned long uaddr, const char *target)
{
	char buf[64];
	long n = strncpy_from_user(buf, (const char __user *)uaddr, sizeof(buf));

	if (n <= 0 || n >= sizeof(buf))
		return false;
	buf[n] = '\0';
	return strcmp(buf, target) == 0;
}

static unsigned long resolve_elf64_sym(unsigned long base, const char *sym_name)
{
	struct elf64_hdr eh;
	struct elf64_phdr *phdrs = NULL;
	unsigned long min_vaddr = ULONG_MAX;
	unsigned long dyn_vaddr = 0;
	unsigned long dyn_memsz = 0;
	unsigned long load_bias;
	unsigned long symtab = 0, strtab = 0, strsz = 0, syment = sizeof(struct elf64_sym);
	unsigned long gnu_hash = 0, sysv_hash = 0;
	unsigned long res = 0;
	size_t i, dyn_count;

	if (copy_from_user(&eh, (const void __user *)base, sizeof(eh)))
		return 0;
	if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64)
		return 0;
	if (eh.e_phnum == 0 || eh.e_phnum > 64)
		return 0;

	phdrs = kcalloc(eh.e_phnum, sizeof(*phdrs), GFP_KERNEL);
	if (!phdrs)
		return 0;

	if (copy_from_user(phdrs, (const void __user *)(base + eh.e_phoff),
			   eh.e_phnum * sizeof(*phdrs)))
		goto out;

	for (i = 0; i < eh.e_phnum; i++) {
		if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_vaddr)
			min_vaddr = phdrs[i].p_vaddr;
		else if (phdrs[i].p_type == PT_DYNAMIC) {
			dyn_vaddr = phdrs[i].p_vaddr;
			dyn_memsz = phdrs[i].p_memsz;
		}
	}

	if (min_vaddr == ULONG_MAX || !dyn_vaddr || !dyn_memsz)
		goto out;

	load_bias = base - min_vaddr;
	dyn_count = dyn_memsz / sizeof(Elf64_Dyn);
	if (dyn_count > 512)
		dyn_count = 512;

	for (i = 0; i < dyn_count; i++) {
		Elf64_Dyn d;

		if (copy_from_user(&d,
				   (const void __user *)(load_bias + dyn_vaddr + i * sizeof(d)),
				   sizeof(d)))
			goto out;
		if (d.d_tag == DT_NULL)
			break;
		switch (d.d_tag) {
		case DT_SYMTAB:
			symtab = load_bias + d.d_un.d_ptr;
			break;
		case DT_STRTAB:
			strtab = load_bias + d.d_un.d_ptr;
			break;
		case DT_STRSZ:
			strsz = d.d_un.d_val;
			break;
		case DT_SYMENT:
			syment = d.d_un.d_val;
			break;
		case DT_GNU_HASH:
			gnu_hash = load_bias + d.d_un.d_ptr;
			break;
		case DT_HASH:
			sysv_hash = load_bias + d.d_un.d_ptr;
			break;
		}
	}

	if (!symtab || !strtab || !strsz || syment < sizeof(struct elf64_sym))
		goto out;

	if (gnu_hash) {
		u32 hdr[4];
		u32 h, bucket, idx, chain;
		unsigned long buckets_addr, chains_addr;

		if (!copy_from_user(hdr, (const void __user *)gnu_hash, sizeof(hdr)) &&
		    hdr[0] > 0 && hdr[0] < 65536) {
			h = gnu_hash_str(sym_name);
			buckets_addr = gnu_hash + 16 + (unsigned long)hdr[2] * 8;
			chains_addr = buckets_addr + (unsigned long)hdr[0] * 4;
			if (!copy_from_user(&bucket,
					    (const void __user *)(buckets_addr + (h % hdr[0]) * 4),
					    sizeof(bucket)) &&
			    bucket >= hdr[1]) {
				idx = bucket;
				for (i = 0; i < 4096; i++, idx++) {
					struct elf64_sym sym;

					if (copy_from_user(&chain,
							   (const void __user *)(chains_addr + (idx - hdr[1]) * 4),
							   sizeof(chain)))
						break;
					if ((chain & ~1U) == (h & ~1U)) {
						if (!copy_from_user(&sym,
								    (const void __user *)(symtab + idx * syment),
								    sizeof(sym)) &&
						    sym.st_shndx != SHN_UNDEF &&
						    sym.st_name < strsz &&
						    match_user_str(strtab + sym.st_name, sym_name)) {
							res = load_bias + sym.st_value;
							goto out;
						}
					}
					if (chain & 1U)
						break;
				}
			}
		}
	}

	if (sysv_hash) {
		u32 hdr[2];
		u32 h, idx;
		unsigned long buckets_addr, chains_addr;

		if (!copy_from_user(hdr, (const void __user *)sysv_hash, sizeof(hdr)) &&
		    hdr[0] > 0 && hdr[0] < 65536 && hdr[1] < 65536) {
			h = sysv_hash_str(sym_name);
			buckets_addr = sysv_hash + 8;
			chains_addr = buckets_addr + (unsigned long)hdr[0] * 4;
			if (!copy_from_user(&idx,
					    (const void __user *)(buckets_addr + (h % hdr[0]) * 4),
					    sizeof(idx))) {
				for (i = 0; idx != 0 && idx < hdr[1] && i < 4096; i++) {
					struct elf64_sym sym;

					if (!copy_from_user(&sym,
							    (const void __user *)(symtab + idx * syment),
							    sizeof(sym)) &&
					    sym.st_shndx != SHN_UNDEF &&
					    sym.st_name < strsz &&
					    match_user_str(strtab + sym.st_name, sym_name)) {
						res = load_bias + sym.st_value;
						goto out;
					}
					if (copy_from_user(&idx,
							   (const void __user *)(chains_addr + idx * 4),
							   sizeof(idx)))
						break;
				}
			}
		}
	}

out:
	kfree(phdrs);
	return res;
}

static unsigned long resolve_elf32_sym(unsigned long base, const char *sym_name)
{
	struct elf32_hdr eh;
	struct elf32_phdr *phdrs = NULL;
	u32 min_vaddr = U32_MAX;
	u32 dyn_vaddr = 0;
	u32 dyn_memsz = 0;
	unsigned long load_bias;
	unsigned long symtab = 0, strtab = 0, strsz = 0, syment = sizeof(struct elf32_sym);
	unsigned long gnu_hash = 0, sysv_hash = 0;
	unsigned long res = 0;
	size_t i, dyn_count;

	if (copy_from_user(&eh, (const void __user *)base, sizeof(eh)))
		return 0;
	if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS32)
		return 0;
	if (eh.e_phnum == 0 || eh.e_phnum > 64)
		return 0;

	phdrs = kcalloc(eh.e_phnum, sizeof(*phdrs), GFP_KERNEL);
	if (!phdrs)
		return 0;

	if (copy_from_user(phdrs, (const void __user *)(base + eh.e_phoff),
			   eh.e_phnum * sizeof(*phdrs)))
		goto out;

	for (i = 0; i < eh.e_phnum; i++) {
		if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_vaddr)
			min_vaddr = phdrs[i].p_vaddr;
		else if (phdrs[i].p_type == PT_DYNAMIC) {
			dyn_vaddr = phdrs[i].p_vaddr;
			dyn_memsz = phdrs[i].p_memsz;
		}
	}

	if (min_vaddr == U32_MAX || !dyn_vaddr || !dyn_memsz)
		goto out;

	load_bias = base - min_vaddr;
	dyn_count = dyn_memsz / sizeof(Elf32_Dyn);
	if (dyn_count > 512)
		dyn_count = 512;

	for (i = 0; i < dyn_count; i++) {
		Elf32_Dyn d;

		if (copy_from_user(&d,
				   (const void __user *)(load_bias + dyn_vaddr + i * sizeof(d)),
				   sizeof(d)))
			goto out;
		if (d.d_tag == DT_NULL)
			break;
		switch (d.d_tag) {
		case DT_SYMTAB:
			symtab = load_bias + d.d_un.d_ptr;
			break;
		case DT_STRTAB:
			strtab = load_bias + d.d_un.d_ptr;
			break;
		case DT_STRSZ:
			strsz = d.d_un.d_val;
			break;
		case DT_SYMENT:
			syment = d.d_un.d_val;
			break;
		case DT_GNU_HASH:
			gnu_hash = load_bias + d.d_un.d_ptr;
			break;
		case DT_HASH:
			sysv_hash = load_bias + d.d_un.d_ptr;
			break;
		}
	}

	if (!symtab || !strtab || !strsz || syment < sizeof(struct elf32_sym))
		goto out;

	if (gnu_hash) {
		u32 hdr[4];
		u32 h, bucket, idx, chain;
		unsigned long buckets_addr, chains_addr;

		if (!copy_from_user(hdr, (const void __user *)gnu_hash, sizeof(hdr)) &&
		    hdr[0] > 0 && hdr[0] < 65536) {
			h = gnu_hash_str(sym_name);
			buckets_addr = gnu_hash + 16 + (unsigned long)hdr[2] * 4;
			chains_addr = buckets_addr + (unsigned long)hdr[0] * 4;
			if (!copy_from_user(&bucket,
					    (const void __user *)(buckets_addr + (h % hdr[0]) * 4),
					    sizeof(bucket)) &&
			    bucket >= hdr[1]) {
				idx = bucket;
				for (i = 0; i < 4096; i++, idx++) {
					struct elf32_sym sym;

					if (copy_from_user(&chain,
							   (const void __user *)(chains_addr + (idx - hdr[1]) * 4),
							   sizeof(chain)))
						break;
					if ((chain & ~1U) == (h & ~1U)) {
						if (!copy_from_user(&sym,
								    (const void __user *)(symtab + idx * syment),
								    sizeof(sym)) &&
						    sym.st_shndx != SHN_UNDEF &&
						    sym.st_name < strsz &&
						    match_user_str(strtab + sym.st_name, sym_name)) {
							res = load_bias + sym.st_value;
							goto out;
						}
					}
					if (chain & 1U)
						break;
				}
			}
		}
	}

	if (sysv_hash) {
		u32 hdr[2];
		u32 h, idx;
		unsigned long buckets_addr, chains_addr;

		if (!copy_from_user(hdr, (const void __user *)sysv_hash, sizeof(hdr)) &&
		    hdr[0] > 0 && hdr[0] < 65536 && hdr[1] < 65536) {
			h = sysv_hash_str(sym_name);
			buckets_addr = sysv_hash + 8;
			chains_addr = buckets_addr + (unsigned long)hdr[0] * 4;
			if (!copy_from_user(&idx,
					    (const void __user *)(buckets_addr + (h % hdr[0]) * 4),
					    sizeof(idx))) {
				for (i = 0; idx != 0 && idx < hdr[1] && i < 4096; i++) {
					struct elf32_sym sym;

					if (!copy_from_user(&sym,
							    (const void __user *)(symtab + idx * syment),
							    sizeof(sym)) &&
					    sym.st_shndx != SHN_UNDEF &&
					    sym.st_name < strsz &&
					    match_user_str(strtab + sym.st_name, sym_name)) {
						res = load_bias + sym.st_value;
						goto out;
					}
					if (copy_from_user(&idx,
							   (const void __user *)(chains_addr + idx * 4),
							   sizeof(idx)))
						break;
				}
			}
		}
	}

out:
	kfree(phdrs);
	return res;
}

static void remove_inject_ctx(struct nozygisk_inject_ctx *ctx)
{
	spin_lock(&nz_inject_lock);
	if (!list_empty(&ctx->list))
		list_del_init(&ctx->list);
	spin_unlock(&nz_inject_lock);
	atomic_dec(&nz_active_injects);
	kfree(ctx);
}

static void nozygisk_inject_task_work(struct callback_head *work)
{
	struct nozygisk_inject_ctx *ctx =
		container_of(work, struct nozygisk_inject_ctx, work);
	struct pt_regs *regs = task_pt_regs(current);
	unsigned long libdl_base, linker_base = 0;
	unsigned long dlopen_addr = 0, dlsym_addr = 0, caller_addr = 0;
	unsigned long stub_addr = 0;
	const struct cred *saved_cred;
	struct file *pinned_lib = NULL;
	struct file *lib_dup = NULL;
	int lib_fd = -1;
	char fd_path[64];
	const char entry_sym[] = "entry";
	u64 data_block[4];
	const void *stub_code;
	size_t stub_size;
	int err = 0;

	if (!current->mm || !nozygisk_is_enabled())
		goto fail_free;

	libdl_base = find_vma_by_basename(current->mm, "libdl.so");
	if (!libdl_base) {
		nz_err("libdl.so not found in pid %d\n", current->pid);
		goto fail_free;
	}

	if (ctx->is_64bit) {
		caller_addr = resolve_elf64_sym(libdl_base, "dlopen");
		dlsym_addr = resolve_elf64_sym(libdl_base, "dlsym");
		linker_base = find_vma_by_basename(current->mm, "linker64");
		if (linker_base) {
			unsigned long l_dlopen = resolve_elf64_sym(linker_base, "__loader_dlopen");
			unsigned long l_dlsym = resolve_elf64_sym(linker_base, "__loader_dlsym");
			if (l_dlopen && l_dlsym) {
				dlopen_addr = l_dlopen;
				dlsym_addr = l_dlsym;
			}
		}
	} else {
		caller_addr = resolve_elf32_sym(libdl_base, "dlopen");
		dlsym_addr = resolve_elf32_sym(libdl_base, "dlsym");
		linker_base = find_vma_by_basename(current->mm, "linker");
		if (linker_base) {
			unsigned long l_dlopen = resolve_elf32_sym(linker_base, "__loader_dlopen");
			unsigned long l_dlsym = resolve_elf32_sym(linker_base, "__loader_dlsym");
			if (l_dlopen && l_dlsym) {
				dlopen_addr = l_dlopen;
				dlsym_addr = l_dlsym;
			}
		}
	}

	if (!dlopen_addr)
		dlopen_addr = caller_addr;
	if (!caller_addr)
		caller_addr = libdl_base;

	if (!dlopen_addr || !dlsym_addr) {
		nz_err("failed to resolve dlopen/dlsym in pid %d (dlopen=%lx dlsym=%lx)\n",
		       current->pid, dlopen_addr, dlsym_addr);
		goto fail_free;
	}

	mutex_lock(&nz_state.lock);
	pinned_lib = ctx->is_64bit ? nz_state.lib64_file : nz_state.lib32_file;
	if (pinned_lib)
		get_file(pinned_lib);
	mutex_unlock(&nz_state.lock);

	if (!pinned_lib) {
		nz_err("libzygisk.so not registered for %s\n", ctx->is_64bit ? "64" : "32");
		goto fail_free;
	}

	lib_fd = get_unused_fd_flags(O_CLOEXEC);
	if (lib_fd < 0) {
		nz_err("get_unused_fd_flags failed in pid %d: %d\n", current->pid, lib_fd);
		goto fail_put_lib;
	}

	lib_dup = dentry_open(&pinned_lib->f_path, O_RDONLY, nz_state.kern_cred);
	if (IS_ERR(lib_dup)) {
		nz_err("dentry_open failed in pid %d: %ld\n", current->pid, PTR_ERR(lib_dup));
		put_unused_fd(lib_fd);
		lib_fd = -1;
		goto fail_put_lib;
	}
	fd_install(lib_fd, lib_dup);
	fput(pinned_lib);
	pinned_lib = NULL;

	/* Map RWX stub page under kernel credentials so SELinux never blocks execmem */
	saved_cred = override_creds(nz_state.kern_cred);
	stub_addr = vm_mmap(NULL, 0, PAGE_SIZE,
			    PROT_READ | PROT_WRITE | PROT_EXEC,
			    MAP_PRIVATE | MAP_ANONYMOUS, 0);
	revert_creds(saved_cred);

	if (IS_ERR_VALUE(stub_addr)) {
		nz_err("vm_mmap failed in pid %d: %ld\n", current->pid, (long)stub_addr);
		stub_addr = 0;
		goto fail_close_fd;
	}

	snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", lib_fd);
	if (ctx->is_64bit) {
		stub_code = nz_a64_stub;
		stub_size = sizeof(nz_a64_stub);
	} else {
		stub_code = nz_a32_stub;
		stub_size = sizeof(nz_a32_stub);
	}

	data_block[0] = (u64)dlopen_addr;
	data_block[1] = (u64)dlsym_addr;
	data_block[2] = ctx->is_tango ? 1ULL : 0ULL;
	data_block[3] = (u64)caller_addr;

	err |= copy_to_user((void __user *)stub_addr, stub_code, stub_size);
	err |= copy_to_user((void __user *)(stub_addr + 0x100), fd_path, strlen(fd_path) + 1);
	err |= copy_to_user((void __user *)(stub_addr + 0x200), entry_sym, sizeof(entry_sym));
	err |= copy_to_user((void __user *)(stub_addr + 0x240), data_block, sizeof(data_block));
	if (err) {
		nz_err("copy_to_user failed while writing stub in pid %d\n", current->pid);
		goto fail_munmap;
	}

	__flush_cache_user_range(stub_addr, stub_addr + PAGE_SIZE);

	/* Save complete user register state and redirect PC to our stub */
	ctx->saved_regs = *regs;
	ctx->stub_addr = stub_addr;
	ctx->lib_fd = lib_fd;
	ctx->executing_stub = true;

	regs->pc = stub_addr;
	if (ctx->is_64bit) {
		regs->sp = (ctx->saved_regs.sp - 16) & ~0xFULL;
	} else {
		regs->compat_sp = (ctx->saved_regs.compat_sp - 16) & ~0x7ULL;
		/* Stub uses ARM (A32) instructions, ensure Thumb bit is cleared */
		regs->pstate &= ~PSR_AA32_T_BIT;
	}

	nz_info("scheduled %s injection stub at 0x%lx (dlopen=0x%lx dlsym=0x%lx caller=0x%lx linker=0x%lx fd=%d) for pid %d\n",
		ctx->is_64bit ? "64-bit" : "32-bit", stub_addr, dlopen_addr, dlsym_addr,
		caller_addr, linker_base, lib_fd, current->pid);
	return;

fail_munmap:
	vm_munmap(stub_addr, PAGE_SIZE);
fail_close_fd:
	if (lib_fd >= 0)
		ksys_close(lib_fd);
fail_put_lib:
	if (pinned_lib)
		fput(pinned_lib);
fail_free:
	remove_inject_ctx(ctx);
}

int nozygisk_schedule_injection(struct task_struct *tsk, bool is_64bit, bool is_tango)
{
	struct nozygisk_inject_ctx *ctx;
	int err;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	INIT_LIST_HEAD(&ctx->list);
	ctx->tgid = tsk->tgid;
	ctx->mm = tsk->mm;
	ctx->is_64bit = is_64bit;
	ctx->is_tango = is_tango;
	ctx->lib_fd = -1;
	ctx->work.func = nozygisk_inject_task_work;

	spin_lock(&nz_inject_lock);
	list_add(&ctx->list, &nz_inject_ctxs);
	spin_unlock(&nz_inject_lock);
	atomic_inc(&nz_active_injects);

	err = task_work_add(tsk, &ctx->work, true);
	if (err) {
		nz_err("task_work_add failed for pid %d: %d\n", tsk->pid, err);
		remove_inject_ctx(ctx);
		return err;
	}

	ctx->work_queued = true;
	return 0;
}

long nozygisk_handle_inject_done(unsigned long status, unsigned long stub_addr)
{
	struct nozygisk_inject_ctx *ctx, *found = NULL;
	struct pt_regs *regs = task_pt_regs(current);
	long saved_ret;

	spin_lock(&nz_inject_lock);
	list_for_each_entry(ctx, &nz_inject_ctxs, list) {
		if (ctx->tgid == current->tgid && ctx->executing_stub &&
		    ctx->stub_addr == stub_addr) {
			found = ctx;
			list_del_init(&ctx->list);
			break;
		}
	}
	spin_unlock(&nz_inject_lock);

	if (!found)
		return -EINVAL;

	if (found->lib_fd >= 0)
		ksys_close(found->lib_fd);

	if (found->stub_addr)
		vm_munmap(found->stub_addr, PAGE_SIZE);

	/* Restore original registers; return saved x0 so syscall exit preserves it */
	saved_ret = (long)found->saved_regs.regs[0];
	*regs = found->saved_regs;

	nz_info("injection %s for pid %d (64bit=%d)\n",
		status == 0 ? "succeeded" : "failed", current->pid, found->is_64bit);

	atomic_dec(&nz_active_injects);
	kfree(found);

	return saved_ret;
}

void nozygisk_cleanup_inject_ctx(struct task_struct *tsk)
{
	struct nozygisk_inject_ctx *ctx, *tmp;

	if (likely(!atomic_read(&nz_active_injects)))
		return;

	spin_lock(&nz_inject_lock);
	list_for_each_entry_safe(ctx, tmp, &nz_inject_ctxs, list) {
		if (ctx->tgid == tsk->tgid) {
			list_del_init(&ctx->list);
			spin_unlock(&nz_inject_lock);
			task_work_cancel(tsk, nozygisk_inject_task_work);
			atomic_dec(&nz_active_injects);
			kfree(ctx);
			return;
		}
	}
	spin_unlock(&nz_inject_lock);
}
