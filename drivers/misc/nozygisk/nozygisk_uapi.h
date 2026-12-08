/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_NOZYGISK_H
#define _UAPI_LINUX_NOZYGISK_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#include <linux/types.h>
#endif

/*
 * Magic prctl() option for NoZygisk kernel <-> userspace IPC.
 * Positive 32-bit value avoids sign-extension differences on 32/64-bit compat.
 * ASCII: "NZYG"
 */
#define NOZYGISK_PRCTL_OPTION 0x4E5A5947
#define NOZYGISK_UAPI_VERSION 6 // same as KSU Uapi level

/* Limits */
#define NOZYGISK_MAX_MODULES     64
#define NOZYGISK_MAX_NAME_LEN    128
#define NOZYGISK_MAX_PATH_LEN    256
#define NOZYGISK_MAX_UMOUNT_PATHS 256

/* Process flags (matches Zygisk / ReZygisk ABI) */
#define NOZYGISK_FLAG_PROCESS_GRANTED_ROOT     (1U << 0)
#define NOZYGISK_FLAG_PROCESS_ON_DENYLIST      (1U << 1)
#define NOZYGISK_FLAG_PROCESS_IS_MANAGER       (1U << 27)
#define NOZYGISK_FLAG_PROCESS_ROOT_IS_KSU      (1U << 29)
#define NOZYGISK_FLAG_PROCESS_IS_FIRST_STARTED (1U << 31)

/* Config / Status flags */
#define NOZYGISK_CFG_ENABLED       (1U << 0)
#define NOZYGISK_CFG_TANGO_ENABLED (1U << 1)

/* Module registration flags */
#define NOZYGISK_MOD_ARCH_64 (1U << 0)
#define NOZYGISK_MOD_ARCH_32 (1U << 1)

/* prctl(NOZYGISK_PRCTL_OPTION, cmd, arg3, arg4, arg5) commands */
enum nozygisk_prctl_cmd {
	/* Admin / Helper commands (require root uid == 0) */
	NOZYGISK_CMD_PING = 1,
	NOZYGISK_CMD_SET_CONFIG = 2,
	NOZYGISK_CMD_REGISTER_LIB = 3,
	NOZYGISK_CMD_CLEAR_MODULES = 4,
	NOZYGISK_CMD_ADD_MODULE = 5,
	NOZYGISK_CMD_SET_KSU_STATE = 6,
	NOZYGISK_CMD_CLEAR_UMOUNT_PATHS = 7,
	NOZYGISK_CMD_ADD_UMOUNT_PATH = 8,
	NOZYGISK_CMD_GET_INFO = 9,

	/* Companion helper commands (require root uid == 0) */
	NOZYGISK_CMD_CLAIM_COMPANION = 16,
	NOZYGISK_CMD_WAIT_COMPANION = 17,

	/* Injected libzygisk.so / Zygote & child commands */
	NOZYGISK_CMD_ZYGOTE_INJECTED = 32,
	NOZYGISK_CMD_GET_PROCESS_FLAGS = 33,
	NOZYGISK_CMD_GET_MODULES_COUNT = 34,
	NOZYGISK_CMD_GET_MODULE_INFO = 35,
	NOZYGISK_CMD_GET_MODULE_FD = 36,
	NOZYGISK_CMD_GET_MODULE_DIR = 37,
	NOZYGISK_CMD_REMOVE_MODULE = 38,
	NOZYGISK_CMD_UMOUNT_MNT_NS = 39,
	NOZYGISK_CMD_CONNECT_COMPANION = 40,
	NOZYGISK_CMD_ZYGOTE_RESTART = 41,
	NOZYGISK_CMD_END_SPECIALIZE = 42,

	/* Internal kernel stub completion command */
	NOZYGISK_CMD_INJECT_DONE = 64,
};

struct nozygisk_config {
	__u32 version;
	__u32 flags;
	char companion64_path[NOZYGISK_MAX_PATH_LEN];
	char companion32_path[NOZYGISK_MAX_PATH_LEN];
};

struct nozygisk_lib_reg {
	__u32 is_64bit;
	__s32 lib_fd;
	char lib_path[NOZYGISK_MAX_PATH_LEN];
};

struct nozygisk_module_reg {
	__u32 arch_flags; /* NOZYGISK_MOD_ARCH_64 / NOZYGISK_MOD_ARCH_32 */
	__s32 so64_fd;
	__s32 so32_fd;
	__s32 dir_fd;
	char name[NOZYGISK_MAX_NAME_LEN];
	char so64_path[NOZYGISK_MAX_PATH_LEN];
	char so32_path[NOZYGISK_MAX_PATH_LEN];
	char dir_path[NOZYGISK_MAX_PATH_LEN];
};

struct nozygisk_ksu_state {
	__u32 manager_appid;
	__u32 allow_count;
	__u32 deny_count;
	__u64 allow_uids_ptr; /* __u32 array in userspace */
	__u64 deny_uids_ptr;  /* __u32 array in userspace */
};

struct nozygisk_umount_path {
	__u32 flags;
	char path[NOZYGISK_MAX_PATH_LEN];
};

struct nozygisk_info {
	__u32 uapi_version;
	__u32 config_flags;
	__u32 zygote64_injected;
	__u32 zygote32_injected;
	__s32 zygote64_pid;
	__s32 zygote32_pid;
	__u32 modules_count;
	__u32 reserved;
	char module_names[NOZYGISK_MAX_MODULES][NOZYGISK_MAX_NAME_LEN];
	__u32 module_arch_flags[NOZYGISK_MAX_MODULES];
};

struct nozygisk_module_query {
	__u32 index;
	__u32 is_64bit;
	__u32 active;
	__u32 reserved;
	char name[NOZYGISK_MAX_NAME_LEN];
};

struct nozygisk_companion_claim {
	__u64 req_id;
	__u32 module_index;
	__u32 is_64bit;
	__s32 lib_fd;
	__s32 sock_fd;
	char name[NOZYGISK_MAX_NAME_LEN];
};

#endif /* _UAPI_LINUX_NOZYGISK_H */
