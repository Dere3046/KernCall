// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/mutex.h>
#include <linux/delay.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/atomic.h>
#include <linux/timekeeping.h>
#include <linux/ptrace.h>
#include <linux/wait.h>
#include <asm/unistd.h>
#ifdef CONFIG_KERNSC_TP
#include <linux/compat.h>
#include <linux/percpu.h>
#include <linux/srcu.h>
#include <linux/thread_info.h>
#include <linux/tracepoint.h>
#endif

#include "hk.h"
#ifdef CONFIG_KERNSC_TP
#include "hk_kretprobe.h"
#endif
#include "hk_patch.h"
#ifdef CONFIG_KERNSC_REDIR
#include "hk_redir.h"
#endif
#include "sc.h"
#include "sc_slide.h"

#define SC_PATCH_MAX 16
#define SC_MSEC_NS 1000000UL
#define SC_TIER_CHECK_MASK 0x3ff
#define SC_TP_PROBE_MAX 64

enum sc_state {
	SC_STATE_IDLE = 0,
	SC_STATE_INIT,
	SC_STATE_READY,
	SC_STATE_EXIT
};

static atomic_t g_sc_state = ATOMIC_INIT(SC_STATE_IDLE);
static DEFINE_MUTEX(g_patch_lock);
static bool g_patch_closing;
static atomic_t g_sc_active = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(g_sc_wq);
static bool g_sc_closing;

static const struct sc_cfg *g_cfg;
static const struct sc_layout *g_layout;

static unsigned long *sys_call_table;
static unsigned long g_ni_addr;
static unsigned long g_ni_cfi;
static int g_slot = -1;
#ifdef CONFIG_KERNSC_TP
static int g_tp_slot = -1;
#endif

/*
 * the key is copied here at init, so the compare on the call path reads only
 * library owned memory and takes no lock, and so a call copies the key length
 * instead of the whole buffer
 */
static char g_key[SC_KEY_MAX];
static unsigned int g_key_len;

static struct {
	unsigned long nr;
	unsigned long orig;
	bool used;
} g_patches[SC_PATCH_MAX];

#ifdef CONFIG_KERNSC_REDIR
#define SC_REDIR_MAX 16

/*
 * one redirect. the table entry keeps its value, so what carries a call is the
 * breakpoint on the function the entry points at, and nr is only the name the
 * caller gave that function
 */
struct sc_redir_slot {
	unsigned long nr;
	unsigned long handler;
	sc_redir_fn fn;
	struct hk_redir redir;
	bool used;
};

static struct sc_redir_slot g_redirs[SC_REDIR_MAX];
#endif

struct sc_replay_sess {
	u64 sid;
	u64 nonce;
	u64 last_seq;
	u64 expire_ns;
	bool used;
};

static struct sc_replay_sess g_sessions[SC_REPLAY_SESS_MAX];
static DEFINE_SPINLOCK(g_replay_lock);
static atomic64_t g_nonce_seq = ATOMIC64_INIT(0);

struct sc_fd_perm {
	struct file *file;
	unsigned int perms;
	u64 expire_ns;
};

static struct sc_fd_perm g_fd_perms[SC_FD_PERM_MAX];
static DEFINE_SPINLOCK(g_fd_perm_lock);

static unsigned long resolve(const char *name)
{
	if (g_layout && g_layout->resolve)
		return g_layout->resolve(name);
	return 0;
}

int sc_safe_read(void *dst, const void *src, size_t sz)
{
	return copy_from_kernel_nofault(dst, src, sz);
}

/*
 * the write goes through the HooKern patch entry, which parks the other cores with
 * stop_machine and maps the page through the kernel's own fixmap slot, so a failed
 * write is reported instead of being written anyway. the default path reads the
 * entry back, because a table write that lands nowhere is the failure this channel
 * cannot see otherwise: the value the caller gets is the value the table holds
 */
static int (*g_patch_write)(void *addr, unsigned long val, void *priv);
static void *g_patch_priv;

static int sc_patch_write(void *addr, unsigned long val)
{
	const struct sc_cfg *cfg = READ_ONCE(g_cfg);

	if (g_patch_write) {
		return g_patch_write(addr, val, g_patch_priv);
	}
	if (cfg && cfg->write) {
		return hk_write_run(addr, &val, sizeof(val), cfg->write);
	}
	return hk_write_poke(addr, &val, sizeof(val));
}

static void sc_sync_exit(void)
{
	hk_wait_tasks_rcu();
	synchronize_rcu();
}

static int sc_hk_init(void)
{
	struct hk_cfg cfg = { .resolve = g_layout->resolve };
	int ret;

	ret = hk_init(&cfg);
	if (ret && ret != -EALREADY)
		return ret;
	return 0;
}

static bool sc_is_root(void)
{
	return uid_eq(current_euid(), GLOBAL_ROOT_UID);
}

static bool sc_perm_allowed(unsigned int perm, const struct pt_regs *regs,
			    const struct sc_cmd *ent)
{
	const struct sc_cfg *cfg = READ_ONCE(g_cfg);

	if (!cfg) {
		return false;
	}
	switch (perm) {
	case SC_PERM_ROOT:
		return sc_is_root();
	case SC_PERM_MANAGER:
		return cfg->is_manager && cfg->is_manager();
	case SC_PERM_ROOT_MANAGER:
		return sc_is_root() ||
		       (cfg->is_manager && cfg->is_manager());
	case SC_PERM_SU:
		if (cfg->is_manager && cfg->is_manager()) {
			return true;
		}
		return cfg->is_allow_uid &&
		       cfg->is_allow_uid(current_uid().val);
	case SC_PERM_DOMAIN:
		return cfg->is_domain && cfg->is_domain(current);
	case SC_PERM_ALWAYS:
		return true;
	case SC_PERM_CUSTOM:
		return ent && ent->perm_check &&
		       ent->perm_check(regs, cfg->priv);
	default:
		return false;
	}
}

static u64 sc_ttl_expire_ns(u64 now, unsigned long ttl_ms)
{
	if (!ttl_ms) {
		return 0;
	}
	if ((u64)ttl_ms > (U64_MAX - now) / SC_MSEC_NS) {
		return U64_MAX;
	}
	return now + (u64)ttl_ms * SC_MSEC_NS;
}

int sc_fd_perm_grant(struct file *file, unsigned int perms,
		     unsigned long ttl_ms)
{
	struct file *drop;
	unsigned long flags;
	u64 expire_ns;
	u64 now;
	int free_slot = -1;
	int i;

	if (!file || !perms)
		return -EINVAL;
	now = ktime_get_ns();
	expire_ns = sc_ttl_expire_ns(now, ttl_ms);

	spin_lock_irqsave(&g_fd_perm_lock, flags);
	for (i = 0; i < SC_FD_PERM_MAX; i++) {
		if (g_fd_perms[i].file == file) {
			g_fd_perms[i].perms = perms;
			g_fd_perms[i].expire_ns = expire_ns;
			spin_unlock_irqrestore(&g_fd_perm_lock, flags);
			return 0;
		}
		if (free_slot < 0 && !g_fd_perms[i].file)
			free_slot = i;
	}
	if (free_slot < 0) {
		for (i = 0; i < SC_FD_PERM_MAX; i++) {
			if (g_fd_perms[i].expire_ns &&
			    now >= g_fd_perms[i].expire_ns) {
				free_slot = i;
				break;
			}
		}
	}
	if (free_slot < 0) {
		spin_unlock_irqrestore(&g_fd_perm_lock, flags);
		return -ENOSPC;
	}
	drop = g_fd_perms[free_slot].file;
	get_file(file);
	g_fd_perms[free_slot].file = file;
	g_fd_perms[free_slot].perms = perms;
	g_fd_perms[free_slot].expire_ns = expire_ns;
	spin_unlock_irqrestore(&g_fd_perm_lock, flags);
	if (drop) {
		fput(drop);
	}
	return 0;
}

unsigned int sc_fd_perm_get(struct file *file)
{
	unsigned long flags;
	unsigned int perms = 0;
	u64 now;
	int i;

	if (!file)
		return 0;

	now = ktime_get_ns();
	spin_lock_irqsave(&g_fd_perm_lock, flags);
	for (i = 0; i < SC_FD_PERM_MAX; i++) {
		if (g_fd_perms[i].file != file)
			continue;
		if (g_fd_perms[i].expire_ns &&
		    now >= g_fd_perms[i].expire_ns)
			g_fd_perms[i].perms = 0;
		perms = g_fd_perms[i].perms;
		break;
	}
	spin_unlock_irqrestore(&g_fd_perm_lock, flags);
	return perms;
}

/* fput releases a reference and can sleep, so it stays out of the lock */
static void sc_fd_perm_take(int idx, struct file *file)
{
	struct file *drop;
	unsigned long flags;

	spin_lock_irqsave(&g_fd_perm_lock, flags);
	drop = NULL;
	if (!file || g_fd_perms[idx].file == file) {
		drop = g_fd_perms[idx].file;
		g_fd_perms[idx].file = NULL;
		g_fd_perms[idx].perms = 0;
		g_fd_perms[idx].expire_ns = 0;
	}
	spin_unlock_irqrestore(&g_fd_perm_lock, flags);

	if (drop) {
		fput(drop);
	}
}

void sc_fd_perm_clear(struct file *file)
{
	int i;

	if (!file)
		return;
	for (i = 0; i < SC_FD_PERM_MAX; i++)
		sc_fd_perm_take(i, file);
}

static unsigned int sc_fd_perms_at(const struct pt_regs *regs,
				   unsigned char arg)
{
	struct file *file;
	unsigned int perms;

	if (!arg || arg > SC_ARG_MAX) {
		return 0;
	}
	if (regs->regs[arg] > INT_MAX) {
		return 0;
	}
	/* fget is used instead of fdget, struct fd is opaque since 6.12 */
	file = fget((unsigned int)regs->regs[arg]);
	if (!file) {
		return 0;
	}
	perms = sc_fd_perm_get(file);
	fput(file);
	return perms;
}

static u64 sc_replay_sid(const struct pt_regs *regs)
{
	const struct sc_cfg *cfg = READ_ONCE(g_cfg);

	if (!cfg) {
		return 0;
	}
	if (cfg->replay_sid) {
		return cfg->replay_sid(regs, cfg->priv);
	}
	return (u64)task_tgid_nr(current);
}

int sc_replay_open(u64 sid, u64 nonce)
{
	const struct sc_cfg *cfg = READ_ONCE(g_cfg);
	unsigned long flags;
	u64 expire_ns;
	u64 now;
	int slot = -1;
	int i;

	if (!nonce) {
		return -EINVAL;
	}
	if (!cfg) {
		return -ENODEV;
	}

	now = ktime_get_ns();
	expire_ns = sc_ttl_expire_ns(now, cfg->replay_ttl_ms);

	spin_lock_irqsave(&g_replay_lock, flags);
	for (i = 0; i < SC_REPLAY_SESS_MAX; i++) {
		if (g_sessions[i].used && g_sessions[i].sid == sid) {
			slot = i;
			break;
		}
		if (slot < 0 && !g_sessions[i].used)
			slot = i;
	}
	if (slot < 0) {
		for (i = 0; i < SC_REPLAY_SESS_MAX; i++) {
			if (g_sessions[i].expire_ns &&
			    now >= g_sessions[i].expire_ns) {
				slot = i;
				break;
			}
		}
	}
	if (slot < 0) {
		spin_unlock_irqrestore(&g_replay_lock, flags);
		return -ENOSPC;
	}
	g_sessions[slot].sid = sid;
	g_sessions[slot].nonce = nonce;
	g_sessions[slot].last_seq = 0;
	g_sessions[slot].expire_ns = expire_ns;
	g_sessions[slot].used = true;
	spin_unlock_irqrestore(&g_replay_lock, flags);
	return 0;
}

void sc_replay_close(u64 sid)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&g_replay_lock, flags);
	for (i = 0; i < SC_REPLAY_SESS_MAX; i++) {
		if (g_sessions[i].used && g_sessions[i].sid == sid) {
			g_sessions[i].used = false;
			break;
		}
	}
	spin_unlock_irqrestore(&g_replay_lock, flags);
}

/* the sequence has to move forward, a repeat or a reorder is a replay */
static int sc_replay_verify(const struct pt_regs *regs)
{
	unsigned long flags;
	u64 sid = sc_replay_sid(regs);
	u64 nonce = regs->regs[SC_ARG_NONCE];
	u64 seq = regs->regs[SC_ARG_SEQ];
	u64 now;
	int ret = -EACCES;
	int i;

	if (!nonce || !seq)
		return -EACCES;

	now = ktime_get_ns();
	spin_lock_irqsave(&g_replay_lock, flags);
	for (i = 0; i < SC_REPLAY_SESS_MAX; i++) {
		if (!g_sessions[i].used || g_sessions[i].sid != sid)
			continue;
		if (g_sessions[i].expire_ns && now >= g_sessions[i].expire_ns) {
			g_sessions[i].used = false;
			break;
		}
		if (g_sessions[i].nonce == nonce && seq > g_sessions[i].last_seq) {
			g_sessions[i].last_seq = seq;
			ret = 0;
		}
		break;
	}
	spin_unlock_irqrestore(&g_replay_lock, flags);
	return ret;
}

static long sc_cmd_hello(const struct pt_regs *regs, void *priv)
{
	return SC_MAGIC;
}

/*
 * the nonce only has to be unpredictable to a caller that does not hold the
 * key, and such a caller cannot reach the command anyway. the monotonic clock,
 * a per boot counter and the caller pid are mixed instead of pulling in a
 * random primitive as another resolver dependency
 */
static u64 sc_nonce_next(void)
{
	u64 seq = (u64)atomic64_inc_return(&g_nonce_seq);
	u64 n = (ktime_get_ns() * SC_NONCE_MULT) ^ (seq << 17) ^
		((u64)task_tgid_nr(current) << 33);

	return n ? n : 1;
}

static long sc_cmd_session(const struct pt_regs *regs, void *priv)
{
	const struct sc_cfg *cfg = READ_ONCE(g_cfg);
	u64 __user *out = (u64 __user *)regs->regs[SC_ARG_NONCE];
	u64 sid;
	u64 nonce;

	if (!cfg || !cfg->replay_enable) {
		return -ENOSYS;
	}
	sid = sc_replay_sid(regs);
	nonce = sc_nonce_next();
	if (!out || copy_to_user(out, &nonce, sizeof(nonce))) {
		return -EFAULT;
	}
	return sc_replay_open(sid, nonce);
}

static long sc_cmd_batch(const struct pt_regs *regs, void *priv)
{
	return sc_batch_run(regs);
}

static const struct sc_cmd sc_builtin_cmds[] = {
	{
		.cmd = SC_CMD_HELLO,
		.name = "HELLO",
		.handler = sc_cmd_hello,
		.perm = SC_PERM_ROOT,
		.no_replay = true,
		.read_only = true,
	},
	{
		.cmd = SC_CMD_SESSION,
		.name = "SESSION",
		.handler = sc_cmd_session,
		.perm = SC_PERM_ROOT,
		.no_replay = true,
	},
	{
		.cmd = SC_CMD_BATCH,
		.name = "BATCH",
		.handler = sc_cmd_batch,
		.perm = SC_PERM_ROOT_MANAGER,
	},
};

static const struct sc_cmd *sc_cmd_lookup(const struct sc_cfg *cfg,
					  unsigned long cmd)
{
	const struct sc_cmd *cmds;
	unsigned int ncmds;
	unsigned int i;

	BUILD_BUG_ON(SC_CMD_SESSION - SC_CMD_HELLO != 1);
	BUILD_BUG_ON(SC_CMD_BATCH - SC_CMD_SESSION != 1);
	BUILD_BUG_ON(ARRAY_SIZE(sc_builtin_cmds) !=
		     SC_CMD_BATCH - SC_CMD_HELLO + 1);
	if (cmd >= SC_CMD_HELLO && cmd <= SC_CMD_BATCH) {
		return &sc_builtin_cmds[cmd - SC_CMD_HELLO];
	}

	cmds = cfg->cmds;
	ncmds = cfg->ncmds;
	for (i = 0; cmds && i < ncmds; i++) {
		if (cmds[i].cmd == cmd) {
			return &cmds[i];
		}
	}
	return NULL;
}

/*
 * a read only entry that also carries the no replay mark is idempotent: a
 * repeat of it changes nothing. without an fd capability it needs neither a
 * session nor a lock or allocation on the call path
 */
static bool sc_cmd_fast(const struct sc_cmd *ent)
{
	return ent->read_only && ent->no_replay && !ent->fd_arg;
}

static long sc_cmd_call(const struct sc_cmd *ent, const struct pt_regs *regs)
{
	const struct sc_cfg *cfg = READ_ONCE(g_cfg);

	if (!cfg) {
		return -ENODEV;
	}
	if (!ent->handler) {
		return -ENOSYS;
	}
	return ent->handler(regs, cfg->priv);
}

/*
 * nested is a command of a batch: the request it belongs to already passed
 * the replay guard, so the entries are not checked one by one
 */
static long sc_cmd_dispatch(const struct pt_regs *regs, unsigned long cmd,
			    bool nested)
{
	const struct sc_cfg *cfg = READ_ONCE(g_cfg);
	const struct sc_cmd *ent;
	unsigned int fd_perms;
	int ret;

	if (!cfg) {
		return -ENODEV;
	}
	ent = sc_cmd_lookup(cfg, cmd);
	if (!ent) {
		if (!sc_is_root()) {
			return -EPERM;
		}
		if (cfg->dispatch) {
			return cfg->dispatch((long)cmd, regs, cfg->priv);
		}
		return -ENOSYS;
	}

	/* a batch inside a batch multiplies the fan out and the stack use */
	if (nested && ent->cmd == SC_CMD_BATCH) {
		return -EINVAL;
	}
	if (ent->perm >= SC_PERM_MAX) {
		return -EPERM;
	}

	if (sc_cmd_fast(ent)) {
		if (!sc_perm_allowed(ent->perm, regs, ent))
			return -EPERM;
		return sc_cmd_call(ent, regs);
	}

	if (!sc_perm_allowed(ent->perm, regs, ent)) {
		if (!ent->fd_arg)
			return -EPERM;
		fd_perms = sc_fd_perms_at(regs, ent->fd_arg);
		if (!(fd_perms & SC_FD_PERM(ent->perm)))
			return -EPERM;
	}

	if (cfg->replay_enable && !ent->no_replay && !nested) {
		ret = sc_replay_verify(regs);
		if (ret)
			return ret;
	}

	return sc_cmd_call(ent, regs);
}

/*
 * the batch runs every entry and reports one return code per entry, a failing
 * entry does not stop the ones behind it: a batch is a polling primitive and
 * the per entry codes are the point of it. the whole descriptor is copied in
 * and out inside this call, no user pointer is kept
 */
long sc_batch_run(const struct pt_regs *regs)
{
	struct sc_batch __user *ubatch;
	struct sc_batch batch;
	struct pt_regs scratch;
	unsigned long count;
	unsigned long i;
	unsigned long k;
	long done = 0;

	if (!regs) {
		return -EINVAL;
	}
	if (!READ_ONCE(g_cfg)) {
		return -ENODEV;
	}
	ubatch = (struct sc_batch __user *)regs->regs[SC_ARG_BATCH];
	if (!ubatch) {
		return -EINVAL;
	}
	if (get_user(count, &ubatch->count)) {
		return -EFAULT;
	}
	if (!count || count > SC_BATCH_MAX) {
		return -EINVAL;
	}
	if (copy_from_user(batch.entry, &ubatch->entry[0],
			   count * sizeof(struct sc_batch_entry))) {
		return -EFAULT;
	}

	/* only the key and arguments are meaningful for an entry */
	memset(&scratch, 0, sizeof(scratch));
	scratch.regs[SC_ARG_KEY] = regs->regs[SC_ARG_KEY];

	for (i = 0; i < count; i++) {
		if (fatal_signal_pending(current)) {
			break;
		}
		scratch.regs[SC_ARG_CMD] = (unsigned long)batch.entry[i].cmd;
		for (k = 0; k < SC_BATCH_ARGS; k++) {
			scratch.regs[SC_ARG_ARG0 + k] = batch.entry[i].arg[k];
		}
		batch.ret[i] = sc_cmd_dispatch(&scratch, batch.entry[i].cmd,
					       true);
		done++;
	}
	for (; i < count; i++) {
		batch.ret[i] = -EINTR;
	}

	if (copy_to_user(&ubatch->ret[0], batch.ret, count * sizeof(long))) {
		return -EFAULT;
	}
	return done;
}

static long sc_handler(const struct pt_regs *regs)
{
	const char __user *key_ptr;
	char kbuf[SC_KEY_MAX];
	unsigned int key_len;
	long ret = -ENOSYS;
	long len;

	atomic_inc(&g_sc_active);
	/* count calls before checking for teardown */
	smp_mb__after_atomic();
	if (unlikely(READ_ONCE(g_sc_closing)) || !smp_load_acquire(&g_cfg)) {
		goto out;
	}

	key_len = READ_ONCE(g_key_len);
	key_ptr = (const char __user *)regs->regs[SC_ARG_KEY];
	len = strncpy_from_user(kbuf, key_ptr, key_len + 1);
	if (len < 0) {
		ret = -EFAULT;
		goto out;
	}
	if ((unsigned int)len != key_len || memcmp(kbuf, g_key, key_len)) {
		ret = -EACCES;
		goto out;
	}

	ret = sc_cmd_dispatch(regs, (unsigned long)regs->regs[SC_ARG_CMD],
			      false);
out:
	if (atomic_dec_and_test(&g_sc_active) &&
	    unlikely(READ_ONCE(g_sc_closing))) {
		wake_up_all(&g_sc_wq);
	}
	return ret;
}

static bool sc_slot_busy_locked(unsigned long nr)
{
	int i;

	for (i = 0; i < SC_PATCH_MAX; i++) {
		if (g_patches[i].used && g_patches[i].nr == nr) {
			return true;
		}
	}
#ifdef CONFIG_KERNSC_REDIR
	for (i = 0; i < SC_REDIR_MAX; i++) {
		if (g_redirs[i].used && g_redirs[i].nr == nr) {
			return true;
		}
	}
#endif
	return false;
}

static int sc_scan_free_slot(int skip_nr)
{
	unsigned long *sct;
	unsigned long v;
	int slot = -1;
	int i;

	mutex_lock(&g_patch_lock);
	sct = READ_ONCE(sys_call_table);
	if (!sct) {
		goto out;
	}
	for (i = 0; i < __NR_syscalls; i++) {
		if (i == skip_nr || sc_slot_busy_locked(i)) {
			continue;
		}
		if (sc_safe_read(&v, &sct[i], sizeof(v))) {
			continue;
		}
		if (v == g_ni_addr || (g_ni_cfi && v == g_ni_cfi)) {
			slot = i;
			break;
		}
	}
out:
	mutex_unlock(&g_patch_lock);
	return slot;
}

static int find_slot_scan(void)
{
	return sc_scan_free_slot(-1);
}

static int find_slot_inner(void)
{
	if (g_cfg->find_slot) {
		return g_cfg->find_slot();
	}
	if (g_layout && g_layout->find_slot) {
		return g_layout->find_slot();
	}
	return find_slot_scan();
}

#ifdef CONFIG_KERNSC_DISCOVER
unsigned long sc_table_addr(void)
{
	return (unsigned long)READ_ONCE(sys_call_table);
}

unsigned long sc_entry(unsigned long nr)
{
	unsigned long *sct = READ_ONCE(sys_call_table);
	unsigned long val;

	if (!sct || nr >= __NR_syscalls) {
		return 0;
	}
	if (sc_safe_read(&val, &sct[nr], sizeof(val))) {
		return 0;
	}
	return val;
}

int sc_find_slot_scan(void)
{
	return find_slot_scan();
}
#endif

static int patch_slot_internal(unsigned long nr, unsigned long handler,
			       unsigned long *orig_out, bool allow_init)
{
	unsigned long *sct;
	unsigned long orig;
	int free_idx = -1;
	int ret;
	int i;

	if (nr >= __NR_syscalls || !handler) {
		return -EINVAL;
	}
	mutex_lock(&g_patch_lock);
	if (g_patch_closing ||
	    (!allow_init && atomic_read(&g_sc_state) != SC_STATE_READY)) {
		ret = -ENODEV;
		goto out;
	}
	sct = READ_ONCE(sys_call_table);
	ret = -ENODATA;
	if (!sct) {
		goto out;
	}
	ret = -EFAULT;
	if (sc_safe_read(&orig, &sct[nr], sizeof(orig))) {
		goto out;
	}
	ret = -EEXIST;
	if (sc_slot_busy_locked(nr)) {
		goto out;
	}
	for (i = 0; i < SC_PATCH_MAX; i++) {
		if (!g_patches[i].used) {
			free_idx = i;
			break;
		}
	}
	ret = -ENOSPC;
	if (free_idx < 0) {
		goto out;
	}
	ret = sc_patch_write(&sct[nr], handler);
	if (ret) {
		goto out;
	}
	g_patches[free_idx].nr = nr;
	g_patches[free_idx].orig = orig;
	g_patches[free_idx].used = true;
	if (orig_out) {
		*orig_out = orig;
	}
out:
	mutex_unlock(&g_patch_lock);
	return ret;
}

static int unpatch_slot_internal(unsigned long nr, bool internal)
{
	unsigned long *sct;
	int slot;
	int ret = 0;
	int i;

	mutex_lock(&g_patch_lock);
	if (!internal) {
		slot = READ_ONCE(g_slot);
		if (slot >= 0 && nr == (unsigned long)slot) {
			goto out;
		}
#ifdef CONFIG_KERNSC_TP
		slot = READ_ONCE(g_tp_slot);
		if (slot >= 0 && nr == (unsigned long)slot) {
			goto out;
		}
#endif
	}
	sct = READ_ONCE(sys_call_table);
	if (!sct) {
		goto out;
	}
	for (i = 0; i < SC_PATCH_MAX; i++) {
		if (g_patches[i].used && g_patches[i].nr == nr) {
			ret = sc_patch_write(&sct[nr], g_patches[i].orig);
			if (ret) {
				pr_warn("[kerncall] patch nr=%lu not taken back %d\n",
					nr, ret);
				ret = ret < 0 ? ret : -EIO;
				break;
			}
			g_patches[i].used = false;
			ret = 1;
			break;
		}
	}
out:
	mutex_unlock(&g_patch_lock);
	return ret;
}

static unsigned int sc_patches_pending(void)
{
	unsigned int pending = 0;
	int i;

	mutex_lock(&g_patch_lock);
	for (i = 0; i < SC_PATCH_MAX; i++) {
		if (g_patches[i].used) {
			pending++;
		}
	}
	mutex_unlock(&g_patch_lock);
	return pending;
}

static unsigned int sc_redirs_pending(void)
{
#ifdef CONFIG_KERNSC_REDIR
	unsigned int pending = 0;
	int i;

	mutex_lock(&g_patch_lock);
	for (i = 0; i < SC_REDIR_MAX; i++) {
		if (g_redirs[i].used) {
			pending++;
		}
	}
	mutex_unlock(&g_patch_lock);
	return pending;
#else
	return 0;
#endif
}

#ifdef CONFIG_KERNSC_PATCH
int sc_patch(unsigned long nr, unsigned long handler, unsigned long *orig_out)
{
	return patch_slot_internal(nr, handler, orig_out, false);
}

void sc_unpatch(unsigned long nr)
{
	(void)unpatch_slot_internal(nr, false);
}
#endif

#if defined(CONFIG_KERNSC_TP) || defined(CONFIG_KERNSC_REDIR)
/* avoid the const sys_call_table declared in asm/syscall.h */
typedef long (*syscall_fn_t)(const struct pt_regs *regs);

/*
 * call what the entry of nr points at. every route that has to reach the original
 * reads the entry here and keeps no copy, so a slot another writer moved is
 * answered with what it holds now
 */
static __nocfi noinline long sc_call_entry(unsigned long nr,
					   const struct pt_regs *regs)
{
	unsigned long *sct = READ_ONCE(sys_call_table);
	unsigned long orig;
	syscall_fn_t fn;

	if (nr >= __NR_syscalls) {
		return -EINVAL;
	}
	if (!sct) {
		return -ENODATA;
	}
	if (sc_safe_read(&orig, &sct[nr], sizeof(orig))) {
		return -EFAULT;
	}
	if (!orig) {
		return -ENODATA;
	}
	fn = (syscall_fn_t)orig;
	return fn(regs);
}
#endif

#ifdef CONFIG_KERNSC_REDIR
static struct sc_redir_slot *redir_find(unsigned long nr)
{
	int i;

	for (i = 0; i < SC_REDIR_MAX; i++) {
		if (!READ_ONCE(g_redirs[i].used)) {
			continue;
		}
		/* pair with the slot publication */
		smp_rmb();
		if (READ_ONCE(g_redirs[i].nr) == nr) {
			return &g_redirs[i];
		}
	}
	return NULL;
}

int sc_redir(unsigned long nr, sc_redir_fn fn, unsigned long *orig_out)
{
	struct sc_redir_slot *slot = NULL;
	unsigned long *sct;
	unsigned long handler;
	int i;
	int ret;

	mutex_lock(&g_patch_lock);
	if (g_patch_closing || atomic_read(&g_sc_state) != SC_STATE_READY) {
		ret = -ENODEV;
		goto out;
	}
	sct = READ_ONCE(sys_call_table);
	ret = -ENODATA;
	if (!sct) {
		goto out;
	}
	ret = -EINVAL;
	if (!fn || nr >= __NR_syscalls) {
		goto out;
	}
	ret = -EFAULT;
	if (sc_safe_read(&handler, &sct[nr], sizeof(handler))) {
		goto out;
	}
	ret = -ENODATA;
	if (!handler) {
		goto out;
	}
	ret = -EEXIST;
	if (sc_slot_busy_locked(nr)) {
		goto out;
	}

	for (i = 0; i < SC_REDIR_MAX; i++) {
		if (!g_redirs[i].used) {
			if (!slot) {
				slot = &g_redirs[i];
			}
			continue;
		}
		/* entries sharing one handler take only one redirect */
		if (g_redirs[i].handler == handler) {
			goto out;
		}
	}
	ret = -ENOSPC;
	if (!slot) {
		goto out;
	}

	memset(&slot->redir, 0, sizeof(slot->redir));
	slot->fn = fn;
	slot->handler = handler;
	WRITE_ONCE(slot->nr, nr);
	/* publish before a redirected call can leave */
	smp_wmb();
	WRITE_ONCE(slot->used, true);
	ret = hk_redir_install_at(&slot->redir, handler, (unsigned long)fn,
				  HK_REDIR_KPROBE);
	if (ret) {
		WRITE_ONCE(slot->used, false);
		slot->fn = NULL;
		slot->handler = 0;
		goto out;
	}
	if (orig_out) {
		*orig_out = handler;
	}
	pr_info("[kerncall] redirect nr=%lu handler=0x%lx\n", nr, handler);
out:
	mutex_unlock(&g_patch_lock);
	return ret;
}

void sc_unredir(unsigned long nr)
{
	struct sc_redir_slot *slot;
	int ret;

	mutex_lock(&g_patch_lock);
	slot = redir_find(nr);
	if (!slot) {
		goto out;
	}

	ret = hk_redir_remove(&slot->redir);
	if (ret) {
		/* keep the slot for a later remove */
		pr_warn("[kerncall] redirect nr=%lu not taken back %d\n", nr, ret);
		goto out;
	}
	WRITE_ONCE(slot->used, false);
	slot->fn = NULL;
	slot->handler = 0;
out:
	mutex_unlock(&g_patch_lock);
}

bool sc_redir_hooked(unsigned long nr)
{
	return redir_find(nr) != NULL;
}

void sc_redir_leave(unsigned long nr)
{
	struct sc_redir_slot *slot = redir_find(nr);

	if (slot && READ_ONCE(slot->redir.live)) {
		hk_redir_leave(&slot->redir);
	}
}

long sc_redir_orig(unsigned long nr, const struct pt_regs *regs)
{
	return sc_call_entry(nr, regs);
}
#endif

#ifdef CONFIG_KERNSC_TP
#define TP_ORIG_NR(r) ((r)->regs[8])

typedef void (*srcu_sync_fn)(struct srcu_struct *sp);
typedef void (*tasks_trace_sync_fn)(void);

static sc_tp_hook_fn sc_tp_hooks[__NR_syscalls];
static atomic_t g_tp_active = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(g_tp_wq);
static bool g_tp_stopping;
static DEFINE_SPINLOCK(g_tp_hook_lock);
static struct tracepoint *g_tp_sys_enter;
static struct tracepoint *g_tp_sys_exit;
static bool g_tp_mark_all = true;
static void (*g_tp_mark_cb)(struct task_struct *p, bool on);
static void (*g_tp_on_enter)(int id, struct pt_regs *regs);

static unsigned int g_tp_tier_mask = SC_TP_TIER_ALL;
static unsigned int (*g_tp_tier_cb)(const struct task_struct *p, void *priv);
static int g_tp_reg_count;
static bool g_tp_foreign;
static bool g_tp_registered;
static DEFINE_PER_CPU(unsigned int, g_tp_tier_check);
static DEFINE_SPINLOCK(g_tp_reg_lock);
static struct hk_kretprobe g_tp_reg_probe;
static struct hk_kretprobe g_tp_unreg_probe;
static unsigned long g_tp_stub;

static int find_slot_for_tp(void)
{
	return sc_scan_free_slot(READ_ONCE(g_slot));
}

/*
 * a live tracepoint array detects users that join while syscall_regfunc
 * stays enabled
 */
static int tp_probe_count_of(struct tracepoint *tp)
{
	struct tracepoint_func *funcs;
	void *fn;
	int count = 0;
	int i;

	if (!tp) {
		return 0;
	}

	/* no resolver call here, this also runs from kretprobe context */
	rcu_read_lock();
	funcs = rcu_dereference_raw(tp->funcs);
	for (i = 0; funcs && i < SC_TP_PROBE_MAX; i++) {
		if (sc_safe_read(&fn, &funcs[i].func, sizeof(fn)) || !fn) {
			break;
		}
		if ((unsigned long)fn == g_tp_stub) {
			continue;
		}
		count++;
	}
	rcu_read_unlock();
	return count;
}

static int tp_probe_count(void)
{
	return tp_probe_count_of(READ_ONCE(g_tp_sys_enter));
}

static bool tp_foreign_now(void)
{
	if (tp_probe_count() > 1 ||
	    tp_probe_count_of(READ_ONCE(g_tp_sys_exit)) > 0) {
		WRITE_ONCE(g_tp_foreign, true);
	}
	return READ_ONCE(g_tp_foreign);
}

static bool tp_tier_match(struct task_struct *p)
{
	const struct sc_cfg *cfg = READ_ONCE(g_cfg);

	if (!cfg) {
		return false;
	}
	if (!g_tp_tier_cb) {
		return true;
	}
	return (g_tp_tier_cb(p, cfg->priv) & g_tp_tier_mask) != 0;
}

static void tp_mark_proc(struct task_struct *p, bool on, bool all)
{
	if (on && !all) {
		on = tp_tier_match(p);
	}
	if (g_tp_mark_cb) {
		g_tp_mark_cb(p, on);
		return;
	}
	if (on) {
		set_tsk_thread_flag(p, TIF_SYSCALL_TRACEPOINT);
	} else {
		clear_tsk_thread_flag(p, TIF_SYSCALL_TRACEPOINT);
	}
}

static void tp_mark_processes(bool on)
{
	struct task_struct *p, *t;
	bool all;

	all = !g_tp_tier_cb || tp_foreign_now();

	if (!g_tp_mark_all) {
		tp_mark_proc(current, on, all);
		return;
	}
	rcu_read_lock();
	for_each_process_thread(p, t) {
		tp_mark_proc(t, on, all);
	}
	rcu_read_unlock();
}

/*
 * a tracepoint user can join after syscall_regfunc runs, so check both syscall
 * tracepoints occasionally and stop after detecting one
 */
static void tp_check_foreign(void)
{
	if (!g_tp_tier_cb || READ_ONCE(g_tp_foreign)) {
		return;
	}
	if ((this_cpu_inc_return(g_tp_tier_check) & SC_TIER_CHECK_MASK) !=
	    SC_TIER_CHECK_MASK) {
		return;
	}
	if (tp_probe_count() <= 1 &&
	    tp_probe_count_of(READ_ONCE(g_tp_sys_exit)) == 0) {
		return;
	}
	WRITE_ONCE(g_tp_foreign, true);
	tp_mark_processes(true);
}

static int tp_regfunc_probe(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long flags;

	spin_lock_irqsave(&g_tp_reg_lock, flags);
	if (g_tp_reg_count >= 1) {
		g_tp_foreign = true;
	}
	g_tp_reg_count++;
	spin_unlock_irqrestore(&g_tp_reg_lock, flags);

	tp_mark_processes(true);
	return 0;
}

static int tp_unregfunc_probe(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long flags;
	bool left;

	spin_lock_irqsave(&g_tp_reg_lock, flags);
	if (g_tp_reg_count > 0) {
		g_tp_reg_count--;
	}
	left = g_tp_reg_count > 0;
	if (!left) {
		g_tp_foreign = false;
	}
	spin_unlock_irqrestore(&g_tp_reg_lock, flags);

	tp_mark_processes(left);
	return 0;
}

static void tp_probe_remove(void)
{
	hk_kretprobe_remove(&g_tp_reg_probe);
	hk_kretprobe_remove(&g_tp_unreg_probe);
}

static long sc_tp_dispatcher(const struct pt_regs *regs)
{
	sc_tp_hook_fn fn;
	long ret = -ENOSYS;
	int orig_nr;
	int slot;

	atomic_inc(&g_tp_active);
	/* count calls before checking for teardown */
	smp_mb__after_atomic();
	slot = READ_ONCE(g_tp_slot);
	if (!regs || slot < 0 || regs->syscallno != slot) {
		goto out;
	}

	orig_nr = (int)TP_ORIG_NR(regs);
	if ((unsigned int)orig_nr >= __NR_syscalls || orig_nr == slot) {
		goto out;
	}

	((struct pt_regs *)regs)->syscallno = orig_nr;
	((struct pt_regs *)regs)->regs[8] = orig_nr;

	fn = READ_ONCE(g_tp_stopping) ? NULL : READ_ONCE(sc_tp_hooks[orig_nr]);
	if (fn) {
		ret = fn(orig_nr, regs);
	} else {
		ret = sc_call_entry((unsigned long)orig_nr, regs);
	}
out:
	if (atomic_dec_and_test(&g_tp_active) &&
	    unlikely(READ_ONCE(g_tp_stopping))) {
		wake_up_all(&g_tp_wq);
	}
	return ret;
}

static void sc_tp_sys_enter(void *data, struct pt_regs *regs, long id)
{
	void (*on_enter)(int id, struct pt_regs *regs);
	int slot = READ_ONCE(g_tp_slot);

	if (!regs || (unsigned long)id >= __NR_syscalls) {
		return;
	}
	if (unlikely(is_compat_task())) {
		return;
	}
	if (slot < 0 || READ_ONCE(g_tp_stopping)) {
		return;
	}

	tp_check_foreign();

	on_enter = READ_ONCE(g_tp_on_enter);
	if (on_enter) {
		on_enter(id, regs);
	}

	if (id == slot) {
		return;
	}
	if (!READ_ONCE(sc_tp_hooks[id])) {
		return;
	}

	regs->regs[8] = id;
	regs->syscallno = slot;
}

int sc_tp_register(int nr, sc_tp_hook_fn fn)
{
	unsigned long flags;
	int ret = 0;

	if (nr < 0 || nr >= __NR_syscalls) {
		return -EINVAL;
	}
	if (nr == __NR_exit || nr == __NR_exit_group) {
		return -EINVAL;
	}
	if (!fn) {
		return -EINVAL;
	}
	spin_lock_irqsave(&g_tp_hook_lock, flags);
	if (READ_ONCE(g_tp_stopping) || READ_ONCE(g_tp_slot) < 0 ||
	    atomic_read(&g_sc_state) != SC_STATE_READY) {
		ret = -ENODEV;
	} else if (READ_ONCE(sc_tp_hooks[nr])) {
		ret = -EEXIST;
	} else {
		WRITE_ONCE(sc_tp_hooks[nr], fn);
	}
	spin_unlock_irqrestore(&g_tp_hook_lock, flags);
	return ret;
}

void sc_tp_unregister(int nr)
{
	unsigned long flags;

	if (nr < 0 || nr >= __NR_syscalls) {
		return;
	}
	spin_lock_irqsave(&g_tp_hook_lock, flags);
	WRITE_ONCE(sc_tp_hooks[nr], NULL);
	spin_unlock_irqrestore(&g_tp_hook_lock, flags);
}

bool sc_tp_hooked(int nr)
{
	if (nr < 0 || nr >= __NR_syscalls) {
		return false;
	}
	return READ_ONCE(sc_tp_hooks[nr]) != NULL;
}

long __nocfi noinline sc_tp_orig(int nr, const struct pt_regs *regs)
{
	if (nr < 0) {
		return -EINVAL;
	}
	return sc_call_entry((unsigned long)nr, regs);
}

int sc_tp_slot(void)
{
	return READ_ONCE(g_tp_slot);
}

int sc_tp_reg_count(void)
{
	int count = tp_probe_count();

	if (count > 0) {
		return count;
	}
	return READ_ONCE(g_tp_reg_count);
}

static int tp_setup(void)
{
	struct tracepoint *tp;
	unsigned long flags;
	int slot;
	int ret;
	int i;

	g_tp_mark_all = g_cfg->tp_mark_all;
	g_tp_mark_cb = g_cfg->tp_mark_cb;
	WRITE_ONCE(g_tp_on_enter, g_cfg->tp_on_enter);
	g_tp_tier_cb = g_cfg->tp_tier_cb;
	g_tp_tier_mask = g_cfg->tp_tier_mask ? g_cfg->tp_tier_mask : SC_TP_TIER_ALL;
	spin_lock_irqsave(&g_tp_hook_lock, flags);
	for (i = 0; i < __NR_syscalls; i++) {
		WRITE_ONCE(sc_tp_hooks[i], NULL);
	}
	spin_unlock_irqrestore(&g_tp_hook_lock, flags);
	WRITE_ONCE(g_tp_stopping, false);
	WRITE_ONCE(g_tp_foreign, false);
	WRITE_ONCE(g_tp_reg_count, 0);
	g_tp_registered = false;
	for_each_possible_cpu(i) {
		per_cpu(g_tp_tier_check, i) = 0;
	}

	tp = (struct tracepoint *)resolve("__tracepoint_sys_enter");
	if (!tp) {
		pr_warn("[kerncall] __tracepoint_sys_enter not found\n");
		return -ENODATA;
	}
	WRITE_ONCE(g_tp_sys_enter, tp);
	WRITE_ONCE(g_tp_sys_exit,
		   (struct tracepoint *)resolve("__tracepoint_sys_exit"));
	/*
	 * resolved before any probe is live, the probe count is also read
	 * from kretprobe and tracepoint context where a symbol walk may sleep
	 */
	g_tp_stub = resolve("tp_stub_func");

	slot = find_slot_for_tp();
	if (slot < 0) {
		pr_warn("[kerncall] no free slot for tp dispatcher\n");
		return -EBUSY;
	}
	ret = patch_slot_internal(slot, (unsigned long)sc_tp_dispatcher, NULL,
				  true);
	if (ret) {
		pr_warn("[kerncall] tp dispatcher patch failed\n");
		return ret;
	}
	WRITE_ONCE(g_tp_slot, slot);

	/*
	 * both probes have to be in place before our own registration, the
	 * regfunc of that registration is the one moment that tells whether the
	 * tracepoint had a user before us
	 */
	if (hk_kretprobe_install(&g_tp_reg_probe, "syscall_regfunc",
				 tp_regfunc_probe)) {
		pr_warn("[kerncall] syscall_regfunc kretprobe unavailable\n");
	}
	if (hk_kretprobe_install(&g_tp_unreg_probe, "syscall_unregfunc",
				 tp_unregfunc_probe)) {
		pr_warn("[kerncall] syscall_unregfunc kretprobe unavailable\n");
	}

	if (static_key_enabled(&tp->key)) {
		WRITE_ONCE(g_tp_foreign, true);
	}

	ret = tracepoint_probe_register(tp, sc_tp_sys_enter, NULL);
	if (ret) {
		pr_warn("[kerncall] tracepoint register failed %d\n", ret);
		return ret;
	}
	g_tp_registered = true;

	tp_mark_processes(true);
	pr_info("[kerncall] tp dispatcher slot=%d users=%d\n", g_tp_slot,
		sc_tp_reg_count());
	return 0;
}

static __nocfi noinline bool call_srcu_sync(struct srcu_struct *sp)
{
	srcu_sync_fn sync;

	sync = (srcu_sync_fn)resolve("synchronize_srcu");
	if (!sync) {
		return false;
	}
	sync(sp);
	return true;
}

static __nocfi noinline bool call_tasks_trace_sync(void)
{
	tasks_trace_sync_fn sync;

	sync = (tasks_trace_sync_fn)resolve("synchronize_rcu_tasks_trace");
	if (!sync) {
		return false;
	}
	sync();
	return true;
}

static void tp_sync_probes(void)
{
	struct srcu_struct *sp;

	call_tasks_trace_sync();
	sp = (struct srcu_struct *)resolve("tracepoint_srcu");
	if (sp && call_srcu_sync(sp)) {
		return;
	}
	/* tracepoint_srcu trimmed by TRIM_UNUSED_KSYMS on some builds */
	synchronize_rcu();
}

static bool tp_teardown(void)
{
	struct tracepoint *tp = READ_ONCE(g_tp_sys_enter);
	unsigned long flags;
	bool registered = g_tp_registered;
	bool foreign = false;
	int slot;
	int ret;
	int i;

	WRITE_ONCE(g_tp_stopping, true);
	/* stop redirects before draining probes and the slot */
	smp_mb();
	spin_lock_irqsave(&g_tp_hook_lock, flags);
	spin_unlock_irqrestore(&g_tp_hook_lock, flags);
	tp_probe_remove();
	if (registered) {
		foreign = tp_foreign_now();
		tracepoint_probe_unregister(tp, sc_tp_sys_enter, NULL);
		if (!foreign &&
		    (tp_probe_count_of(tp) > 0 ||
		     tp_probe_count_of(READ_ONCE(g_tp_sys_exit)) > 0)) {
			foreign = true;
		}
		tp_sync_probes();
		g_tp_registered = false;
	}
	WRITE_ONCE(g_tp_sys_enter, NULL);
	spin_lock_irqsave(&g_tp_hook_lock, flags);
	for (i = 0; i < __NR_syscalls; i++) {
		WRITE_ONCE(sc_tp_hooks[i], NULL);
	}
	spin_unlock_irqrestore(&g_tp_hook_lock, flags);
	/* another tracepoint user still owns the process marks */
	if (registered && !foreign) {
		tp_mark_processes(false);
	}

	slot = READ_ONCE(g_tp_slot);
	if (slot >= 0) {
		/* drain redirected tasks before restoring the slot */
		sc_sync_exit();
		ret = unpatch_slot_internal(slot, true);
		if (ret < 0) {
			return false;
		}
		sc_sync_exit();
		wait_event(g_tp_wq, atomic_read(&g_tp_active) == 0);
		sc_sync_exit();
		WRITE_ONCE(g_tp_slot, -1);
	}
	WRITE_ONCE(g_tp_sys_exit, NULL);
	g_tp_mark_all = true;
	g_tp_mark_cb = NULL;
	WRITE_ONCE(g_tp_on_enter, NULL);
	g_tp_tier_cb = NULL;
	g_tp_tier_mask = SC_TP_TIER_ALL;
	WRITE_ONCE(g_tp_reg_count, 0);
	WRITE_ONCE(g_tp_foreign, false);
	g_tp_registered = false;
	for_each_possible_cpu(i) {
		per_cpu(g_tp_tier_check, i) = 0;
	}
	g_tp_stub = 0;
	WRITE_ONCE(g_tp_stopping, false);
	return true;
}

#endif

static void sc_teardown_slots(bool teardown_tp)
{
	unsigned long nr;
	unsigned int patches_left;
	unsigned int redirs_left;
	bool used;
	int ret;
	int i;

	mutex_lock(&g_patch_lock);
	g_patch_closing = true;
	mutex_unlock(&g_patch_lock);
	for (;;) {
		bool tp_clean = true;
		bool any_unpatched = false;

#ifdef CONFIG_KERNSC_TP
		if (teardown_tp) {
			tp_clean = tp_teardown();
		}
#endif
		if (READ_ONCE(g_slot) >= 0) {
			WRITE_ONCE(g_sc_closing, true);
			/* stop new handlers before restoring the slot */
			smp_mb();
			ret = unpatch_slot_internal(READ_ONCE(g_slot), true);
			if (ret >= 0) {
				sc_sync_exit();
				wait_event(g_sc_wq, atomic_read(&g_sc_active) == 0);
				sc_sync_exit();
				WRITE_ONCE(g_slot, -1);
			}
		}
		for (i = 0; i < SC_PATCH_MAX; i++) {
			mutex_lock(&g_patch_lock);
			used = g_patches[i].used;
			nr = g_patches[i].nr;
			mutex_unlock(&g_patch_lock);
			if (!used || nr == (unsigned long)READ_ONCE(g_slot)) {
				continue;
			}
#ifdef CONFIG_KERNSC_TP
			if (nr == (unsigned long)READ_ONCE(g_tp_slot)) {
				continue;
			}
#endif
			if (unpatch_slot_internal(nr, true) > 0) {
				any_unpatched = true;
			}
		}
		if (any_unpatched) {
			sc_sync_exit();
		}
#ifdef CONFIG_KERNSC_REDIR
		for (i = 0; i < SC_REDIR_MAX; i++) {
			mutex_lock(&g_patch_lock);
			used = g_redirs[i].used;
			nr = g_redirs[i].nr;
			mutex_unlock(&g_patch_lock);
			if (used) {
				sc_unredir(nr);
			}
		}
#endif
		patches_left = sc_patches_pending();
		redirs_left = sc_redirs_pending();
		if (!patches_left && !redirs_left && tp_clean) {
			break;
		}
		pr_err("[kerncall] teardown blocked: %u patch(es), %u redirect(s) still live\n",
		       patches_left, redirs_left);
		ssleep(1);
	}
}

static void sc_reset_state(void)
{
	WRITE_ONCE(g_slot, -1);
	memset(g_key, 0, sizeof(g_key));
	g_key_len = 0;
	g_patch_write = NULL;
	g_patch_priv = NULL;
	WRITE_ONCE(sys_call_table, NULL);
	g_ni_addr = 0;
	g_ni_cfi = 0;
	g_layout = NULL;
	WRITE_ONCE(g_cfg, NULL);
	WRITE_ONCE(g_sc_closing, false);
	atomic_set_release(&g_sc_state, SC_STATE_IDLE);
}

int sc_init(const struct sc_cfg *cfg)
{
	unsigned int key_len;
	unsigned int i;
	bool tp_started = false;
	int slot;
	int ret;

	if (!cfg) {
		return -EINVAL;
	}
	if (!cfg->layout || !cfg->layout->resolve) {
		pr_warn("[kerncall] no layout resolver\n");
		return -EINVAL;
	}
	key_len = strnlen(cfg->key, SC_KEY_MAX);
	if (!key_len || key_len >= SC_KEY_MAX) {
		return -EINVAL;
	}
	if (atomic_cmpxchg(&g_sc_state, SC_STATE_IDLE, SC_STATE_INIT) !=
	    SC_STATE_IDLE) {
		return -EALREADY;
	}

	mutex_lock(&g_patch_lock);
	g_patch_closing = false;
	mutex_unlock(&g_patch_lock);
	memcpy(g_key, cfg->key, key_len);
	g_key[key_len] = '\0';
	g_key_len = key_len;
	g_patch_write = cfg->patch_write;
	g_patch_priv = cfg->patch_priv;
	g_layout = cfg->layout;
	WRITE_ONCE(g_sc_closing, false);
	smp_store_release(&g_cfg, cfg);

	/* warn about invalid grades and entries that miss the fast path */
	for (i = 0; cfg->cmds && i < cfg->ncmds; i++) {
		if (cfg->cmds[i].perm >= SC_PERM_MAX) {
			pr_warn("[kerncall] cmd 0x%lx has invalid perm %u\n",
				cfg->cmds[i].cmd, cfg->cmds[i].perm);
		}
		if (!cfg->cmds[i].read_only) {
			continue;
		}
		if (!cfg->cmds[i].no_replay) {
			pr_warn("[kerncall] cmd 0x%lx is read only without no_replay, it stays on the slow path\n",
				cfg->cmds[i].cmd);
		}
		if (cfg->cmds[i].fd_arg) {
			pr_warn("[kerncall] cmd 0x%lx is read only and takes an fd, it stays on the slow path\n",
				cfg->cmds[i].cmd);
		}
	}

	ret = sc_hk_init();
	if (ret) {
		pr_warn("[kerncall] hook library init failed %d\n", ret);
		goto fail;
	}

	g_ni_addr = resolve("__arm64_sys_ni_syscall");
	if (!g_ni_addr) {
		pr_warn("[kerncall] __arm64_sys_ni_syscall not found\n");
		ret = -ENODATA;
		goto fail;
	}
	g_ni_cfi = resolve("__arm64_sys_ni_syscall.cfi_jt");
	WRITE_ONCE(sys_call_table, (unsigned long *)resolve("sys_call_table"));
	if (!sys_call_table) {
		pr_warn("[kerncall] sys_call_table not found\n");
		ret = -ENODATA;
		goto fail;
	}

	if (!cfg->no_patch) {
		slot = find_slot_inner();
		if (slot < 0) {
			pr_warn("[kerncall] no free syscall slot found\n");
			ret = -EBUSY;
			goto fail;
		}

		if (patch_slot_internal(slot, (unsigned long)sc_handler, NULL,
					true)) {
			pr_warn("[kerncall] patch failed\n");
			ret = -EIO;
			goto fail;
		}
		WRITE_ONCE(g_slot, slot);
	}

#ifdef CONFIG_KERNSC_TP
	if (cfg->tp_enable) {
		tp_started = true;
		ret = tp_setup();
		if (ret) {
			pr_warn("[kerncall] tp dispatcher setup failed %d\n",
				ret);
			goto fail;
		}
	}
#endif

	atomic_set_release(&g_sc_state, SC_STATE_READY);
	if (cfg->no_patch) {
		pr_info("[kerncall] layout ready, channel not hooked\n");
		return 0;
	}

	pr_info("[kerncall] syscall channel slot=%d key=%s\n", g_slot,
		cfg->key);
	return 0;

fail:
	sc_teardown_slots(tp_started);
	sc_reset_state();
	return ret;
}

void sc_exit(void)
{
	unsigned long flags;
	int state;
	int i;

	state = atomic_cmpxchg(&g_sc_state, SC_STATE_READY, SC_STATE_EXIT);
	if (state == SC_STATE_READY) {
		sc_teardown_slots(true);
	} else if (state != SC_STATE_IDLE) {
		return;
	}

	for (i = 0; i < SC_FD_PERM_MAX; i++) {
		sc_fd_perm_take(i, NULL);
	}
	spin_lock_irqsave(&g_replay_lock, flags);
	memset(g_sessions, 0, sizeof(g_sessions));
	spin_unlock_irqrestore(&g_replay_lock, flags);
	if (state == SC_STATE_IDLE) {
		return;
	}
	sc_reset_state();
	pr_info("[kerncall] syscall channel closed\n");
}

int sc_get_slot(void)
{
	return READ_ONCE(g_slot);
}
