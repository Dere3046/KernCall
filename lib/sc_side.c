// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/highmem.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/signal.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <asm/page.h>
#include <asm/ptrace.h>

#include "hk.h"
#include "hk_kprobe.h"
#include "sc.h"
#include "sc_side.h"

#define SC_SIDE_TIME_CHANS 4
#define SC_SIDE_TIME_GAP_NS 12000000ULL
#define SC_SIDE_TIME_SYNC 0xA5
#define SC_SIDE_TIME_BITS 48
#define SC_SIDE_TIME_ACK_US 250
#define SC_SIDE_CACHE_ROUNDS_DEF 16
#define SC_SIDE_CACHE_ROUNDS_MAX 64

enum side_time_state {
	TIME_ST_IDLE = 0,
	TIME_ST_PREAMBLE,
	TIME_ST_BITS,
};

struct side_time_chan {
	pid_t tgid;
	bool used;
	bool ack_pending;
	enum side_time_state state;
	u64 last_ns;
	u64 p[4];
	u32 idx;
	u64 thresh_ns;
	u64 shift;
	u32 nbits;
};

static struct sc_side_cfg g_side_cfg;
static bool g_side_ready;

static struct hk_kprobe g_kp_pf;
static bool g_pf_armed;
static struct hk_kprobe g_kp_meta;
static bool g_meta_armed;
static struct hk_kprobe g_kp_time;
static bool g_time_armed;

static atomic64_t g_pf_hits = ATOMIC64_INIT(0);
static atomic64_t g_pf_ok = ATOMIC64_INIT(0);
static atomic64_t g_pf_err = ATOMIC64_INIT(0);

static atomic64_t g_meta_hits = ATOMIC64_INIT(0);
static atomic64_t g_meta_inline_ok = ATOMIC64_INIT(0);
static atomic64_t g_meta_shm_ok = ATOMIC64_INIT(0);

static DEFINE_SPINLOCK(g_time_lock);
static struct side_time_chan g_time_chans[SC_SIDE_TIME_CHANS];
static atomic64_t g_time_pulses = ATOMIC64_INIT(0);
static atomic64_t g_time_frames_ok = ATOMIC64_INIT(0);
static atomic64_t g_time_crc_err = ATOMIC64_INIT(0);
static u32 g_time_last_val;
static u32 g_time_thresh_us;

static DEFINE_MUTEX(g_cache_lock);
static struct page *g_cache_page;
static u8 *g_cache_kaddr;
static atomic64_t g_cache_tx_ops = ATOMIC64_INIT(0);
static atomic64_t g_cache_rx_ops = ATOMIC64_INIT(0);
static u64 g_cache_hit_cyc;
static u64 g_cache_miss_cyc;
static u32 g_cache_rx_bits;

static const char g_hex[] = "0123456789abcdef";

static int side_copy_from_user_atomic(void *dst, const void __user *src,
				      size_t len)
{
	unsigned long rem;

	if (!access_ok(src, len)) {
		return -EFAULT;
	}
	pagefault_disable();
	rem = raw_copy_from_user(dst, src, len);
	pagefault_enable();
	if (rem) {
		return -EFAULT;
	}
	return 0;
}

static int side_copy_to_user_atomic(void __user *dst, const void *src,
				    size_t len)
{
	unsigned long rem;

	if (!access_ok(dst, len)) {
		return -EFAULT;
	}
	pagefault_disable();
	rem = raw_copy_to_user(dst, src, len);
	pagefault_enable();
	if (rem) {
		return -EFAULT;
	}
	return 0;
}

static long side_dispatch(u32 cmd, u8 *data, u32 *len)
{
	u32 i;

	if (g_side_cfg.dispatch) {
		return g_side_cfg.dispatch(cmd, data, len, g_side_cfg.priv);
	}
	switch (cmd) {
	case SC_SIDE_CMD_PING:
		data[0] = 'P';
		data[1] = 'O';
		data[2] = 'N';
		data[3] = 'G';
		*len = 4;
		return 0;
	case SC_SIDE_CMD_ECHO:
		return 0;
	case SC_SIDE_CMD_XOR:
		for (i = 0; i < *len; i++) {
			data[i] ^= 0x5A;
		}
		return 0;
	default:
		return -ENOSYS;
	}
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

static int hex_to_bytes(const char *s, u8 *out, size_t nbytes)
{
	size_t i;
	int hi;
	int lo;

	for (i = 0; i < nbytes; i++) {
		hi = hex_nibble(s[i * 2]);
		lo = hex_nibble(s[i * 2 + 1]);
		if (hi < 0 || lo < 0) {
			return -EINVAL;
		}
		out[i] = (u8)((hi << 4) | lo);
	}
	return 0;
}

static void put_hex_byte(char *dst, u8 v)
{
	dst[0] = g_hex[(v >> 4) & 0xf];
	dst[1] = g_hex[v & 0xf];
}

static u8 side_crc8_u32(u32 val)
{
	u8 crc = 0;
	int i;
	int b;
	u8 cur;

	for (i = 3; i >= 0; i--) {
		cur = (u8)((val >> (i * 8)) & 0xff);
		crc ^= cur;
		for (b = 0; b < 8; b++) {
			if (crc & 0x80) {
				crc = (u8)((crc << 1) ^ 0x07);
			} else {
				crc = (u8)(crc << 1);
			}
		}
	}
	return crc;
}

static int pf_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	int signo;
	int code;
	unsigned long far;
	unsigned long doorbell_page;
	unsigned long off;
	unsigned long data_va;
	struct sc_side_frame frame;
	struct pt_regs *uregs;
	u32 cmd;
	long ret;

	(void)p;
	signo = (int)hk_regs_arg(regs, 0);
	code = (int)hk_regs_arg(regs, 1);
	if (signo != SIGSEGV || code != SEGV_ACCERR) {
		return 0;
	}
	uregs = task_pt_regs(current);
	if (!uregs || !user_mode(uregs)) {
		return 0;
	}
	far = untagged_addr(hk_regs_arg(regs, 2));
	doorbell_page = far & PAGE_MASK;
	off = far & ~PAGE_MASK;
	if (doorbell_page < PAGE_SIZE || !off || (off & 3)) {
		return 0;
	}
	data_va = doorbell_page - PAGE_SIZE;
	if (side_copy_from_user_atomic(&frame, (const void __user *)data_va,
				       sizeof(frame))) {
		return 0;
	}
	if (frame.magic != SC_SIDE_MAGIC) {
		return 0;
	}

	atomic64_inc(&g_pf_hits);
	cmd = (u32)(off >> 2);
	if (cmd != frame.cmd || frame.len > SC_SIDE_PF_DATA_MAX) {
		frame.status = -EINVAL;
		atomic64_inc(&g_pf_err);
	} else {
		ret = side_dispatch(cmd, frame.data, &frame.len);
		frame.status = (s32)ret;
		if (ret == 0) {
			atomic64_inc(&g_pf_ok);
		} else {
			atomic64_inc(&g_pf_err);
		}
	}
	if (side_copy_to_user_atomic((void __user *)data_va, &frame,
				     sizeof(frame))) {
		atomic64_inc(&g_pf_err);
	}

	uregs->pc += 4;
	hk_regs_return(regs);
	return 1;
}

static void meta_handle_inline(char *buf, const char *in)
{
	u8 raw[6];
	u8 data[SC_SIDE_PF_DATA_MAX];
	char reply[TASK_COMM_LEN];
	u32 cmd;
	u32 seq;
	u32 len;
	long ret;

	if (hex_to_bytes(in + 3, raw, 6)) {
		return;
	}
	cmd = raw[0];
	seq = raw[1];
	memset(data, 0, sizeof(data));
	memcpy(data, raw + 2, 4);
	len = 4;
	ret = side_dispatch(cmd, data, &len);

	reply[0] = 'S';
	reply[1] = 'C';
	reply[2] = 'R';
	put_hex_byte(reply + 3, (u8)ret);
	put_hex_byte(reply + 5, (u8)seq);
	put_hex_byte(reply + 7, data[0]);
	put_hex_byte(reply + 9, data[1]);
	put_hex_byte(reply + 11, data[2]);
	put_hex_byte(reply + 13, data[3]);
	reply[15] = '\0';

	memcpy(buf, reply, TASK_COMM_LEN);
	atomic64_inc(&g_meta_hits);
	atomic64_inc(&g_meta_inline_ok);
}

static void meta_handle_shm(char *buf, const char *in)
{
	u8 raw[6];
	unsigned long va = 0;
	struct sc_side_frame frame;
	char reply[TASK_COMM_LEN];
	int i;
	long ret;

	if (hex_to_bytes(in + 3, raw, 6)) {
		return;
	}
	for (i = 0; i < 6; i++) {
		va = (va << 8) | raw[i];
	}
	if (side_copy_from_user_atomic(&frame, (const void __user *)va,
				       sizeof(frame))) {
		return;
	}
	if (frame.magic != SC_SIDE_MAGIC) {
		return;
	}
	if (frame.len > SC_SIDE_PF_DATA_MAX) {
		frame.status = -EINVAL;
	} else {
		ret = side_dispatch(frame.cmd, frame.data, &frame.len);
		frame.status = (s32)ret;
	}
	if (side_copy_to_user_atomic((void __user *)va, &frame,
				     sizeof(frame))) {
		return;
	}

	reply[0] = 'S';
	reply[1] = 'M';
	reply[2] = 'R';
	put_hex_byte(reply + 3, (u8)frame.status);
	put_hex_byte(reply + 5, (u8)frame.seq);
	put_hex_byte(reply + 7, (u8)((frame.len >> 8) & 0xff));
	put_hex_byte(reply + 9, (u8)(frame.len & 0xff));
	reply[11] = '0';
	reply[12] = '0';
	reply[13] = '0';
	reply[14] = '0';
	reply[15] = '\0';

	memcpy(buf, reply, TASK_COMM_LEN);
	atomic64_inc(&g_meta_hits);
	atomic64_inc(&g_meta_shm_ok);
}

static int meta_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *tsk;
	char *buf;
	bool exec;
	unsigned long stack;
	unsigned long baddr;
	char in[TASK_COMM_LEN];

	(void)p;
	tsk = (struct task_struct *)hk_regs_arg(regs, 0);
	buf = (char *)hk_regs_arg(regs, 1);
	exec = (bool)hk_regs_arg(regs, 2);
	if (exec || tsk != current || !hk_ker_addr_ok((unsigned long)buf)) {
		return 0;
	}
	stack = (unsigned long)current->stack;
	baddr = (unsigned long)buf;
	if (!stack || baddr < stack ||
	    baddr - stack > THREAD_SIZE - TASK_COMM_LEN) {
		return 0;
	}
	if (sc_safe_read(in, buf, TASK_COMM_LEN)) {
		return 0;
	}
	if (in[0] == 'S' && in[1] == 'C' && in[2] == 'I') {
		meta_handle_inline(buf, in);
	} else if (in[0] == 'S' && in[1] == 'C' && in[2] == 'M') {
		meta_handle_shm(buf, in);
	}
	return 0;
}

static struct side_time_chan *time_find_chan(pid_t tgid)
{
	int i;
	int pick = 0;
	u64 oldest = U64_MAX;

	for (i = 0; i < SC_SIDE_TIME_CHANS; i++) {
		if (g_time_chans[i].used && g_time_chans[i].tgid == tgid) {
			return &g_time_chans[i];
		}
	}
	for (i = 0; i < SC_SIDE_TIME_CHANS; i++) {
		if (!g_time_chans[i].used) {
			pick = i;
			break;
		}
		if (g_time_chans[i].last_ns < oldest) {
			oldest = g_time_chans[i].last_ns;
			pick = i;
		}
	}
	memset(&g_time_chans[pick], 0, sizeof(g_time_chans[pick]));
	g_time_chans[pick].used = true;
	g_time_chans[pick].tgid = tgid;
	return &g_time_chans[pick];
}

static int time_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	struct side_time_chan *chan;
	unsigned long flags;
	u64 now;
	u64 prev;
	u64 dt;
	u64 s_avg;
	u64 l_avg;
	u64 bit;
	u8 sync;
	u8 rx_crc;
	u32 val;
	pid_t tgid;

	(void)p;
	(void)regs;
	now = ktime_get_ns();
	tgid = task_tgid_nr(current);

	spin_lock_irqsave(&g_time_lock, flags);
	chan = time_find_chan(tgid);
	if (chan->ack_pending) {
		chan->ack_pending = false;
		chan->state = TIME_ST_IDLE;
		chan->last_ns = 0;
		chan->idx = 0;
		chan->nbits = 0;
		chan->shift = 0;
		spin_unlock_irqrestore(&g_time_lock, flags);
		udelay(SC_SIDE_TIME_ACK_US);
		return 0;
	}

	prev = chan->last_ns;
	dt = prev ? (now - prev) : 0;
	chan->last_ns = now;
	atomic64_inc(&g_time_pulses);

	if (!prev || dt > SC_SIDE_TIME_GAP_NS) {
		chan->state = TIME_ST_PREAMBLE;
		chan->idx = 0;
		chan->nbits = 0;
		chan->shift = 0;
		spin_unlock_irqrestore(&g_time_lock, flags);
		return 0;
	}

	if (chan->state == TIME_ST_IDLE) {
		chan->state = TIME_ST_PREAMBLE;
		chan->idx = 0;
	}

	if (chan->state == TIME_ST_PREAMBLE) {
		chan->p[chan->idx++] = dt;
		if (chan->idx == 4) {
			if (chan->p[1] > chan->p[0] * 2 &&
			    chan->p[3] > chan->p[2] * 2 &&
			    chan->p[2] < chan->p[1]) {
				s_avg = (chan->p[0] + chan->p[2]) / 2;
				l_avg = (chan->p[1] + chan->p[3]) / 2;
				chan->thresh_ns = (s_avg + l_avg) / 2;
				chan->state = TIME_ST_BITS;
				chan->nbits = 0;
				chan->shift = 0;
			} else {
				chan->p[0] = chan->p[1];
				chan->p[1] = chan->p[2];
				chan->p[2] = chan->p[3];
				chan->idx = 3;
			}
		}
		spin_unlock_irqrestore(&g_time_lock, flags);
		return 0;
	}

	bit = (dt >= chan->thresh_ns) ? 1ULL : 0ULL;
	chan->shift = (chan->shift << 1) | bit;
	chan->nbits++;
	if (chan->nbits == SC_SIDE_TIME_BITS) {
		sync = (u8)((chan->shift >> 40) & 0xff);
		val = (u32)((chan->shift >> 8) & 0xffffffffUL);
		rx_crc = (u8)(chan->shift & 0xff);
		if (sync == SC_SIDE_TIME_SYNC) {
			if (side_crc8_u32(val) == rx_crc) {
				atomic64_inc(&g_time_frames_ok);
				g_time_last_val = val;
				g_time_thresh_us = (u32)(chan->thresh_ns / 1000);
				chan->ack_pending = true;
			} else {
				atomic64_inc(&g_time_crc_err);
			}
		}
		chan->state = TIME_ST_IDLE;
		chan->idx = 0;
		chan->nbits = 0;
		chan->shift = 0;
	}
	spin_unlock_irqrestore(&g_time_lock, flags);
	return 0;
}

static inline u64 side_read_cnt(void)
{
	u64 v;

	asm volatile("isb\nmrs %0, cntvct_el0\n" : "=r"(v) :: "memory");
	return v;
}

static inline u64 side_time_load(const void *addr)
{
	u64 t0;
	u64 t1;
	u64 val;

	t0 = side_read_cnt();
	val = READ_ONCE(*(const volatile u64 *)addr);
	asm volatile("dsb ish\nisb\n" :: "r"(val) : "memory");
	t1 = side_read_cnt();
	return t1 - t0;
}

static inline void side_flush_line(const void *addr)
{
	asm volatile("dc civac, %0\n" :: "r"(addr) : "memory");
}

void sc_side_time_reset(pid_t tgid)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&g_time_lock, flags);
	for (i = 0; i < SC_SIDE_TIME_CHANS; i++) {
		if (g_time_chans[i].used && g_time_chans[i].tgid == tgid) {
			memset(&g_time_chans[i], 0, sizeof(g_time_chans[i]));
		}
	}
	g_time_last_val = 0;
	g_time_thresh_us = 0;
	spin_unlock_irqrestore(&g_time_lock, flags);

	atomic64_set(&g_time_pulses, 0);
	atomic64_set(&g_time_frames_ok, 0);
	atomic64_set(&g_time_crc_err, 0);
}

int sc_side_cache_bind(unsigned long uaddr)
{
	struct page *page = NULL;
	u8 *kaddr;
	int ret;

	if (!uaddr || (uaddr & ~PAGE_MASK)) {
		return -EINVAL;
	}
	mutex_lock(&g_cache_lock);
	if (g_cache_page) {
		unpin_user_page(g_cache_page);
		g_cache_page = NULL;
		g_cache_kaddr = NULL;
	}
	ret = pin_user_pages_fast(uaddr, 1, FOLL_WRITE, &page);
	if (ret != 1) {
		mutex_unlock(&g_cache_lock);
		return ret < 0 ? ret : -EFAULT;
	}
	kaddr = page_address(page);
	if (!kaddr) {
		unpin_user_page(page);
		mutex_unlock(&g_cache_lock);
		return -ENOMEM;
	}
	g_cache_page = page;
	g_cache_kaddr = kaddr;
	mutex_unlock(&g_cache_lock);
	return 0;
}

void sc_side_cache_unbind(void)
{
	mutex_lock(&g_cache_lock);
	if (g_cache_page) {
		unpin_user_page(g_cache_page);
		g_cache_page = NULL;
		g_cache_kaddr = NULL;
	}
	mutex_unlock(&g_cache_lock);
}

int sc_side_cache_tx(u16 bits)
{
	u32 i;
	volatile u64 sink = 0;

	mutex_lock(&g_cache_lock);
	if (!g_cache_kaddr) {
		mutex_unlock(&g_cache_lock);
		return -ENODEV;
	}
	for (i = 0; i < SC_SIDE_CACHE_SLOTS; i++) {
		if ((bits >> i) & 1u) {
			sink += READ_ONCE(*(const volatile u64 *)(
				g_cache_kaddr + i * SC_SIDE_CACHE_STRIDE));
		}
	}
	(void)sink;
	asm volatile("dsb ish\nisb\n" ::: "memory");
	atomic64_inc(&g_cache_tx_ops);
	mutex_unlock(&g_cache_lock);
	return 0;
}

int sc_side_cache_rx_prepare(void)
{
	u32 i;

	mutex_lock(&g_cache_lock);
	if (!g_cache_kaddr) {
		mutex_unlock(&g_cache_lock);
		return -ENODEV;
	}
	for (i = 0; i < SC_SIDE_CACHE_SLOTS; i++) {
		side_flush_line(g_cache_kaddr + i * SC_SIDE_CACHE_STRIDE);
	}
	asm volatile("dsb ish\nisb\n" ::: "memory");
	mutex_unlock(&g_cache_lock);
	return 0;
}

int sc_side_cache_rx_sample(u32 rounds, u16 *out_bits,
			    u64 *hit_cyc, u64 *miss_cyc)
{
	u64 dt[SC_SIDE_CACHE_SLOTS];
	u64 hit_sum = 0;
	u64 miss_sum = 0;
	u64 hit_avg;
	u64 miss_avg;
	u64 thresh;
	u8 *cal;
	u16 bits = 0;
	u32 i;

	if (!rounds) {
		rounds = SC_SIDE_CACHE_ROUNDS_DEF;
	}
	if (rounds > SC_SIDE_CACHE_ROUNDS_MAX) {
		rounds = SC_SIDE_CACHE_ROUNDS_MAX;
	}

	mutex_lock(&g_cache_lock);
	if (!g_cache_kaddr) {
		mutex_unlock(&g_cache_lock);
		return -ENODEV;
	}

	preempt_disable();
	/* sample slots before calibration to preserve cache state */
	for (i = 0; i < SC_SIDE_CACHE_SLOTS; i++) {
		dt[i] = side_time_load(g_cache_kaddr +
				       i * SC_SIDE_CACHE_STRIDE);
	}
	cal = g_cache_kaddr + SC_SIDE_CACHE_CAL_OFF;
	for (i = 0; i < rounds; i++) {
		(void)side_time_load(cal);
		hit_sum += side_time_load(cal);
		side_flush_line(cal);
		asm volatile("dsb ish\nisb\n" ::: "memory");
		miss_sum += side_time_load(cal);
	}
	preempt_enable();

	hit_avg = hit_sum / rounds;
	miss_avg = miss_sum / rounds;
	thresh = (hit_avg + miss_avg) / 2;
	if (miss_avg > hit_avg) {
		for (i = 0; i < SC_SIDE_CACHE_SLOTS; i++) {
			if (dt[i] <= thresh) {
				bits |= (u16)(1u << i);
			}
		}
	}

	g_cache_hit_cyc = hit_avg;
	g_cache_miss_cyc = miss_avg;
	g_cache_rx_bits = bits;
	atomic64_inc(&g_cache_rx_ops);

	if (out_bits) {
		*out_bits = bits;
	}
	if (hit_cyc) {
		*hit_cyc = hit_avg;
	}
	if (miss_cyc) {
		*miss_cyc = miss_avg;
	}
	mutex_unlock(&g_cache_lock);
	return 0;
}

void sc_side_get_stats(struct sc_side_stats *out)
{
	unsigned long flags;

	if (!out) {
		return;
	}
	memset(out, 0, sizeof(*out));
	out->pf_hits = (u64)atomic64_read(&g_pf_hits);
	out->pf_ok = (u64)atomic64_read(&g_pf_ok);
	out->pf_err = (u64)atomic64_read(&g_pf_err);
	out->meta_hits = (u64)atomic64_read(&g_meta_hits);
	out->meta_inline_ok = (u64)atomic64_read(&g_meta_inline_ok);
	out->meta_shm_ok = (u64)atomic64_read(&g_meta_shm_ok);
	out->time_pulses = (u64)atomic64_read(&g_time_pulses);
	out->time_frames_ok = (u64)atomic64_read(&g_time_frames_ok);
	out->time_crc_err = (u64)atomic64_read(&g_time_crc_err);

	spin_lock_irqsave(&g_time_lock, flags);
	out->time_last_val = g_time_last_val;
	out->time_thresh_us = g_time_thresh_us;
	spin_unlock_irqrestore(&g_time_lock, flags);

	mutex_lock(&g_cache_lock);
	out->cache_tx_ops = (u64)atomic64_read(&g_cache_tx_ops);
	out->cache_rx_ops = (u64)atomic64_read(&g_cache_rx_ops);
	out->cache_hit_cyc = g_cache_hit_cyc;
	out->cache_miss_cyc = g_cache_miss_cyc;
	out->cache_rx_bits = g_cache_rx_bits;
	out->cache_active = g_cache_kaddr ? 1u : 0u;
	mutex_unlock(&g_cache_lock);
}

static bool side_is_pad(u32 insn)
{
	return (insn & 0xFFFFFF3FU) == 0xD503241FU ||
	       insn == 0xD503233FU || insn == 0xD503237FU;
}

static int side_install_kprobe(struct hk_kprobe *kp, const char *sym,
			       kprobe_pre_handler_t pre)
{
	unsigned long addr;
	u32 insn;
	int i;

	addr = hk_resolve(sym);
	if (!addr) {
		return -ENOENT;
	}
	for (i = 0; i < 4; i++) {
		insn = 0;
		if (sc_safe_read(&insn, (const void *)addr, sizeof(insn))) {
			return -EFAULT;
		}
		if (!side_is_pad(insn)) {
			memset(kp, 0, sizeof(*kp));
			return hk_kprobe_install_at(kp, addr, pre);
		}
		addr += sizeof(insn);
	}
	return -EOPNOTSUPP;
}

int sc_side_init(const struct sc_side_cfg *cfg)
{
	int ret;

	if (!cfg) {
		return -EINVAL;
	}
	if (g_side_ready) {
		return -EALREADY;
	}
	g_side_cfg = *cfg;

	if (cfg->mask & SC_SIDE_F_PF) {
		ret = side_install_kprobe(&g_kp_pf, "arm64_force_sig_fault",
					  pf_pre_handler);
		if (ret) {
			goto err_rollback;
		}
		g_pf_armed = true;
	}
	if (cfg->mask & SC_SIDE_F_META) {
		ret = side_install_kprobe(&g_kp_meta, "__set_task_comm",
					  meta_pre_handler);
		if (ret) {
			goto err_rollback;
		}
		g_meta_armed = true;
	}
	if (cfg->mask & SC_SIDE_F_TIME) {
		ret = side_install_kprobe(&g_kp_time, "__arm64_sys_getpid",
					  time_pre_handler);
		if (ret) {
			goto err_rollback;
		}
		g_time_armed = true;
	}

	g_side_ready = true;
	return 0;

err_rollback:
	sc_side_exit();
	return ret;
}

void sc_side_exit(void)
{
	if (g_time_armed) {
		hk_kprobe_remove(&g_kp_time);
		g_time_armed = false;
	}
	if (g_meta_armed) {
		hk_kprobe_remove(&g_kp_meta);
		g_meta_armed = false;
	}
	if (g_pf_armed) {
		hk_kprobe_remove(&g_kp_pf);
		g_pf_armed = false;
	}
	sc_side_cache_unbind();
	memset(&g_side_cfg, 0, sizeof(g_side_cfg));
	g_side_ready = false;
}
