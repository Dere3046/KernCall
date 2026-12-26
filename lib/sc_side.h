// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef KERNCALL_SC_SIDE_H
#define KERNCALL_SC_SIDE_H

#include <linux/types.h>

#define SC_SIDE_MAGIC 0x534353445831ULL
#define SC_SIDE_PF_DATA_MAX 256
#define SC_SIDE_CACHE_SLOTS 16
#define SC_SIDE_CACHE_STRIDE 128
#define SC_SIDE_CACHE_CAL_OFF 3072

#define SC_SIDE_F_PF    (1u << 0)
#define SC_SIDE_F_META  (1u << 1)
#define SC_SIDE_F_TIME  (1u << 2)
#define SC_SIDE_F_CACHE (1u << 3)
#define SC_SIDE_F_ALL   (SC_SIDE_F_PF | SC_SIDE_F_META | \
			 SC_SIDE_F_TIME | SC_SIDE_F_CACHE)

#define SC_SIDE_CMD_PING 0x01
#define SC_SIDE_CMD_ECHO 0x02
#define SC_SIDE_CMD_XOR  0x03

struct sc_side_frame {
	u64 magic;
	u32 seq;
	u32 cmd;
	u32 len;
	s32 status;
	u8 data[SC_SIDE_PF_DATA_MAX];
};

struct sc_side_cfg {
	u32 mask;
	long (*dispatch)(u32 cmd, u8 *data, u32 *len, void *priv);
	void *priv;
};

struct sc_side_stats {
	u64 pf_hits;
	u64 pf_ok;
	u64 pf_err;
	u64 meta_hits;
	u64 meta_inline_ok;
	u64 meta_shm_ok;
	u64 time_pulses;
	u64 time_frames_ok;
	u64 time_crc_err;
	u32 time_last_val;
	u32 time_thresh_us;
	u64 cache_tx_ops;
	u64 cache_rx_ops;
	u64 cache_hit_cyc;
	u64 cache_miss_cyc;
	u32 cache_rx_bits;
	u32 cache_active;
};

int sc_side_init(const struct sc_side_cfg *cfg);
void sc_side_exit(void);
void sc_side_get_stats(struct sc_side_stats *out);
void sc_side_time_reset(pid_t tgid);
int sc_side_cache_bind(unsigned long uaddr);
void sc_side_cache_unbind(void);
int sc_side_cache_tx(u16 bits);
int sc_side_cache_rx_prepare(void);
int sc_side_cache_rx_sample(u32 rounds, u16 *out_bits,
			    u64 *hit_cyc, u64 *miss_cyc);

#endif
