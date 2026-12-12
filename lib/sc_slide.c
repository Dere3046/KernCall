// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/printk.h>

#include "sc.h"
#include "sc_slide.h"

#define SC_SLIDE_BUF_WORDS (18 * 1024)
unsigned int sc_slide_buf[SC_SLIDE_BUF_WORDS];

int sc_slide_init(struct sc_slide_win *w, unsigned long pos,
		  unsigned int chunksz, unsigned int margin)
{
	if (!w || !chunksz || (u64)chunksz + margin > sizeof(sc_slide_buf)) {
		return -1;
	}
	if (sc_safe_read(sc_slide_buf, (void *)pos, (size_t)chunksz + margin)) {
		return -1;
	}

	w->chunksz = chunksz;
	w->margin = margin;
	w->addr = pos;
	w->off = 0;
	return 0;
}

int sc_slide_advance(struct sc_slide_win *w, unsigned int n)
{
	u64 next_off;

	if (!w || !w->chunksz ||
	    (u64)w->chunksz + w->margin > sizeof(sc_slide_buf)) {
		return -1;
	}

	next_off = (u64)w->off + n;
	if (next_off >= w->chunksz) {
		u64 cursor = (u64)w->addr + next_off;
		unsigned long new_addr;
		u64 rel_off;

		if (cursor < (u64)w->addr || cursor < w->margin) {
			return -1;
		}
		new_addr = (unsigned long)((cursor - w->margin) &
					   SC_SLIDE_ALIGN_MASK);
		rel_off = cursor - new_addr;
		if (rel_off >= (u64)w->chunksz + w->margin) {
			return -1;
		}
		if (sc_safe_read(sc_slide_buf, (void *)new_addr,
				 (size_t)w->chunksz + w->margin)) {
			return -1;
		}
		w->addr = new_addr;
		w->off = (unsigned int)rel_off;
	} else {
		w->off = (unsigned int)next_off;
	}
	return 0;
}
