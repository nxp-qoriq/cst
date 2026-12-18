/*
 * Copyright 2026 Free Mobile, Vincent Jardin
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *     * Redistributions of source code must retain the above copyright
 *       notice, this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above copyright
 *       notice, this list of conditions and the following disclaimer in the
 *       documentation and/or other materials provided with the distribution.
 *     * Neither the name of the above-listed copyright holders nor the
 *       names of any contributors may be used to endorse or promote products
 *       derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef _VERIFY_PBI_H_
#define _VERIFY_PBI_H_

#include <qoriq-rcw/rcw.h>
#include <verify.h>

/* PBI command stream of the TA 3.x service processor, as libqoriq-rcw walks it */
struct pbi_cmd {
	uint32_t idx;
	uint32_t word;
	rcw_pbi_op_t op;
	uint32_t nargs;
	uint32_t arg[3];
};

struct pbi_view {
	rcw_pbl_report_t rep;
	struct pbi_cmd *cmds;
	int ncmd;
	int cap;
	int oom;
	int sec_hdr_idx;
	int csf_ptr_set;
	uint32_t csf_ptr;
	int stop_idx;
	int nblk;
};

int pbi_decode(const uint8_t *buf, size_t len, struct pbi_view *v);
void pbi_free(struct pbi_view *v);
void pbi_dump(const uint8_t *buf, size_t len, const struct pbi_view *v);
int pbi_parse_sec_hdr(const uint8_t *buf, size_t len, const struct pbi_view *v,
		      int ta30, struct csf_hdr_view *h, uint64_t *hdr_off);
int verify_pbi_stream(struct verify_req *r, int ta30, const uint8_t *buf,
		      size_t len, struct pbi_view *v, struct csf_hdr_view *h,
		      struct srk_view *srk);

#endif
