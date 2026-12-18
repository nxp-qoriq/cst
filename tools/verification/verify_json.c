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

#include <stdio.h>
#include <stdlib.h>

#include <json-c/json.h>

#include <verify.h>

int vr_has_json(void)
{
	return 1;
}

void vr_print_json(struct verify_req *r, int checks)
{
	int i;
	char hex[2 * VR_HASH_LEN + 1];
	struct json_object *root = json_object_new_object();
	struct json_object *list = json_object_new_array();

	if (root == NULL || list == NULL) {
		fprintf(stderr, "cst_verify: out of memory\n");
		exit(VR_EXIT_ERROR);
	}
	json_object_object_add(root, "mode",
			       json_object_new_string(vr_mode_name(r->mode)));
	for (i = 0; i < r->num_items; i++) {
		struct vr_item *it = &r->items[i];
		struct json_object *o = json_object_new_object();

		json_object_object_add(o, "id", json_object_new_string(it->id));
		json_object_object_add(o, "status",
				       json_object_new_string(vr_status_name(it->status)));
		json_object_object_add(o, "msg", json_object_new_string(it->msg));
		json_object_array_add(list, o);
	}
	json_object_object_add(root, "checks", list);
	if (r->img_hash_set) {
		vr_hex(hex, r->img_hash, VR_HASH_LEN);
		json_object_object_add(root, "image_hash",
				       json_object_new_string(hex));
	}
	if (r->srkh_set) {
		vr_hex(hex, r->srkh, VR_HASH_LEN);
		json_object_object_add(root, "srk_hash",
				       json_object_new_string(hex));
	}
	json_object_object_add(root, "failed", json_object_new_int(r->num_fail));
	json_object_object_add(root, "checks_run", json_object_new_int(checks));
	json_object_object_add(root, "verdict",
			       json_object_new_string(r->error ? "ERROR" :
						      r->num_fail ? "FAIL" : "PASS"));
	printf("%s\n", json_object_to_json_string_ext(root,
		JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_SPACED |
		JSON_C_TO_STRING_NOSLASHESCAPE));
	json_object_put(root);
}
