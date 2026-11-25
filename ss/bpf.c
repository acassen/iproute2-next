/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * bpf.c		BPF socket-local storage
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "ss.h"

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <linux/btf.h>

#define MAX_NR_BPF_MAP_ID_OPTS 32

struct btf;

static struct bpf_map_opts {
	unsigned int nr_maps;
	struct bpf_sk_storage_map_info {
		unsigned int id;
		int fd;
		struct bpf_map_info info;
		struct btf *btf;
		struct btf_dump *dump;
	} maps[MAX_NR_BPF_MAP_ID_OPTS];
	bool show_all;
} bpf_map_opts;

static void bpf_map_opts_mixed_error(void)
{
	fprintf(stderr,
		"ss: --bpf-maps and --bpf-map-id cannot be used together\n");
}

static int bpf_maps_opts_load_btf(struct bpf_map_info *info, struct btf **btf)
{
	if (info->btf_value_type_id) {
		*btf = btf__load_from_kernel_by_id(info->btf_id);
		if (!*btf) {
			fprintf(stderr, "ss: failed to load BTF for map ID %u\n",
				info->id);
			return -1;
		}
	} else {
		*btf = NULL;
	}

	return 0;
}

__attribute__((format(printf, 2, 0)))
static void out_bpf_sk_storage_print_fn(void *ctx, const char *fmt, va_list args)
{
	vout(fmt, args);
}

static int bpf_map_opts_load_info(unsigned int map_id)
{
	struct btf_dump_opts dopts = {
		.sz = sizeof(struct btf_dump_opts)
	};
	struct bpf_map_info info = {};
	uint32_t len = sizeof(info);
	struct btf_dump *dump;
	struct btf *btf;
	int fd;
	int r;

	if (bpf_map_opts.nr_maps == MAX_NR_BPF_MAP_ID_OPTS) {
		fprintf(stderr,
			"ss: too many (> %u) BPF socket-local storage maps found, skipping map ID %u\n",
			MAX_NR_BPF_MAP_ID_OPTS, map_id);
		return 0;
	}

	fd = bpf_map_get_fd_by_id(map_id);
	if (fd < 0) {
		if (errno == -ENOENT)
			return 0;

		fprintf(stderr, "ss: cannot get fd for BPF map ID %u%s\n",
			map_id, errno == EPERM ?
			": missing root permissions, CAP_BPF, or CAP_SYS_ADMIN" : "");
		return -1;
	}

	r = bpf_obj_get_info_by_fd(fd, &info, &len);
	if (r) {
		fprintf(stderr, "ss: failed to get info for BPF map ID %u\n",
			map_id);
		close(fd);
		return -1;
	}

	if (info.type != BPF_MAP_TYPE_SK_STORAGE) {
		fprintf(stderr,
			"ss: BPF map with ID %s has type ID %d, expecting %d ('sk_storage')\n",
			optarg, info.type, BPF_MAP_TYPE_SK_STORAGE);
		close(fd);
		return -1;
	}

	r = bpf_maps_opts_load_btf(&info, &btf);
	if (r) {
		close(fd);
		return -1;
	}

	dump = btf_dump__new(btf, out_bpf_sk_storage_print_fn, NULL, &dopts);
	if (!dump) {
		btf__free(btf);
		close(fd);
		fprintf(stderr, "Failed to create btf_dump object\n");
		return -1;
	}

	bpf_map_opts.maps[bpf_map_opts.nr_maps].id = map_id;
	bpf_map_opts.maps[bpf_map_opts.nr_maps].fd = fd;
	bpf_map_opts.maps[bpf_map_opts.nr_maps].info = info;
	bpf_map_opts.maps[bpf_map_opts.nr_maps].btf = btf;
	bpf_map_opts.maps[bpf_map_opts.nr_maps++].dump = dump;

	return 0;
}

static struct bpf_sk_storage_map_info *bpf_map_opts_get_info(
	unsigned int map_id)
{
	unsigned int i;
	int r;

	for (i = 0; i < bpf_map_opts.nr_maps; ++i) {
		if (bpf_map_opts.maps[i].id == map_id)
			return &bpf_map_opts.maps[i];
	}

	r = bpf_map_opts_load_info(map_id);
	if (r)
		return NULL;

	return &bpf_map_opts.maps[bpf_map_opts.nr_maps - 1];
}

int bpf_map_opts_show_all(void)
{
	if (bpf_map_opts.nr_maps) {
		bpf_map_opts_mixed_error();
		return -1;
	}

	bpf_map_opts.show_all = true;
	return 0;
}

int bpf_map_opts_add_id(const char *optarg)
{
	size_t optarg_len;
	unsigned long id;
	char *end;

	if (bpf_map_opts.show_all) {
		bpf_map_opts_mixed_error();
		return -1;
	}

	optarg_len = strlen(optarg);
	id = strtoul(optarg, &end, 0);
	if (end != optarg + optarg_len || id == 0 || id >= UINT32_MAX) {
		fprintf(stderr, "ss: invalid BPF map ID %s\n", optarg);
		return -1;
	}

	/* Force lazy loading of the map's data. */
	if (!bpf_map_opts_get_info(id))
		return -1;

	return 0;
}

void bpf_map_opts_destroy(void)
{
	int i;

	for (i = 0; i < bpf_map_opts.nr_maps; ++i) {
		btf_dump__free(bpf_map_opts.maps[i].dump);
		btf__free(bpf_map_opts.maps[i].btf);
		close(bpf_map_opts.maps[i].fd);
	}
}

struct rtattr *bpf_map_opts_alloc_rta(void)
{
	struct rtattr *stgs_rta, *fd_rta;
	size_t total_size;
	unsigned int i;
	void *buf;

	/* If bpf_map_opts.show_all == true, we will send an empty message to
	 * the kernel, which will return all the socket-local data attached to
	 * a socket, no matter their map ID
	 */
	if (bpf_map_opts.show_all) {
		total_size = RTA_LENGTH(0);
	} else {
		total_size = RTA_LENGTH(RTA_LENGTH(sizeof(int)) *
					bpf_map_opts.nr_maps);
	}

	buf = malloc(total_size);
	if (!buf)
		return NULL;

	stgs_rta = buf;
	stgs_rta->rta_type = INET_DIAG_REQ_SK_BPF_STORAGES | NLA_F_NESTED;
	stgs_rta->rta_len = total_size;

	/* If inet_show_netlink() retries fetching socket data, nr_maps might
	 * be different from 0, even with show_all == true, so we return early
	 * to avoid inserting specific map IDs into the request.
	 */
	if (bpf_map_opts.show_all)
		return stgs_rta;

	buf = RTA_DATA(stgs_rta);
	for (i = 0; i < bpf_map_opts.nr_maps; i++) {
		int *fd;

		fd_rta = buf;
		fd_rta->rta_type = SK_DIAG_BPF_STORAGE_REQ_MAP_FD;
		fd_rta->rta_len = RTA_LENGTH(sizeof(int));

		fd = RTA_DATA(fd_rta);
		*fd = bpf_map_opts.maps[i].fd;

		buf += fd_rta->rta_len;
	}

	return stgs_rta;
}

static void out_bpf_sk_storage_oneline(struct bpf_sk_storage_map_info *info,
	const void *data, size_t len)
{
	struct btf_dump_type_data_opts opts = {
		.sz = sizeof(struct btf_dump_type_data_opts),
		.emit_zeroes = 1,
		.compact = 1
	};
	int r;

	out(" map_id:%d", info->id);
	r = btf_dump__dump_type_data(info->dump, info->info.btf_value_type_id,
				     data, len, &opts);
	if (r < 0)
		out("failed to dump data: %d", r);
}

static void out_bpf_sk_storage_multiline(struct bpf_sk_storage_map_info *info,
	const void *data, size_t len)
{
	struct btf_dump_type_data_opts opts = {
		.sz = sizeof(struct btf_dump_type_data_opts),
		.indent_level = 2,
		.emit_zeroes = 1
	};
	int r;

	out("\n\tmap_id:%d [\n", info->id);

	r = btf_dump__dump_type_data(info->dump, info->info.btf_value_type_id,
				     data, len, &opts);
	if (r < 0)
		out("\t\tfailed to dump data: %d", r);

	out("\n\t]");
}

static void out_bpf_sk_storage(int map_id, const void *data, size_t len)
{
	struct bpf_sk_storage_map_info *map_info;

	map_info = bpf_map_opts_get_info(map_id);
	if (!map_info) {
		/* The kernel might return a map we can't get info for, skip
		 * it but print the other ones.
		 */
		out("\n\tmap_id: %d failed to fetch info, skipping\n", map_id);
		return;
	}

	if (map_info->info.value_size != len) {
		fprintf(stderr,
			"map_id: %d: invalid value size, expecting %u, got %lu\n",
			map_id, map_info->info.value_size, len);
		return;
	}

	if (oneline)
		out_bpf_sk_storage_oneline(map_info, data, len);
	else
		out_bpf_sk_storage_multiline(map_info, data, len);
}

void show_sk_bpf_storages(struct rtattr *bpf_stgs)
{
	struct rtattr *tb[SK_DIAG_BPF_STORAGE_MAX + 1], *bpf_stg;
	unsigned int rem, map_id;
	struct rtattr *value;

	for (bpf_stg = RTA_DATA(bpf_stgs), rem = RTA_PAYLOAD(bpf_stgs);
		RTA_OK(bpf_stg, rem); bpf_stg = RTA_NEXT(bpf_stg, rem)) {

		if ((bpf_stg->rta_type & NLA_TYPE_MASK) != SK_DIAG_BPF_STORAGE)
			continue;

		parse_rtattr_nested(tb, SK_DIAG_BPF_STORAGE_MAX,
				    (struct rtattr *)bpf_stg);

		if (tb[SK_DIAG_BPF_STORAGE_MAP_ID]) {
			map_id = rta_getattr_u32(tb[SK_DIAG_BPF_STORAGE_MAP_ID]);
			value = tb[SK_DIAG_BPF_STORAGE_MAP_VALUE];

			out_bpf_sk_storage(map_id, RTA_DATA(value),
					   RTA_PAYLOAD(value));
		}
	}
}

bool bpf_map_opts_is_enabled(void)
{
	return bpf_map_opts.nr_maps || bpf_map_opts.show_all;
}
