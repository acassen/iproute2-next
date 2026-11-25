/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * netlink.c		Netlink sockets
 */

#include <dirent.h>
#include <string.h>
#include <unistd.h>
#include <linux/netlink_diag.h>

#include "rt_names.h"
#include "selinux.h"

#include "ss.h"

/* A netlink port id is chosen by whoever binds the socket; it is the
 * pid of the owner only by convention. Check that the process holds it.
 */
static bool netlink_pid_holds_sock(int pid, unsigned int ino)
{
	char path[MAX_PATH_LEN];
	struct dirent *d;
	bool ret = false;
	DIR *dir;

	if (pid <= 0 || !ino)
		return false;

	snprintf(path, sizeof(path), "%s/%d/fd",
		 getenv("PROC_ROOT") ? : "/proc", pid);
	dir = opendir(path);
	if (!dir)
		return false;

	while (!ret && (d = readdir(dir)) != NULL) {
		unsigned int fd_ino;
		ssize_t link_len;
		char lnk[64];

		link_len = readlinkat(dirfd(dir), d->d_name, lnk, sizeof(lnk) - 1);
		if (link_len == -1)
			continue;
		lnk[link_len] = '\0';

		if (sscanf(lnk, "socket:[%u]", &fd_ino) == 1)
			ret = fd_ino == ino;
	}
	closedir(dir);

	return ret;
}

static int netlink_show_one(struct filter *f,
				int prot, int pid, unsigned int groups,
				int state, int dst_pid, unsigned int dst_group,
				int rq, int wq, unsigned int ino,
				unsigned long long sk, unsigned long long cb)
{
	struct sockstat st = {
		.state		= SS_CLOSE,
		.rq		= rq,
		.wq		= wq,
		.local.family	= AF_NETLINK,
		.remote.family	= AF_NETLINK,
	};

	SPRINT_BUF(prot_buf) = {};
	const char *prot_name;
	char procname[64] = {};
	bool is_owner = false;

	if (f->f) {
		st.rport = -1;
		st.lport = pid;
		st.local.data[0] = prot;
		if (run_ssfilter(f->f, &st) == 0)
			return 1;
	}

	sock_state_print(&st);

	prot_name = nl_proto_n2a(prot, prot_buf, sizeof(prot_buf));

	if (pid > 0 && (!numeric || show_proc_ctx))
		is_owner = netlink_pid_holds_sock(pid, ino);

	if (pid == -1) {
		procname[0] = '*';
	} else if (!numeric) {
		char task[16];
		int done = 0;

		if (!pid) {
			done = 1;
			strncpy(procname, "kernel", 7);
		} else if (is_owner) {
			if (get_task_name(getenv("PROC_ROOT"), pid,
					  task, sizeof(task)) == 0) {
				escape_str(procname, task, sizeof(procname));
				snprintf(procname + strlen(procname),
					 sizeof(procname) - strlen(procname),
					 "/%d", pid);
				done = 1;
			}
		}
		if (!done)
			int_to_str(pid, procname);
	} else {
		int_to_str(pid, procname);
	}

	sock_addr_print(prot_name, ":", procname, NULL);

	if (state == NETLINK_CONNECTED) {
		char dst_group_buf[30];
		char dst_pid_buf[30];

		sock_addr_print(int_to_str(dst_group, dst_group_buf), ":",
				int_to_str(dst_pid, dst_pid_buf), NULL);
	} else {
		sock_addr_print("", "*", "", NULL);
	}

	char *pid_context = NULL;

	if (show_proc_ctx) {
		/* The pid value will either be:
		 *   0 if destination kernel - show kernel initial context.
		 *   The pid of a process holding the socket - use getpidcon.
		 *   A unique value allocated by the kernel or netlink user
		 *   to the process - show context as "not available".
		 */
		if (!pid)
			security_get_initial_context("kernel", &pid_context);
		else if (is_owner)
			getpidcon(pid, &pid_context);

		out(" proc_ctx=%s", pid_context ? : "unavailable");
		freecon(pid_context);
	}

	if (show_details) {
		out(" sk=%llx cb=%llx groups=0x%08x", sk, cb, groups);
	}

	return 0;
}

int netlink_show_sock(struct nlmsghdr *nlh, void *arg)
{
	struct filter *f = (struct filter *)arg;
	struct netlink_diag_msg *r = NLMSG_DATA(nlh);
	struct rtattr *tb[NETLINK_DIAG_MAX+1];
	int rq = 0, wq = 0;
	unsigned long groups = 0;

	parse_rtattr(tb, NETLINK_DIAG_MAX, (struct rtattr *)(r+1),
		     nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*r)));

	if (tb[NETLINK_DIAG_GROUPS] && RTA_PAYLOAD(tb[NETLINK_DIAG_GROUPS]))
		groups = *(unsigned long *) RTA_DATA(tb[NETLINK_DIAG_GROUPS]);

	if (tb[NETLINK_DIAG_MEMINFO]) {
		const __u32 *skmeminfo;

		skmeminfo = RTA_DATA(tb[NETLINK_DIAG_MEMINFO]);

		rq = skmeminfo[SK_MEMINFO_RMEM_ALLOC];
		wq = skmeminfo[SK_MEMINFO_WMEM_ALLOC];
	}

	if (netlink_show_one(f, r->ndiag_protocol, r->ndiag_portid, groups,
			 r->ndiag_state, r->ndiag_dst_portid, r->ndiag_dst_group,
			 rq, wq, r->ndiag_ino, 0, 0)) {
		return 0;
	}

	if (show_mem) {
		out("\t");
		print_skmeminfo(tb, NETLINK_DIAG_MEMINFO);
	}

	return 0;
}

static int netlink_show_netlink(struct filter *f)
{
	DIAG_REQUEST(req, struct netlink_diag_req r);

	req.r.sdiag_family = AF_NETLINK;
	req.r.sdiag_protocol = NDIAG_PROTO_ALL;
	req.r.ndiag_show = NDIAG_SHOW_GROUPS | NDIAG_SHOW_MEMINFO;

	return handle_netlink_request(f, &req.nlh, sizeof(req), netlink_show_sock);
}

int netlink_show(struct filter *f)
{
	if (!filter_af_get(f, AF_NETLINK) || !(f->states & (1 << SS_CLOSE)))
		return 0;

	if (netlink_show_netlink(f))
		return sock_diag_error("NETLINK");
	return 0;
}
