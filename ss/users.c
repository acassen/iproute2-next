/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * users.c		Socket owners and security contexts from /proc
 */

#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ss.h"
#include "selinux.h"

struct user_ent {
	struct user_ent	*next;
	unsigned int	ino;
	int		pid;
	int		tid;
	int		fd;
	char		*task;
	char		*task_ctx;
	char		*socket_ctx;
};

#define USER_ENT_HASH_SIZE	256
static struct user_ent *user_ent_hash[USER_ENT_HASH_SIZE];

static int user_ent_hashfn(unsigned int ino)
{
	int val = (ino >> 24) ^ (ino >> 16) ^ (ino >> 8) ^ ino;

	return val & (USER_ENT_HASH_SIZE - 1);
}

static void user_ent_add(unsigned int ino, char *task,
					int pid, int tid, int fd,
					char *task_ctx,
					char *sock_ctx)
{
	struct user_ent *p, **pp;

	p = malloc(sizeof(struct user_ent));
	if (!p) {
		fprintf(stderr, "ss: failed to malloc buffer\n");
		abort();
	}
	p->next = NULL;
	p->ino = ino;
	p->pid = pid;
	p->tid = tid;
	p->fd = fd;
	p->task = strdup(task);
	p->task_ctx = strdup(task_ctx);
	p->socket_ctx = strdup(sock_ctx);

	pp = &user_ent_hash[user_ent_hashfn(ino)];
	p->next = *pp;
	*pp = p;
}

/* The owner of a descriptor can point $PROC_ROOT/$ID/fd/$FD elsewhere
 * (e.g. at a file on a FUSE mount it serves) after readlink() saw a socket.
 * Pin the object and check it is still that socket before reading its label.
 * The check uses readlink(), which does not call into the filesystem of
 * the pinned object.
 */
static int user_ent_sock_context(const char *path, unsigned int ino,
				 char **context)
{
	unsigned int pinned;
	char self[64];
	char lnk[64];
	ssize_t len;
	int ret = -1;
	int fd;

	fd = open(path, O_PATH | O_CLOEXEC);
	if (fd < 0)
		return -1;

	snprintf(self, sizeof(self), "/proc/self/fd/%d", fd);
	len = readlink(self, lnk, sizeof(lnk) - 1);
	if (len > 0) {
		lnk[len] = '\0';
		if (sscanf(lnk, "socket:[%u]", &pinned) == 1 && pinned == ino)
			ret = getfilecon(self, context);
	}

	close(fd);
	return ret;
}

static void user_ent_hash_build_task(char *path, int pid, int tid)
{
	const char *no_ctx = "unavailable";
	char task[20] = { };
	int pos_id, pos_fd;
	char *task_context;
	struct dirent *d;
	DIR *dir;

	if (getpidcon(tid, &task_context) != 0)
		task_context = strdup(no_ctx);

	pos_id = strlen(path);	/* $PROC_ROOT/$ID/ */

	snprintf(path + pos_id, MAX_PATH_LEN - pos_id, "fd/");
	dir = opendir(path);
	if (!dir) {
		freecon(task_context);
		return;
	}

	pos_fd = strlen(path);	/* $PROC_ROOT/$ID/fd/ */

	while ((d = readdir(dir)) != NULL) {
		const char *pattern = "socket:[";
		char *sock_context;
		unsigned int ino;
		ssize_t link_len;
		char lnk[64];
		int fd;

		if (sscanf(d->d_name, "%d%*c", &fd) != 1)
			continue;

		snprintf(path + pos_fd, MAX_PATH_LEN - pos_fd, "%d", fd);

		link_len = readlink(path, lnk, sizeof(lnk) - 1);
		if (link_len == -1)
			continue;
		lnk[link_len] = '\0';

		if (strncmp(lnk, pattern, strlen(pattern)))
			continue;

		if (sscanf(lnk, "socket:[%u]", &ino) != 1)
			continue;

		if (!show_sock_ctx ||
		    user_ent_sock_context(path, ino, &sock_context) <= 0)
			sock_context = strdup(no_ctx);

		if (task[0] == '\0') {
			char task_root[MAX_PATH_LEN];
			char name[16];

			/* $PROC_ROOT/$PID/task/$TID/comm */
			snprintf(task_root, sizeof(task_root), "%s/%d/task",
				 getenv("PROC_ROOT") ? : "/proc", pid);

			if (get_task_name(task_root, tid, name, sizeof(name)) == 0)
				escape_str(task, name, sizeof(task));
		}

		user_ent_add(ino, task, pid, tid, fd, task_context, sock_context);
		freecon(sock_context);
	}

	freecon(task_context);
	closedir(dir);
}

void user_ent_destroy(void)
{
	struct user_ent *p, *p_next;
	int cnt = 0;

	while (cnt != USER_ENT_HASH_SIZE) {
		p = user_ent_hash[cnt];
		while (p) {
			free(p->task);
			free(p->task_ctx);
			free(p->socket_ctx);
			p_next = p->next;
			free(p);
			p = p_next;
		}
		cnt++;
	}
}

void user_ent_hash_build(void)
{
	const char *root = getenv("PROC_ROOT") ? : "/proc/";
	char name[MAX_PATH_LEN];
	struct dirent *d;
	int nameoff;
	DIR *dir;

	strlcpy(name, root, sizeof(name));

	if (strlen(name) == 0 || name[strlen(name) - 1] != '/')
		strcat(name, "/");

	nameoff = strlen(name);

	dir = opendir(name);
	if (!dir)
		return;

	while ((d = readdir(dir)) != NULL) {
		int pid;

		if (sscanf(d->d_name, "%d%*c", &pid) != 1)
			continue;

		snprintf(name + nameoff, sizeof(name) - nameoff, "%d/", pid);
		user_ent_hash_build_task(name, pid, pid);

		if (show_threads) {
			struct dirent *task_d;
			DIR *task_dir;

			snprintf(name + nameoff, sizeof(name) - nameoff, "%d/task/", pid);

			task_dir = opendir(name);
			if (!task_dir)
				continue;

			while ((task_d = readdir(task_dir)) != NULL) {
				int tid;

				if (sscanf(task_d->d_name, "%d%*c", &tid) != 1)
					continue;
				if (tid == pid)
					continue;

				snprintf(name + nameoff, sizeof(name) - nameoff, "%d/", tid);
				user_ent_hash_build_task(name, pid, tid);
			}
			closedir(task_dir);
		}
	}
	closedir(dir);
}
static int find_entry(unsigned int ino, char **buf, int type)
{
	struct user_ent *p;
	int cnt = 0;
	char *ptr;
	char thread_info[16] = {'\0', };
	char *new_buf;
	int len, new_buf_len;
	int buf_used = 0;
	int buf_len = 0;

	if (!ino)
		return 0;

	p = user_ent_hash[user_ent_hashfn(ino)];
	ptr = *buf = NULL;
	while (p) {
		if (p->ino != ino)
			goto next;

		while (1) {
			ptr = *buf + buf_used;

			if (show_threads)
				snprintf(thread_info, sizeof(thread_info), "tid=%d,", p->tid);

			switch (type) {
			case USERS:
				len = snprintf(ptr, buf_len - buf_used,
					"(\"%s\",pid=%d,%sfd=%d),",
					p->task, p->pid, thread_info, p->fd);
				break;
			case PROC_CTX:
				len = snprintf(ptr, buf_len - buf_used,
					"(\"%s\",pid=%d,%sproc_ctx=%s,fd=%d),",
					p->task, p->pid, thread_info,
					p->task_ctx, p->fd);
				break;
			case PROC_SOCK_CTX:
				len = snprintf(ptr, buf_len - buf_used,
					"(\"%s\",pid=%d,%sproc_ctx=%s,fd=%d,sock_ctx=%s),",
					p->task, p->pid, thread_info,
					p->task_ctx, p->fd,
					p->socket_ctx);
				break;
			default:
				fprintf(stderr, "ss: invalid type: %d\n", type);
				abort();
			}

			if (len < 0 || len >= buf_len - buf_used) {
				new_buf_len = buf_len + ENTRY_BUF_SIZE;
				new_buf = realloc(*buf, new_buf_len);
				if (!new_buf) {
					fprintf(stderr, "ss: failed to malloc buffer\n");
					abort();
				}
				*buf = new_buf;
				buf_len = new_buf_len;
				continue;
			} else {
				buf_used += len;
				break;
			}
		}
		cnt++;
next:
		p = p->next;
	}
	if (buf_used) {
		ptr = *buf + buf_used;
		ptr[-1] = '\0';
	}
	return cnt;
}

void proc_ctx_print(struct sockstat *s)
{
	char *buf;

	if (show_proc_ctx || show_sock_ctx) {
		if (find_entry(s->ino, &buf,
				(show_proc_ctx & show_sock_ctx) ?
				PROC_SOCK_CTX : PROC_CTX) > 0) {
			out(" users:(%s)", buf);
			free(buf);
		}
	} else if (show_processes || show_threads) {
		if (find_entry(s->ino, &buf, USERS) > 0) {
			out(" users:(%s)", buf);
			free(buf);
		}
	}

	field_next();
}
