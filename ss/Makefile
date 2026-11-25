# SPDX-License-Identifier: GPL-2.0
SSOBJ = ss.o output.o sock.o filter.o users.o service.o \
	inet.o tcp.o sctp.o bpf.o \
	unix.o packet.o xdp.o netlink.o vsock.o tipc.o \
	events.o summary.o ssfilter_check.o ssfilter.tab.o

include ../config.mk

all: ss

ss: $(SSOBJ) $(LIBNETLINK)
	$(QUIET_LINK)$(CC) $^ $(LDFLAGS) $(LDLIBS) -o $@

ssfilter.tab.c: ssfilter.y
	$(QUIET_YACC)$(YACC) -b ssfilter ssfilter.y

install: all
	install -m 0755 ss $(DESTDIR)$(SBINDIR)

clean:
	rm -f $(SSOBJ) ss ssfilter.tab.c
