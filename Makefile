# make        build ./nxray
# make bench  build ./bench, the traffic generator for overhead.py
# make clean  remove build files
BPFTOOL ?= bpftool
CFLAGS  ?= -O2 -g -Wall -Wextra

nxray: nxray.c diagnose.c diagnose.h nxray.h nxray.skel.h
	$(CC) $(CFLAGS) -o $@ nxray.c diagnose.c -lbpf -lelf -lz

# the compiled kernel side, embedded in a C header
nxray.skel.h: nxray.bpf.o
	$(BPFTOOL) gen skeleton $< name nxray_bpf > $@.tmp && mv $@.tmp $@

nxray.bpf.o: nxray.bpf.c nxray.h vmlinux.h
	clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 -c $< -o $@

# every kernel data structure, exported by the running kernel
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp && mv $@.tmp $@

bench: bench.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f nxray bench *.o *.skel.h vmlinux.h *.tmp

.PHONY: clean
