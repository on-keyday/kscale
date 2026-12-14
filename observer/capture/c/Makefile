# Packet observation eBPF object, loaded by observer/capture.
CFLAGS=-O2 -g -Wall -Werror -target bpf -fno-stack-protector

all: capture.o

capture.o: capture.c
	clang ${CFLAGS} -c -o $@ $<

.PHONY: all clean
clean:
	rm -f *.o
