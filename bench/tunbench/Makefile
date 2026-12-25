CFLAGS ?= -O2 -g -Wall -Wextra
BPF_VARIANTS = shortcut_flow5.o shortcut_pkt5.o shortcut_all.o

all: tunbench mixgen $(BPF_VARIANTS)

tunbench: tunbench.c
	$(CC) $(CFLAGS) -o $@ $< -luring -lpthread

mixgen: mixgen.c
	$(CC) $(CFLAGS) -o $@ $< -lpthread -lm

shortcut_flow5.o: shortcut.bpf.c
	clang -O2 -g -target bpf -DSLOW_PCT=5 -DSLOW_MODE=0 -I/usr/include/$(shell uname -m)-linux-gnu -c $< -o $@
shortcut_pkt5.o: shortcut.bpf.c
	clang -O2 -g -target bpf -DSLOW_PCT=5 -DSLOW_MODE=1 -I/usr/include/$(shell uname -m)-linux-gnu -c $< -o $@
shortcut_all.o: shortcut.bpf.c
	clang -O2 -g -target bpf -DSLOW_PCT=0 -I/usr/include/$(shell uname -m)-linux-gnu -c $< -o $@

clean:
	rm -f tunbench mixgen *.o
