# Host-side native build of the Phase 0 crypto KAT runner.
#
# sha256.c and sha512.c share macro names (CH/MAJ/BSIG/SSIG) and a
# static W[] array, so they have to be compiled as separate translation
# units. We therefore link the source files rather than #include them.
#
#   make            # build run_kats
#   make check      # build and run; exit 1 on any KAT failure
#   make clean

CC      ?= gcc
CFLAGS  ?= -O2 -Wall -std=c99
INCDIR  := ../include
SRCDIR  := ../source

SRC_OBJS := sha256.o sha512.o ripemd160.o hmac.o pbkdf2.o

run_kats: run_kats.o $(SRC_OBJS)
	$(CC) $(CFLAGS) -o $@ $^

run_kats.o: run_kats.c
	$(CC) $(CFLAGS) -I$(INCDIR) -c -o $@ $<

%.o: $(SRCDIR)/%.c
	$(CC) $(CFLAGS) -I$(INCDIR) -c -o $@ $<

.PHONY: check clean
check: run_kats
	./run_kats

clean:
	rm -f *.o run_kats run_kats.exe
