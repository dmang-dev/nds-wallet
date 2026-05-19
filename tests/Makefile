# Host-side native build of the Phase 0 crypto KAT runner.
#
#   make            # build run_kats
#   make check      # build and run; exit 1 on any KAT failure
#   make clean

CC      ?= gcc
CFLAGS  ?= -O2 -Wall -std=c99
INCDIR  := ../include

run_kats: run_kats.c ../source/sha256.c ../source/sha512.c ../source/ripemd160.c ../source/hmac.c ../source/pbkdf2.c
	$(CC) $(CFLAGS) -I$(INCDIR) -o $@ run_kats.c

.PHONY: check clean
check: run_kats
	./run_kats

clean:
	rm -f run_kats run_kats.exe
