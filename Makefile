CC = gcc
CFLAGS = -Wall -Wextra -g

all: disassembler disassembler1 test

disassembler: disassembler.c
	$(CC) $(CFLAGS) -o $@ $<

disassembler1: disassembler1.c
	$(CC) $(CFLAGS) -o $@ $<

test: test.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f disassembler disassembler1 test

.PHONY: all clean
