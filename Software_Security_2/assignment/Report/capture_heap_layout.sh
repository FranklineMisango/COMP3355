#!/usr/bin/env bash
# Task 2, Q4: capture the GDB heap layout used in Figure 4 as *text*
# (the report typesets it with \lstinputlisting, so no screenshot is needed).
#
# Run on the Ubuntu x86-64 VM (or inside the comp3355 container), from the
# task directory, where ./mindvault and ./mindvault.c are built with -g:
#
#   cd task2_mindvault_memory_clinic
#   bash ../Report/capture_heap_layout.sh > ../Report/Screenshots/task2_heap.txt
#
# The input sequence is the portable attack order of exploit.py (order 0):
#   infer, store0, store1, forget0, forget1, infer   <- break on THIS infer
set -u

IN=/tmp/mindvault_in.txt
printf '4\n1\nAAAA\n1\nBBBB\n3\n0\n3\n1\n4\n' > "$IN"

{
  echo '$ bash ../Report/capture_heap_layout.sh    # gdb -batch, break on the 2nd infer()'
  echo
  gdb -q -batch \
    -ex 'set pagination off' \
    -ex 'break infer' \
    -ex 'ignore 1 1' \
    -ex "run < $IN > /dev/null" \
    -ex 'set $h = (char*)mem[0] - ((unsigned long)mem[0] & 0xfff)' \
    -ex 'printf "== heap base and the chunks left by the warm-up infer() ==\n"' \
    -ex 'x/2gx $h' \
    -ex 'printf "   ^ 0x290 tcache_perthread_struct: tcache_init() on an empty heap\n"' \
    -ex 'x/4gx $h+0x290' \
    -ex 'printf "   ^ 0x50 secret chunk of the warm-up infer(), orphaned: \"TOP SECRET: HKU{\"\n"' \
    -ex 'x/2gx $h+0x2e0' \
    -ex 'x/2gx $h+0x2f0' \
    -ex 'printf "   ^ FILE for flag.txt, freed by fclose() (fd | key)\n"' \
    -ex 'printf "\n== 2nd infer(), before malloc(64): both notes are freed ==\n"' \
    -ex 'printf "$1 = %p        # mem[0] = note A\n", mem[0]' \
    -ex 'printf "$2 = %p        # mem[1] = note B\n", mem[1]' \
    -ex 'printf "$3 = %p        # mem[1]->data: start of the 512-byte dump\n", (char*)mem[1]+8' \
    -ex 'x/4gx (char*)mem[0]-0x10' \
    -ex 'x/4gx (char*)mem[1]-0x10' \
    -ex 'printf "   ^ A: fd (safe-linked NULL) | key     B: fd (safe-linked A) | key\n"' \
    -ex 'printf "   ^ show() reads B->fd as n->len and clamps it to MAXDUMP = 512\n"' \
    -ex 'finish' \
    -ex 'printf "\n== after infer() returned: the 0x50 secret chunk C follows B ==\n"' \
    -ex 'x/6gx (char*)mem[1]+0x60' \
    -ex 'printf "   ^ C: user data at %p = dump + 0x68 (104)\n", (char*)mem[1]+0x70' \
    -ex 'x/4gx (char*)mem[1]+0xb0' \
    -ex 'printf "   ^ top chunk, then the stale stdio buffer: flag at dump + 0xb8 (184)\n"' \
    ./mindvault 2>&1 |
    sed -e 's/\t/ /g' -e 's/[[:space:]]*$//' |
    grep -E '^(0x[0-9a-f]+: |   \^|== |\$[123] = |Breakpoint 1, infer)'
} | cat

