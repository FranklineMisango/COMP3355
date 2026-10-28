set pagination off
set height 0

# Stop right after read(0, user.name, 0x20) and right after read(0, content, 0x160).
break *chat+0x77
break *chat+0x101

run < @INPUT@

printf "\n>>> [1] struct account right after read(0, user.name, 0x20) <<<\n"
printf "name    @ rbp-0x1b0\n"
printf "balance @ rbp-0x1a0\n"
x/24bx $rbp-0x1b0
p/d *(int*)($rbp-0x1a0)
p (char*)($rbp-0x1b0)

continue

printf "\n>>> [2] content[] distances in chat() <<<\n"
p/x $rbp-0x110
p/x $rbp-0x8
p/x $rbp+8
printf "content -> canary         = %#lx\n", (unsigned long)($rbp-0x8) - (unsigned long)($rbp-0x110)
printf "content -> saved rbp      = %#lx\n", (unsigned long)($rbp+0) - (unsigned long)($rbp-0x110)
printf "content -> return address = %#lx\n", (unsigned long)($rbp+8) - (unsigned long)($rbp-0x110)
