set pagination off
set height 0

# infer() runs after both deletes in the input; show() then dumps the freed note.
break infer
break show

run < @INPUT@

printf "\n>>> [1] infer(): heap after both notes were freed <<<\n"
x/2gx &mem
# pwndbg only (uncomment if installed):  tcachebins

continue

printf "\n>>> [2] show(): the dangling note still looks valid <<<\n"
p mem[0]
p mem[1]
printf "chunk of note 1 (freed):\n"
x/6gx mem[1]
printf "n->len  (offset 0, was tcache fd)  = "
p/x *(long*)mem[1]
printf "n->data (offset 8, was tcache key) = "
p (char*)mem[1]+8
printf "dump length is clamped to MAXDUMP = 512 by show()\n"
