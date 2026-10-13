# GDB script to inspect the MindVault heap for Task 2.
# Run:  gdb -q -x inspect.gdb ./mindvault
# (First create cmd.txt with the operation sequence, see the shell instructions)

set pagination off
set height 0
set disable-randomization on

# Stop at infer() entry: we can see heap after freeing both notes.
break *infer
run < cmd.txt

printf "\n>>> At infer() entry: heap after freeing both notes <<<\n"
heap
vis-heap-chunks
tcachebins
x/2gx &mem
printf "\n"

# Continue; the program will read the menu sequence from cmd.txt and
# call infer(), then show(). Break on show() to inspect before the dump.
break show
continue

printf "\n>>> At show(): heap state before the OOB dump <<<\n"
heap
tcachebins
x/2gx &mem
printf "\n"