# Terminal screenshots used by the report

The two GDB sessions in the report are meant to be **screenshots of a real
terminal**, not typed transcripts. The report contains a small macro
(`\gdbevidence`) that uses the PNG when it exists and falls back to the `.txt`
transcript otherwise, so the document always builds.

| Figure | File to save | What it must show |
|---|---|---|
| `fig:t1_gdb`  | `task1_gdb_probe.png` | GDB probe of `feedback()`: canary at `fs:0x28`, the `%65$p`/`%67$p` stack slots, `x/2i` of the leaked `main+0x4e` address |
| `fig:t2_heap` | `task2_heap.png`     | Heap at the second `infer()`: `tcache_perthread_struct`, freed notes A and B with `fd`/`key`, secret chunk C, top chunk |

Task 3 needs no new capture: `task3.png` is already a real Ubuntu screenshot of
`python3 exploit.py` and is used for `fig:t3_toctou` (the purchase receipt,
`CHECK passed`, the `profile.dat` swap, `Profile applied: key=1 badge=1` and the
vault flag are all visible). The older `task3_toctou.txt` transcript is kept only
as an archive; the report no longer includes it.

## Capturing

Run the commands in the appendix "Reproducing the GDB Evidence" of the report on the
Ubuntu x86-64 VM (or in the
`comp3355` container), then save the terminal window. On the VM:

* GNOME Terminal: **File -> Save Contents...**, choose "Save as: PNG" if your
  terminal offers it; otherwise take a window screenshot with
  `gnome-screenshot -w -f Report/Screenshots/task1_gdb_probe.png`.
* `xterm`/`konsole`: `import -window "$(xdotool getactivewindow)" out.png`
  (ImageMagick) or the terminal's own "Save output as image" action.
* Keep the prompt, the typed commands and the output visible; do not crop away the
  `(gdb)` lines, they are the evidence that the session was interactive.

Suggested sizes: width at least 1000 px so the 0.95\textwidth figure stays legible.
After adding a PNG, rebuild (`pdflatex report && biber report && pdflatex report &&
pdflatex report` from `Report/`) and the transcript is replaced automatically.

## Regenerating the transcripts (fallback only)

* `Screenshots/task1_gdb_probe.txt` - commands listed in the appendix section "Task 1
  --- format-string probe".
* `Screenshots/task2_heap.txt` - `bash Report/capture_heap_layout.sh` from the VM,
  with `mindvault` built from `assignment/task2_mindvault_memory_clinic/`.
