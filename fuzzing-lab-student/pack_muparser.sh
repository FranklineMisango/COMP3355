#!/usr/bin/env bash
cd /home/misango/codechest/COMP3355/fuzzing-lab-student
rm -rf work/muparser/submission
mkdir -p work/muparser/submission
limit=$((20*1024*1024))
total=0
count=0
# Use find with -printf and process in current shell
while IFS= read -r line; do
  size="${line%% *}"
  path="${line#* }"
  next=$((total + size))
  if (( next > limit )); then
    break
  fi
  total=$next
  count=$((count + 1))
  printf -v name 'seed-%04d.bin' "$count"
  cp "$path" "work/muparser/submission/$name"
done < <(find work/muparser/cloud/min -maxdepth 1 -type f -printf '%s %p\n' | sort -n)
echo "packed $count seed(s), $total bytes ($(awk -v b="$total" 'BEGIN{printf "%.2f", b/1048576}') MiB) into work/muparser/submission"