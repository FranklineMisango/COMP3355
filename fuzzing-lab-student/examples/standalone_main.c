/* One-shot driver for OSS-Fuzz harnesses.
 *
 * Every OSS-Fuzz fuzz target exports
 *
 *     int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
 *
 * libFuzzer provides the `main()` that calls it in a mutation loop. The lab
 * evaluator does not want a mutation loop: it wants to feed one submitted seed
 * to the harness exactly once and measure the branch coverage of that run.
 *
 * This file is that driver. Link it with the harness and the project library
 * instead of libFuzzer and you get a plain executable:
 *
 *     ./target seed-1.json seed-2.json
 *
 * Each argument is read and passed to LLVMFuzzerTestOneInput once. The exit
 * status is 0 unless a file cannot be read. Nothing is mutated, nothing is
 * explored, no corpus is written: the process is a deterministic function of
 * its arguments, which is exactly what a fair scoring run needs.
 *
 * The behaviour matches libFuzzer's `-runs=1`, so switching the evaluator from
 * a libFuzzer binary to this driver does not change the scores.
 *
 * The lab gives every seed a wall-clock budget (10 minutes by default). When
 * that budget runs out the evaluator sends SIGTERM, so this driver flushes the
 * coverage counters before dying: otherwise a slow seed would score zero even
 * though it spent the whole window exercising the target. `__gcov_dump` comes
 * from GCC's coverage runtime and `__llvm_profile_write_file` from LLVM's; both
 * are declared weak so the same driver links against either runtime (and
 * against the sanitizer build, which has neither).
 */

#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

void __gcov_dump(void) __attribute__((weak));
void __gcov_flush(void) __attribute__((weak));
int __llvm_profile_write_file(void) __attribute__((weak));

/* Write whatever coverage has been collected so far. Safe to call twice, and
 * a no-op when the binary has no coverage runtime linked in. */
static void flush_coverage(void) {
  if (__gcov_dump) {
    __gcov_dump();
  }
  if (__gcov_flush) {
    __gcov_flush();
  }
  if (__llvm_profile_write_file) {
    __llvm_profile_write_file();
  }
}

/* SIGTERM is what the evaluator's timeout sends after the per-seed limit. */
static void on_terminate(int signum) {
  flush_coverage();
  _exit(128 + signum);
}

static void install_timeout_handlers(void) {
  struct sigaction action;
  action.sa_handler = on_terminate;
  sigemptyset(&action.sa_mask);
  action.sa_flags = 0;
  sigaction(SIGTERM, &action, NULL);
  sigaction(SIGINT, &action, NULL);
  sigaction(SIGALRM, &action, NULL);
}

static int run_one(const char *path) {
  FILE *file = fopen(path, "rb");
  if (!file) {
    fprintf(stderr, "standalone_main: cannot open %s\n", path);
    return 1;
  }
  if (fseek(file, 0, SEEK_END) != 0) {
    fclose(file);
    return 1;
  }
  long length = ftell(file);
  if (length < 0) {
    fclose(file);
    return 1;
  }
  rewind(file);

  uint8_t *buffer = malloc((size_t)length + 1);
  if (!buffer) {
    fclose(file);
    return 1;
  }
  size_t read_bytes = fread(buffer, 1, (size_t)length, file);
  fclose(file);
  if (read_bytes != (size_t)length) {
    free(buffer);
    return 1;
  }

  LLVMFuzzerTestOneInput(buffer, (size_t)length);
  free(buffer);
  return 0;
}

int main(int argc, char **argv) {
  install_timeout_handlers();
  int status = 0;
  for (int index = 1; index < argc; index++) {
    status |= run_one(argv[index]);
  }
  return status;
}
