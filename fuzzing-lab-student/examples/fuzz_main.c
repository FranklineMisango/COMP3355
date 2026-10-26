/* Standalone seed runner for OSS-Fuzz style targets.
 *
 * OSS-Fuzz links each fuzz target against a fuzzing engine library. This file
 * is a minimal engine replacement: it reads one input file and calls the
 * target's LLVMFuzzerTestOneInput function exactly once.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#if defined(__clang__)
extern void __llvm_profile_write_file(void);
#endif

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s <input-file>\n", argv[0]);
    return 2;
  }

  FILE *file = fopen(argv[1], "rb");
  if (!file) {
    perror("fopen");
    return 2;
  }
  if (fseek(file, 0, SEEK_END) != 0) {
    fclose(file);
    return 2;
  }
  long size = ftell(file);
  if (size < 0) {
    fclose(file);
    return 2;
  }
  rewind(file);

  uint8_t *buffer = (uint8_t *)malloc((size_t)size + 1);
  if (!buffer) {
    fclose(file);
    return 2;
  }
  size_t read = fread(buffer, 1, (size_t)size, file);
  fclose(file);
  if (read != (size_t)size) {
    free(buffer);
    return 2;
  }
  buffer[size] = 0;

  int result = LLVMFuzzerTestOneInput(buffer, (size_t)size);
  free(buffer);

#if defined(__clang__)
  __llvm_profile_write_file();
#endif
  return result;
}
