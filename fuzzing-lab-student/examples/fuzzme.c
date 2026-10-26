#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 2;
  fseek(f, 0, SEEK_END);
  long size = ftell(f);
  rewind(f);
  char *buf = malloc((size_t)size + 1);
  if (!buf) return 2;
  size_t got = fread(buf, 1, (size_t)size, f);
  fclose(f);
  buf[got] = 0;

  if (got >= 4 && memcmp(buf, "FUZZ", 4) == 0) {
    if (got >= 8 && memcmp(buf + 4, "ME!", 3) == 0) {
      abort(); /* deliberately crash on FUZZME! */
    }
    puts("interesting");
  }
  free(buf);
  return 0;
}
