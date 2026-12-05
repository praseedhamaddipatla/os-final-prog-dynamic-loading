/* libutil.so: tiny helper library (no libc). libgreet depends on this one */

int util_calls = 0;   // a data symbol other libraries use (needs a GLOB_DAT relocation)

unsigned long util_strlen(const char *s) {
  unsigned long n = 0;
  util_calls++;
  while (s[n]) n++;
  return n;
}
