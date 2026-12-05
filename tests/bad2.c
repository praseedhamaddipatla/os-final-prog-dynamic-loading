extern int weak_is_null(void);
extern void call_missing(void);
static void out(const char *s, long n) {
  long ret;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(1L), "D"(1L), "S"(s), "d"(n) : "rcx", "r11", "memory");
}
__attribute__((force_align_arg_pointer)) void _start(void) {
  long ret;
  if (weak_is_null()) out("weak undefined symbol became NULL, good\n", 41);
  out("now calling the strong missing function\n", 40);
  call_missing();
  out("BUG: should never get here\n", 27);
  __asm__ volatile("syscall" : "=a"(ret) : "a"(231L), "D"(0L) : "rcx", "r11", "memory");
}
