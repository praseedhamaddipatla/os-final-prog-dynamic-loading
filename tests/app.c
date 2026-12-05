/* app: the main program. no libc, so it has its own _start */

extern void greet(const char *who);
extern void bump(void);
extern void runTable(void);
extern void showCounter(void);

// the library calls this one, so it has to be visible to the linker (-rdynamic)
const char *app_name(void) { return "app"; }

__attribute__((force_align_arg_pointer)) void _start(void) {
  long ret;
  greet("world");
  bump();
  bump();
  bump();
  showCounter();
  runTable();
  __asm__ volatile("syscall" : "=a"(ret) : "a"(231L), "D"(0L) : "rcx", "r11", "memory");
  for (;;) {
  }
}
