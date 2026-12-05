/* libgreet.so: depends on libutil.so, and calls back into the main program */

extern unsigned long util_strlen(const char *s);   // from libutil.so  (JUMP_SLOT)
extern int util_calls;                             // from libutil.so  (GLOB_DAT)
extern const char *app_name(void);                 // from the MAIN PROGRAM (needs -rdynamic)

int counter = 0;                                   // data other objects use

static long sys3(long n, long a, long b, long c) {
  long ret;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
  return ret;
}

static void say(const char *s) { sys3(1, 1, (long)s, (long)util_strlen(s)); }

static void sayNum(long v) {
  char buf[24];
  int n = 22;
  buf[23] = 0;
  if (v == 0) buf[n--] = '0';
  while (v > 0) {
    buf[n--] = (char)('0' + v % 10);
    v /= 10;
  }
  say(buf + n + 1);
}

static void tableCall(void) { say("  the function pointer table works\n"); }

// a pointer stored in data: the linker turns this into a RELATIVE relocation
static void (*table[])(void) = {tableCall};

void greet(const char *who) {
  say("hello, ");
  say(who);
  say(" (the program is called \"");
  say(app_name());
  say("\")\n");
}

void bump(void) { counter++; }
void runTable(void) { table[0](); }
void showCounter(void) {
  say("  counter = ");
  sayNum(counter);
  say("\n  util_calls > 0: ");
  say(util_calls > 0 ? "yes\n" : "no\n");
}

// goes in .init_array, so the linker has to run it before the program starts
__attribute__((constructor)) static void startup(void) { say("libgreet: constructor ran\n"); }
