/*
 * our dynamic linker (myld.c), running on our kernel
 *
 *   /bin/app            dynamically linked, its PT_INTERP is /lib/myld (NOT glibc's ld.so)
 *   /lib/myld           our interpreter (a mini ld.so, one file, no libc)
 *   /lib/libgreet.so    needs libutil.so, calls back into /bin/app
 *   /lib/libutil.so
 *
 * the kernel loads /bin/app AND /lib/myld, starts at myld with the auxv.
 * myld reads the auxv, loads the two libraries, does the relocations,
 * makes RELRO read only (mprotect), runs libgreet's constructor, and jumps
 * to app. MYLD_DEBUG=1 makes myld say what it does on stderr (the .debug file)
 */

#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
  char path[] = "/bin/app";
  char debug[] = "MYLD_DEBUG=1";
  char *argv[] = {path, 0};
  char *envp[] = {debug, 0};
  int status = 0;
  long child;

  puts("running /bin/app with our own interpreter (/lib/myld)");

  child = fork();
  if (child < 0) {
    puts("FAIL: fork");
    return 1;
  }

  if (child == 0) {
    execve(path, argv, envp);
    puts("FAIL: execve came back");  // only get here if exec didnt work
    _exit(127);
  }

  if (wait4(child, &status, 0, 0) != child) {
    puts("FAIL: wait4");
    return 1;
  }

  if (status == 0) {
    puts("PASS: app ran under myld and exited with status 0");
    return 0;
  }

  puts("FAIL: app did not exit with status 0");
  return 1;
}
