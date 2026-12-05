#include <dlfcn.h>

int main(int argc, char **argv) {
  if (argc == 1) return 42;

  void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!library) return 43;
  int (*answer)(void) = (int (*)(void))dlsym(library, "benchAnswer");
  if (!answer || answer() != 42) return 44;
  return dlclose(library) == 0 ? 42 : 45;
}
