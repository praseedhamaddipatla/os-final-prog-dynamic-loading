MYLD - tiny dynamic linker (mini ld.so)
=======================================================

what the kernel does
  execve("/bin/app") -> loads app, sees PT_INTERP "/lib/myld", loads myld too,
  starts at myld's entry with argc/argv/envp/auxv on the stack.

what myld does (user space, not kernel)
  1. reads the auxv: AT_PHDR, AT_PHNUM, AT_ENTRY  -> finds the main program
  2. reads its dynamic section, loads every DT_NEEDED library (recursively):
       pread64 the headers, mmap a PROT_NONE reservation, mmap each segment
       with MAP_FIXED (zeroing the end of the last file page for bss)
  3. relocations, all eager: RELATIVE, 64, GLOB_DAT, JUMP_SLOT
       symbol lookup = scan every object's symbol table, main program first
       a missing weak symbol becomes 0, a missing strong one is an error (exit 127)
  4. RELRO: mprotect the GNU_RELRO ranges read only
  5. runs each library's DT_INIT / DT_INIT_ARRAY (constructors)
  6. jumps to the main program's entry point

what it can NOT do (cannot run glibc programs / Java, only small
freestanding)
  TLS, IFUNC, lazy binding, dlopen, symbol versioning, DT_GNU_HASH
  (link programs with -Wl,--hash-style=sysv)

--------------------------------------------------------------------
to try o nnormal linux
--------------------------------------------------------------------
  cd tests
  mkdir -p ../out
  ./build.sh $PWD/../out/myld ../out     # builds myld, 2 libraries and an app
  cd ../out
  LD_LIBRARY_PATH=. MYLD_DEBUG=1 ./app
  # compare with the real linker:  LD_LIBRARY_PATH=. /lib64/ld-linux-x86-64.so.2 ./app
  # (same output)

  MYLD_DEBUG=1 prints (to stderr) where everything was loaded, e.g.
    myld: main program at 0x0000556445d50000
    myld: loaded libgreet.so at 0x00007f00fb33f000
    myld: loaded libutil.so at 0x00007f00fb33b000
    myld: applied 10 relocations
    myld: jumping to 0x0000556445d5109c

--------------------------------------------------------------------
to run
--------------------------------------------------------------------
  1. make -C user
  2. rm -f build/myld.data
  3. make -s myld.test            (or ./run_qemu myld to watch it live)

what each test file exercises
  app.c      main program, calls into the libraries   (JUMP_SLOT relocations)
  libgreet   needs libutil; calls back into app        (symbol lookup across objects,
             needs -rdynamic), has a function pointer table (RELATIVE),
             a constructor (DT_INIT_ARRAY), data used by others (GLOB_DAT)
  libutil    a leaf library with a data symbol
  libbad.c + bad2.c   undefined strong symbol -> "myld: undefined symbol: ..." exit 127
                      undefined weak symbol   -> becomes NULL, linking continues
