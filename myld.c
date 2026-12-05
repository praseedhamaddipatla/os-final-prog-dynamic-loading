/*
 * myld.c - tiny dynamic linker
 *
 * what the kernel does: loads the program, sees PT_INTERP says "/lib/myld",
 * loads us too, then starts running at OUR _start with the usual stack
 * (argc, argv, envp, auxv).
 *
 * build:  gcc -O1 -static-pie -fPIE -nostdlib -ffreestanding -fno-stack-protector \
 *             -fno-jump-tables -mgeneral-regs-only -fno-tree-loop-distribute-patterns \
 *             -fno-asynchronous-unwind-tables -Wl,--build-id=none -o myld myld.c
 * (it has to end up with no relocations of its own, we dont relocate ourselves)
 */

typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef long i64;

/* elf structs */

typedef struct {
  u8 ident[16];
  u16 type, machine;
  u32 version;
  u64 entry, phoff, shoff;
  u32 flags;
  u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
} Ehdr;

typedef struct {
  u32 type, flags;
  u64 off, vaddr, paddr, filesz, memsz, align;
} Phdr;

typedef struct {
  i64 tag;
  u64 val;
} Dyn;

typedef struct {
  u32 name;
  u8 info, other;
  u16 shndx;
  u64 value, size;
} Sym;

typedef struct {
  u64 offset, info;
  i64 addend;
} Rela;

/* numbers we need */

#define PT_LOAD 1
#define PT_DYNAMIC 2
#define PT_PHDR 6
#define PT_GNU_RELRO 0x6474e552

#define DT_NEEDED 1
#define DT_PLTRELSZ 2
#define DT_HASH 4
#define DT_STRTAB 5
#define DT_SYMTAB 6
#define DT_RELA 7
#define DT_RELASZ 8
#define DT_INIT 12
#define DT_JMPREL 23
#define DT_INIT_ARRAY 25
#define DT_INIT_ARRAYSZ 27

#define R_X86_64_NONE 0
#define R_X86_64_64 1
#define R_X86_64_GLOB_DAT 6
#define R_X86_64_JUMP_SLOT 7
#define R_X86_64_RELATIVE 8

#define AT_PHDR 3
#define AT_PHNUM 5
#define AT_ENTRY 9

#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_mmap 9
#define SYS_mprotect 10
#define SYS_pread64 17
#define SYS_exit_group 231

#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20

#define PAGE 0x1000UL

/* syscalls */

static long sys(long n, long a, long b, long c, long d, long e, long f) {
  long ret;
  register long r10 __asm__("r10") = d;
  register long r8 __asm__("r8") = e;
  register long r9 __asm__("r9") = f;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                   : "rcx", "r11", "memory");
  return ret;
}

// the kernel gives back -errno (-1 .. -4095) when something goes wrong
static int failed(long r) { return (u64)r >= (u64)-4095L; }

/* tiny string + print helpers */

static int debug = 0;

static u64 slen(const char *s) {
  u64 n = 0;
  while (s[n]) n++;
  return n;
}

static int same(const char *a, const char *b) {
  u64 i = 0;
  while (a[i] && a[i] == b[i]) i++;
  return a[i] == b[i];
}

static void say(const char *s) { sys(SYS_write, 2, (long)s, (long)slen(s), 0, 0, 0); }

static void sayHex(u64 v) {
  char buf[19];
  int i;
  buf[0] = '0';
  buf[1] = 'x';
  for (i = 0; i < 16; i++) buf[2 + i] = "0123456789abcdef"[(v >> (60 - 4 * i)) & 15];
  buf[18] = 0;
  say(buf);
}

static void sayNum(u64 v) {
  char buf[24];
  int n = 22;
  buf[23] = 0;
  if (v == 0) buf[n--] = '0';
  while (v > 0) {
    buf[n--] = (char)('0' + v % 10);
    v = v / 10;
  }
  say(buf + n + 1);
}

// print an error and quit. 127 is what a shell says for "cant run that"
static void die(const char *a, const char *b) {
  say("myld: ");
  say(a);
  say(b);
  say("\n");
  sys(SYS_exit_group, 127, 0, 0, 0, 0, 0);
  for (;;) {
  }
}

static void zero(char *p, u64 n) {
  u64 i;
  for (i = 0; i < n; i++) p[i] = 0;
}

/* list of loaded objects */

#define MAXOBJ 16

struct Obj {
  u64 base;             // load bias (add to every vaddr in the file)
  Dyn *dyn;             // its dynamic section, in memory
  char *strtab;
  Sym *symtab;
  u32 nsyms;            // from DT_HASH (nchain), so we know how many symbols to scan
  Rela *rela;
  u64 relasz;
  Rela *jmprel;
  u64 pltrelsz;
  void (*init)(void);
  void (**initArray)(void);
  u64 initArraySz;
  u64 relroStart, relroLen;
  char name[64];
};

static struct Obj objs[MAXOBJ];
static int nobjs = 0;
static char *libPath = 0;      // value of LD_LIBRARY_PATH, if there is one
static u64 relocCount = 0;

/* reading the dynamic section */

static void readDynamic(struct Obj *o) {
  Dyn *d;
  for (d = o->dyn; d->tag != 0; d++) {
    u64 v = d->val;
    if (d->tag == DT_STRTAB) o->strtab = (char *)(o->base + v);
    else if (d->tag == DT_SYMTAB) o->symtab = (Sym *)(o->base + v);
    else if (d->tag == DT_HASH) o->nsyms = ((u32 *)(o->base + v))[1];  // sysv hash: [nbucket, nchain, ...]
    else if (d->tag == DT_RELA) o->rela = (Rela *)(o->base + v);
    else if (d->tag == DT_RELASZ) o->relasz = v;
    else if (d->tag == DT_JMPREL) o->jmprel = (Rela *)(o->base + v);
    else if (d->tag == DT_PLTRELSZ) o->pltrelsz = v;
    else if (d->tag == DT_INIT) o->init = (void (*)(void))(o->base + v);
    else if (d->tag == DT_INIT_ARRAY) o->initArray = (void (**)(void))(o->base + v);
    else if (d->tag == DT_INIT_ARRAYSZ) o->initArraySz = v;
  }
}

/* finding + mapping a library */

static char pathBuf[256];

// tries "dir/name" (dir is dirLen chars, not null terminated). returns an fd or negative
static long tryOpen(const char *dir, u64 dirLen, const char *name) {
  u64 n = 0, i;
  for (i = 0; i < dirLen && n < 200; i++) pathBuf[n++] = dir[i];
  if (dirLen > 0) pathBuf[n++] = '/';
  for (i = 0; name[i] && n < 250; i++) pathBuf[n++] = name[i];
  pathBuf[n] = 0;
  return sys(SYS_open, (long)pathBuf, 0, 0, 0, 0, 0);
}

static long findLib(const char *name) {
  long fd;
  u64 i;

  // a name with a slash in it is used as is
  for (i = 0; name[i]; i++)
    if (name[i] == '/') return tryOpen("", 0, name);

  // then every dir in LD_LIBRARY_PATH (an empty dir means the current directory)
  if (libPath) {
    u64 start = 0;
    for (i = 0;; i++) {
      if (libPath[i] == ':' || libPath[i] == 0) {
        fd = tryOpen(libPath + start, i - start, name);
        if (!failed(fd)) return fd;
        start = i + 1;
        if (libPath[i] == 0) break;
      }
    }
  }

  fd = tryOpen("/lib", 4, name);
  if (!failed(fd)) return fd;
  return tryOpen("/usr/lib", 8, name);
}

// maps one PT_LOAD of a library at base + vaddr
static void mapSeg(long fd, Phdr *p, u64 base) {
  u64 begSeg = (base + p->vaddr) & ~(PAGE - 1);
  u64 dataEnd = base + p->vaddr + p->filesz;
  u64 fileEnd = (dataEnd + PAGE - 1) & ~(PAGE - 1);
  u64 endSeg = (base + p->vaddr + p->memsz + PAGE - 1) & ~(PAGE - 1);
  long prot = 0;
  long r;
  u64 anonStart;

  if (p->flags & 4) prot |= PROT_READ;
  if (p->flags & 2) prot |= PROT_WRITE;
  if (p->flags & 1) prot |= PROT_EXEC;

  // the part that comes from the file
  if (p->filesz > 0) {
    r = sys(SYS_mmap, (long)begSeg, (long)(fileEnd - begSeg), prot, MAP_PRIVATE | MAP_FIXED, fd,
            (long)(p->off & ~(PAGE - 1)));
    if (failed(r)) die("mmap of a segment failed", "");
    // the end of the last file page has junk in it, bss starts there so it has to be 0
    // (only if its writable, we cant write to a read only page)
    if ((p->flags & 2) && fileEnd > dataEnd) zero((char *)dataEnd, fileEnd - dataEnd);
  }

  // the rest of the segment (bss) is just zero pages
  anonStart = p->filesz > 0 ? fileEnd : begSeg;
  if (endSeg > anonStart) {
    r = sys(SYS_mmap, (long)anonStart, (long)(endSeg - anonStart), prot,
            MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
    if (failed(r)) die("mmap of bss failed", "");
  }
}

static u64 hdrBuf[512];  // 4096 bytes, big enough for the elf header + program headers

// loads a library (and remembers it). if its already loaded, does nothing
static void loadLib(const char *name) {
  Ehdr *eh = (Ehdr *)hdrBuf;
  Phdr *ph;
  struct Obj *o;
  u64 lo = ~0UL, hi = 0, base;
  long fd, got, r;
  int i;

  for (i = 0; i < nobjs; i++)
    if (same(objs[i].name, name)) return;
  if (nobjs >= MAXOBJ) die("too many libraries", "");

  fd = findLib(name);
  if (failed(fd)) die("cannot find library ", name);

  got = sys(SYS_pread64, fd, (long)hdrBuf, 4096, 0, 0, 0);
  if (got < (long)sizeof(Ehdr)) die("cannot read ", name);
  if (eh->ident[0] != 0x7f || eh->ident[1] != 'E' || eh->ident[2] != 'L' || eh->ident[3] != 'F')
    die("not an elf file: ", name);
  if (eh->type != 3 || eh->machine != 62) die("not a x86-64 shared library: ", name);
  if (eh->phoff + (u64)eh->phnum * sizeof(Phdr) > 4096) die("program headers too far in: ", name);
  ph = (Phdr *)((char *)hdrBuf + eh->phoff);

  // how much address space does the whole library need?
  for (i = 0; i < eh->phnum; i++) {
    if (ph[i].type == PT_LOAD) {
      if ((ph[i].vaddr & ~(PAGE - 1)) < lo) lo = ph[i].vaddr & ~(PAGE - 1);
      if (ph[i].vaddr + ph[i].memsz > hi) hi = ph[i].vaddr + ph[i].memsz;
    }
  }
  if (hi == 0) die("no loadable segments in ", name);
  hi = (hi + PAGE - 1) & ~(PAGE - 1);

  // grab the whole range first (PROT_NONE) so the segments land together, then map over it
  r = sys(SYS_mmap, 0, (long)(hi - lo), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (failed(r)) die("cannot reserve address space for ", name);
  base = (u64)r - lo;

  o = &objs[nobjs++];
  o->base = base;
  for (i = 0; i < 63 && name[i]; i++) o->name[i] = name[i];
  o->name[i] = 0;

  for (i = 0; i < eh->phnum; i++) {
    if (ph[i].type == PT_LOAD) mapSeg(fd, &ph[i], base);
    else if (ph[i].type == PT_DYNAMIC) o->dyn = (Dyn *)(base + ph[i].vaddr);
    else if (ph[i].type == PT_GNU_RELRO) {
      o->relroStart = (base + ph[i].vaddr) & ~(PAGE - 1);
      o->relroLen = ((base + ph[i].vaddr + ph[i].memsz + PAGE - 1) & ~(PAGE - 1)) - o->relroStart;
    }
  }
  sys(SYS_close, fd, 0, 0, 0, 0, 0);
  if (o->dyn == 0) die("no dynamic section in ", name);
  readDynamic(o);

  if (debug) {
    say("myld: loaded ");
    say(name);
    say(" at ");
    sayHex(base);
    say("\n");
  }
}

/* symbols + relocations */

// looks for a defined symbol called name in every object, main program first.
// *found says if we got one
static u64 lookup(const char *name, int *found) {
  int i;
  u32 j;
  *found = 0;
  for (i = 0; i < nobjs; i++) {
    struct Obj *o = &objs[i];
    for (j = 0; j < o->nsyms; j++) {
      Sym *s = &o->symtab[j];
      if (s->shndx == 0) continue;           // undefined here, someone else defines it
      if ((s->info >> 4) == 0) continue;     // local symbols dont count
      if (!same(o->strtab + s->name, name)) continue;
      *found = 1;
      if (s->shndx == 0xfff1) return s->value;  // SHN_ABS, no base added
      return o->base + s->value;
    }
  }
  return 0;
}

static void doRela(struct Obj *o, Rela *list, u64 size) {
  u64 count = size / sizeof(Rela);
  u64 k;
  for (k = 0; k < count; k++) {
    Rela *r = &list[k];
    u32 type = (u32)(r->info & 0xffffffffUL);
    u32 symIdx = (u32)(r->info >> 32);
    u64 *where = (u64 *)(o->base + r->offset);

    if (type == R_X86_64_NONE) continue;

    if (type == R_X86_64_RELATIVE) {
      *where = o->base + (u64)r->addend;   // B + A
      relocCount++;
      continue;
    }

    if (type == R_X86_64_64 || type == R_X86_64_GLOB_DAT || type == R_X86_64_JUMP_SLOT) {
      Sym *s = &o->symtab[symIdx];
      const char *nm = o->strtab + s->name;
      int found;
      u64 val = lookup(nm, &found);
      if (!found) {
        if ((s->info >> 4) == 2) val = 0;   // weak and missing is allowed, it becomes 0
        else {
          if (o->nsyms == 0 && debug) say("myld: (no DT_HASH somewhere, link with --hash-style=sysv)\n");
          die("undefined symbol: ", nm);
        }
      }
      if (type == R_X86_64_64) *where = val + (u64)r->addend;   // S + A
      else *where = val;                                        // S
      relocCount++;
      continue;
    }

    // TLS, IRELATIVE, COPY, ... we dont do those
    say("myld: unsupported relocation type ");
    sayNum(type);
    say(" in ");
    die(o->name, "");
  }
}

/* main */

// reads one "NAME=value" out of the environment
static char *getEnv(char **envp, const char *key) {
  int i;
  u64 k = slen(key);
  for (i = 0; envp[i]; i++) {
    u64 j = 0;
    while (j < k && envp[i][j] == key[j]) j++;
    if (j == k && envp[i][k] == '=') return envp[i] + k + 1;
  }
  return 0;
}

// called from _start (below) with the stack pointer the kernel gave us.
// returns where the main program starts
u64 ldmain(u64 *sp) {
  long argc = (long)sp[0];
  char **argv = (char **)(sp + 1);
  char **envp = argv + argc + 1;
  char **e = envp;
  u64 *aux;
  u64 phdrAddr = 0, phnum = 0, entry = 0;
  Phdr *ph;
  struct Obj *m;
  char *dbg;
  u64 i;

  // the auxv is right after the environment strings
  while (*e) e++;
  for (aux = (u64 *)(e + 1); aux[0] != 0; aux += 2) {
    if (aux[0] == AT_PHDR) phdrAddr = aux[1];
    else if (aux[0] == AT_PHNUM) phnum = aux[1];
    else if (aux[0] == AT_ENTRY) entry = aux[1];
  }
  if (phdrAddr == 0 || entry == 0) die("the kernel did not give us AT_PHDR / AT_ENTRY", "");

  libPath = getEnv(envp, "LD_LIBRARY_PATH");
  dbg = getEnv(envp, "MYLD_DEBUG");
  debug = dbg && dbg[0] == '1';

  // the main program is object 0. its load bias is where its headers really are
  // minus where the file says they should be (PT_PHDR)
  m = &objs[nobjs++];
  ph = (Phdr *)phdrAddr;
  m->name[0] = 0;
  for (i = 0; i < phnum; i++) {
    if (ph[i].type == PT_PHDR) m->base = phdrAddr - ph[i].vaddr;
  }
  for (i = 0; i < phnum; i++) {
    if (ph[i].type == PT_DYNAMIC) m->dyn = (Dyn *)(m->base + ph[i].vaddr);
    else if (ph[i].type == PT_GNU_RELRO) {
      m->relroStart = (m->base + ph[i].vaddr) & ~(PAGE - 1);
      m->relroLen = ((m->base + ph[i].vaddr + ph[i].memsz + PAGE - 1) & ~(PAGE - 1)) - m->relroStart;
    }
  }
  if (m->dyn == 0) die("main program has no dynamic section", "");
  readDynamic(m);
  if (debug) {
    say("myld: main program at ");
    sayHex(m->base);
    say("\n");
  }

  // load libraries. objs[] grows while we go, so this also gets the libraries' libraries
  for (i = 0; i < (u64)nobjs; i++) {
    Dyn *d;
    for (d = objs[i].dyn; d->tag != 0; d++)
      if (d->tag == DT_NEEDED) loadLib(objs[i].strtab + d->val);
  }

  // relocations (eager: functions too, no lazy binding)
  for (i = 0; i < (u64)nobjs; i++) {
    if (objs[i].rela) doRela(&objs[i], objs[i].rela, objs[i].relasz);
    if (objs[i].jmprel) doRela(&objs[i], objs[i].jmprel, objs[i].pltrelsz);
  }
  if (debug) {
    say("myld: applied ");
    sayNum(relocCount);
    say(" relocations\n");
  }

  // relro: the GOT is done being written, make it read only
  for (i = 0; i < (u64)nobjs; i++) {
    if (objs[i].relroLen > 0) {
      long r = sys(SYS_mprotect, (long)objs[i].relroStart, (long)objs[i].relroLen, PROT_READ, 0, 0, 0);
      if (failed(r)) say("myld: warning, mprotect for relro failed\n");
    }
  }

  // constructors, last loaded first (so a library's own libraries go before it).
  // the main program's are run by its own startup code, not us
  for (i = (u64)nobjs - 1; i >= 1; i--) {
    struct Obj *o = &objs[i];
    u64 n, count;
    if (o->init) o->init();
    count = o->initArraySz / sizeof(void *);
    for (n = 0; n < count; n++) o->initArray[n]();
  }

  if (debug) {
    say("myld: jumping to ");
    sayHex(entry);
    say("\n");
  }
  return entry;
}

// real entry point. rsp points at argc. we call ldmain, then restore rsp
// so the main program sees the stack exactly like the kernel made it
__asm__(".globl _start\n"
        "_start:\n"
        "  mov %rsp, %rbx\n"        // remember the original stack pointer (rbx survives the call)
        "  mov %rsp, %rdi\n"        // first argument = stack pointer
        "  and $-16, %rsp\n"        // calls want a 16 byte aligned stack
        "  call ldmain\n"
        "  mov %rbx, %rsp\n"        // put the stack back
        "  xor %edx, %edx\n"        // rdx = 0 means "no atexit function" in the abi
        "  jmp *%rax\n");           // go run the program
