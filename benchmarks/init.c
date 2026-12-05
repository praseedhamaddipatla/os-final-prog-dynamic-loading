#include <stdint.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef BENCH_BIN_DIR
#define BENCH_BIN_DIR "/bin"
#endif

#define WARMUPS 8
#define SAMPLES 128
#define SUCCESS 42

struct Workload {
  const char *name;
  char *path;
  char *library;
};

static const struct Workload workloads[] = {
    {"fork_wait", 0, 0},
    {"fixed_elf", BENCH_BIN_DIR "/bench-fixed", 0},
    {"pie_no_interp", BENCH_BIN_DIR "/bench-pie", 0},
    {"glibc_pie", BENCH_BIN_DIR "/bench-glibc", 0},
    {"glibc_pie_dlopen", BENCH_BIN_DIR "/bench-glibc", BENCH_BIN_DIR "/bench-lib.so"},
};

enum { WORKLOAD_COUNT = sizeof(workloads) / sizeof(workloads[0]) };
static uint64_t samples[WORKLOAD_COUNT][SAMPLES];

static uint64_t ticks(void) {
  uint32_t low, high;
  asm volatile("lfence; rdtsc; lfence" : "=a"(low), "=d"(high) : : "memory");
  return ((uint64_t)high << 32) | low;
}

static char *append(char *out, const char *str) {
  while (*str) *out++ = *str++;
  return out;
}

static char *appendNumber(char *out, uint64_t number) {
  char digits[20];
  int count = 0;
  do {
    digits[count++] = '0' + number % 10;
    number /= 10;
  } while (number);
  while (count) *out++ = digits[--count];
  return out;
}

static int launch(const struct Workload *workload, uint64_t *elapsed) {
  char *argv[] = {workload->path, workload->library, 0};
  char *envp[] = {0};
  int status;

  uint64_t start = ticks();
  pid_t child = fork();
  if (child == 0) {
    if (workload->path) {
      execve(workload->path, argv, envp);
      _exit(127);
    }
    _exit(SUCCESS);
  }
  if (child < 0 || wait4(child, &status, 0, 0) != child) return -1;
  uint64_t end = ticks();
  if (end <= start) return -1;
  *elapsed = end - start;
  return status;
}

int main(void) {
  char option;
  int count = WORKLOAD_COUNT - 1;
  if (read(0, &option, 1) == 1 && option == 'd') count++;

  for (int round = 0; round < WARMUPS + SAMPLES; round++) {
    //rotate which workload goes first so each sees the same run conditions
    for (int i = 0; i < count; i++) {
      int index = (round + i) % count;
      uint64_t elapsed;
      int status = launch(&workloads[index], &elapsed);
      if (status != (SUCCESS << 8)) {
        char line[96];
        char *out = append(line, "FAIL,");
        out = append(append(out, workloads[index].name), ",");
        if (status < 0) out = append(out, "fork, wait or clock error");
        else out = appendNumber(out, status);
        *out = 0;
        puts(line);
        return 1;
      }
      if (round >= WARMUPS) samples[index][round - WARMUPS] = elapsed;
    }
  }

  //print after all timed runs so serial output stays out of the benchmark
  for (int i = 0; i < count; i++) {
    for (int run = 0; run < SAMPLES; run++) {
      char line[96];
      char *out = append(line, "SAMPLE,");
      out = append(append(out, workloads[i].name), ",");
      out = appendNumber(out, run);
      out = appendNumber(append(out, ","), samples[i][run]);
      *out = 0;
      puts(line);
    }
  }
  if (count < WORKLOAD_COUNT) puts("SKIP,glibc_pie_dlopen");
  puts("PASS: ELF launch benchmark");
  return 0;
}
