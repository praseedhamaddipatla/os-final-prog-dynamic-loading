#!/bin/bash
# builds the interpreter and the test program on x86-64 linux
#   usage: ./build.sh <where the interpreter will live at run time, e.g. /lib/myld>
set -e
cd "$(dirname "$0")"
INTERP=${1:-/lib/myld}
OUT=${2:-.}
FREE="-O1 -ffreestanding -nostdlib -fno-stack-protector -mgeneral-regs-only -fno-asynchronous-unwind-tables -fno-jump-tables"
HASH="-Wl,--hash-style=sysv"      # myld only understands the old sysv hash table

# the interpreter itself: a static pie with no relocations
gcc $FREE -static-pie -fPIE -fno-tree-loop-distribute-patterns -Wall -Wl,--build-id=none \
    -o $OUT/myld ../myld.c

gcc $FREE -fPIC -shared $HASH -Wl,-soname,libutil.so  -o $OUT/libutil.so libutil.c
gcc $FREE -fPIC -shared $HASH -Wl,-soname,libgreet.so -o $OUT/libgreet.so libgreet.c \
    -L$OUT -Wl,--no-as-needed -lutil
gcc $FREE -fPIE -pie -rdynamic $HASH -Wl,--dynamic-linker=$INTERP -o $OUT/app app.c \
    -L$OUT -Wl,--no-as-needed -lgreet -lutil
