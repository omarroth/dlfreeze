#!/bin/bash
# 32-bit x86 builds have no in-process loader: check that they freeze and run
# real programs by extraction, and refuse what extraction cannot represent.
# usage: i386-extraction.sh BUILD_DIR [CC [CXX]]
set -u
BUILD=$(cd "${1:?build directory}" && pwd) || exit 2
CC=${2:-gcc -m32}
CXX=${3:-g++ -m32}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/dlfreeze-i386.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 2
passed=0
failed=0

ok() { echo "PASS $1"; passed=$((passed + 1)); }
bad() { echo "FAIL $1"; failed=$((failed + 1)); [ ! -s log ] || tail -5 log; }

cat > shared.c <<'EOF'
static __thread int calls = 3;
int shared_value(int x) { return x * 2 + calls++; }
EOF
cat > main.c <<'EOF'
#include <math.h>
#include <pthread.h>
#include <stdio.h>
int shared_value(int);
static void *thread(void *value) { *(int *)value += shared_value(1); return 0; }
int main(int argc, char **argv)
{
    volatile double two = 2;
    pthread_t id;
    int value = 4;

    if (pthread_create(&id, 0, thread, &value) || pthread_join(id, 0))
        return 1;
    printf("%d %s %.4f %d %d\n", (int)sizeof(void *),
           argc > 1 ? argv[1] : "-", pow(two, 0.5), value, shared_value(5));
    return 7;
}
EOF
cat > named.c <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
int main(void)
{
    void *handle = dlopen("libshared.so", RTLD_NOW);
    int (*value)(int);

    if (!handle)
        return puts(dlerror()), 1;
    value = (int (*)(int))dlsym(handle, "shared_value");
    printf("%d %d\n", value(5), value(5));
    return 0;
}
EOF
cat > static.c <<'EOF'
#include <stdio.h>
int main(void) { puts("static"); return 5; }
EOF
cat > throw.cc <<'EOF'
#include <iostream>
#include <stdexcept>
int main()
{
    try { throw std::runtime_error("caught"); }
    catch (const std::exception &error) { std::cout << error.what() << "\n"; }
}
EOF
set -e
$CC -shared -fPIC -Wl,-soname,libshared.so -o libshared.so shared.c
$CC -fPIE -pie -o pie main.c -L. -lshared -lm -pthread
$CC -fno-pie -no-pie -o exec main.c -L. -lshared -lm -pthread
$CC -o named named.c -ldl
$CC -static -o static static.c
$CXX -o throw throw.cc
set +e
[ "$(od -An -tu1 -j4 -N1 pie | tr -d ' ')" = 1 ] ||
    { echo "compiler does not produce 32-bit programs"; exit 2; }

# The frozen program must not need libshared.so from its original place.
check() {
    local name=$1 program=$2 want got want_rc got_rc
    shift 2
    want=$(LD_LIBRARY_PATH=. ./"$program" arg 2>&1); want_rc=$?
    if ! LD_LIBRARY_PATH=. "$BUILD/dlfreeze" "$@" -o frozen -- ./"$program" arg > log 2>&1; then
        bad "$name (pack)"
        return
    fi
    mv libshared.so away.so
    got=$(./frozen arg 2>&1); got_rc=$?
    mv away.so libshared.so
    if [ "$got" = "$want" ] && [ "$got_rc" = "$want_rc" ] && [ -n "$want" ]; then
        ok "$name"
    else
        bad "$name (rc $got_rc, expected $want_rc; output '$got', expected '$want')"
    fi
}

check "position-independent executable" pie
check "fixed-address executable" exec
check "static executable" static
check "C++ exceptions" throw
check "traced startup" pie -t
check "traced dlopen by name" named -t

# Extraction cannot serve captured files; this must fail, not half work.
echo data > input.txt
rm -f frozen
if "$BUILD/dlfreeze" -f "$PWD/input.txt" -o frozen -- ./static > log 2>&1 ||
   [ -e frozen ]; then
    bad "captured files are refused"
else
    ok "captured files are refused"
fi

# On a 64-bit host, a 64-bit program must be refused.
other=$(command -v od)
if [ "$(od -An -tu1 -j4 -N1 "$other" | tr -d ' ')" = 2 ]; then
    rm -f frozen
    if "$BUILD/dlfreeze" -o frozen -- "$other" > log 2>&1 ||
       [ -e frozen ]; then
        bad "64-bit programs are refused"
    else
        ok "64-bit programs are refused"
    fi
fi

echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
