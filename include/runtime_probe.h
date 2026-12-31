/*
 * Pack-time admission of a target C runtime by the direct loader's own
 * private-layout validators.
 */
#ifndef DLFREEZE_RUNTIME_PROBE_H
#define DLFREEZE_RUNTIME_PROBE_H

#include <stddef.h>
#include <stdint.h>

#include "glibc_facts.h"
#include "musl_facts.h"

/* At most one has a nonzero version. */
struct dlfrz_observed_facts {
    struct dlfrz_musl_facts musl;
    struct dlfrz_glibc_facts glibc;
};

struct dlfrz_runtime_image {
    const uint8_t *bytes;
    size_t size;
};

#define DLFRZ_RUNTIME_PROBE_MAX_LIBS 4

/*
 * images[0] is the program interpreter and the remaining images are the C
 * library objects packed beside it.  For musl the interpreter is also the C
 * library, so it must be the only image.
 *
 * Returns 1 only when the loader embedded in a direct artifact would accept
 * the same bytes at startup.  The validators run in a disposable child: they
 * keep process-global state and inspect target-controlled ELF metadata.
 *
 * They recognize a build by its machine code, which varies with the compiler.
 * A libc they do not recognize is run instead, under src/musl_observer.c or
 * src/glibc_observer.c, in a process of its own.  If that establishes every
 * fact the loader needs they are returned in facts, which the artifact must
 * then carry; otherwise both versions are zero.  DLFREEZE_NO_OBSERVE=1 stops
 * the packer from running target code.
 *
 * Every other outcome, including failure to run the probe, returns 0 so that
 * the caller can select extraction.
 */
int dlfrz_runtime_probe(const struct dlfrz_runtime_image *images,
                        size_t count, struct dlfrz_observed_facts *facts);

#endif /* DLFREEZE_RUNTIME_PROBE_H */
