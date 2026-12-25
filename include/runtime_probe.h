/*
 * Pack-time admission of a target C runtime by the direct loader's own
 * private-layout validators.
 */
#ifndef DLFREEZE_RUNTIME_PROBE_H
#define DLFREEZE_RUNTIME_PROBE_H

#include <stddef.h>
#include <stdint.h>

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
 * keep process-global state and inspect target-controlled ELF metadata.  No
 * target code is executed.  Every other outcome, including failure to run the
 * probe, returns 0 so that the caller can select extraction.
 */
int dlfrz_runtime_probe(const struct dlfrz_runtime_image *images,
                        size_t count);

#endif /* DLFREEZE_RUNTIME_PROBE_H */
