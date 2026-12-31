/* Packer gates exercise transactions and source identity, not C runtime
 * admission.  Link this in place of src/runtime_probe.c so they need not
 * compile the direct loader. */
#include "runtime_probe.h"

int dlfrz_runtime_probe(const struct dlfrz_runtime_image *images,
                        size_t count, struct dlfrz_observed_facts *facts)
{
    (void)facts;
    return images != NULL && count != 0;
}
