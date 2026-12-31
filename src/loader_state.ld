/* Give the loader's variables output sections of their own.  A startup image
 * saves and restores exactly these ranges, never the C library's state. */
SECTIONS
{
  .loader_data : ALIGN(64)
  {
    dlfrz_loader_data_start = .;
    *loader.o(.data .data.[!r]* .data.r[!e]* .data.re[!l]* .data.rel.[!r]*)
    . = ALIGN(16);
    dlfrz_loader_data_end = .;
  }
}
INSERT BEFORE .data;
SECTIONS
{
  .loader_bss (NOLOAD) : ALIGN(64)
  {
    dlfrz_loader_bss_start = .;
    /* Small variables first or last, not between large sparse tables. */
    *loader.o(.bss SORT_BY_ALIGNMENT(.bss.*))
    . = ALIGN(16);
    dlfrz_loader_bss_end = .;
  }
}
INSERT AFTER .bss;
