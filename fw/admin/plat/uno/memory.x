/* Copyright (c) Microsoft Corporation. */
/* Licensed under the MIT License. */

/* Admin core (CP0) memory map. The admin image runs entirely from CP0 DTCM:

     0x2000_0000  RAM    128 KB   .data, .bss and the stack. The previous boot
                                  stage writes .data here (global 0x6020_0000).
     0x2002_0000  FLASH  0x1FB00  Vector table, code and read-only data (global
                                  0x6022_0000). The HSM image's start-up
                                  trampoline sends CP0 to this vector table.
     0x2003_FB00         0x500    Status words read by the SP: liveliness and
                                  the crash dump (rdl `admin_dtcm`). Not linked.
*/
MEMORY
{
    FLASH : ORIGIN = 0x20020000, LENGTH = 0x1FB00
    RAM   : ORIGIN = 0x20000000, LENGTH = 128K
}

/* The stack is the top STACK_SIZE bytes of RAM. A no-access MPU region of
   STACK_GUARD_SIZE bytes just below it turns an overflow into a fault. */
STACK_SIZE = 16K;
STACK_GUARD_SIZE = 256;
_stack_start = ORIGIN(RAM) + LENGTH(RAM);
__stack_limit__ = _stack_start - STACK_SIZE;
__stack_guard__ = __stack_limit__ - STACK_GUARD_SIZE;

/* .data has no load copy: the previous boot stage writes .data straight to
   its run address, and the reset handler doesn't copy it (cortex-m-rt's
   skip-data-copy feature, turned on in app/Cargo.toml). This block is the
   .data rule of cortex-m-rt 0.7.7's link.x without AT>FLASH (and with its end
   aligned to 16 bytes), and LLD's
   OVERWRITE_SECTIONS puts it in place of that one. */
OVERWRITE_SECTIONS
{
    .data : ALIGN(4)
    {
        . = ALIGN(4);
        __sdata = .;
        /* DEFAULT_DATA (app/src/main.rs, in the plain .data section) keeps
           .data from being empty: the boot stage needs a .data image. */
        KEEP(*(.data));
        *(.data .data.*);
        /* The boot stage copies sections in 16-byte units. */
        . = ALIGN(16);
    } > RAM
}
ASSERT(LOADADDR(.data) == ADDR(.data), ".data must load at its run address: the previous boot stage writes it there, and the reset handler doesn't copy it");
ASSERT(ADDR(.data) == ORIGIN(RAM), "the previous boot stage writes the .data image at the DTCM base");
ASSERT(SIZEOF(.data) >= 16, "the previous boot stage needs at least 16 bytes of .data");
ASSERT(ADDR(.vector_table) == ORIGIN(FLASH), "the HSM start-up trampoline jumps to the vector table at 0x2002_0000");
ASSERT(__euninit <= __stack_guard__, "statics overlap the stack guard");
ASSERT(__stack_guard__ % STACK_GUARD_SIZE == 0, "the stack guard must be aligned to its size");
