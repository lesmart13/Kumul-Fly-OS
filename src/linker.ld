ENTRY(_start)

PHDRS
{
    text PT_LOAD FLAGS(5); /* R + X */
    data PT_LOAD FLAGS(6); /* R + W */
}

SECTIONS
{
    . = 1M;

    .multiboot : {
        KEEP(*(.multiboot))
    } :text

    .multiboot2 : {
        KEEP(*(.multiboot2))
    } :text

    .text : {
        *(.text*)
    } :text

    .rodata : {
        *(.rodata*)
    } :text

    .data : {
        *(.data*)
    } :data

    .bss : {
        *(.bss*)
        *(COMMON)
    } :data

    . = ALIGN(16);
    __kernel_end = .;
}