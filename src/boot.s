.set MB_MAGIC, 0x1BADB002
.set MB_FLAGS, 0x00000003
.set MB_CHECKSUM, -(MB_MAGIC + MB_FLAGS)

.set MB2_MAGIC, 0xE85250D6
.set MB2_ARCH, 0
.set MB2_HEADER_LEN, mb2_header_end - mb2_header_start
.set MB2_CHECKSUM, -(MB2_MAGIC + MB2_ARCH + MB2_HEADER_LEN)

.section .multiboot,"a"
.align 4
.long MB_MAGIC
.long MB_FLAGS
.long MB_CHECKSUM

.section .multiboot2,"a"
.align 8
mb2_header_start:
.long MB2_MAGIC
.long MB2_ARCH
.long MB2_HEADER_LEN
.long MB2_CHECKSUM

/* Optional framebuffer request (GRUB may choose another supported mode). */
.short 5
.short 0
.long 20
.long 1024
.long 768
.long 32

/* End tag. */
.short 0
.short 0
.long 8
.long 0
mb2_header_end:

.section .text
.global _start
.global isr_page_fault

.extern kernel_main
.extern page_fault_handler

_start:
    push %ebx
    push %eax
    call kernel_main
    add $8, %esp
    cli
.hang:
    hlt
    jmp .hang

isr_page_fault:
    cli
    pusha
    mov 32(%esp), %eax
    push %eax
    call page_fault_handler
    add $4, %esp
.pf_hang:
    hlt
    jmp .pf_hang
