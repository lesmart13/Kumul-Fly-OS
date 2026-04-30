.section .text

.global isr_stub_table
.global irq_stub_table
.global isr_stub_128
.global arch_enter_ring3

.extern irq_common_handler

.macro ISR_NOERR num
.global isr_stub_\num
isr_stub_\num:
    cli
    pushl $0
    pushl $\num
    jmp isr_common_entry
.endm

.macro ISR_ERR num
.global isr_stub_\num
isr_stub_\num:
    cli
    pushl $\num
    jmp isr_common_entry
.endm

.macro IRQ_STUB num
.global irq_stub_\num
irq_stub_\num:
    cli
    pushl $0
    pushl $(32 + \num)
    jmp isr_common_entry
.endm

isr_common_entry:
    pusha
    pushl %ds
    pushl %es
    pushl %fs
    pushl %gs

    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs

    pushl %esp
    call irq_common_handler
    addl $4, %esp

    popl %gs
    popl %fs
    popl %es
    popl %ds
    popa
    addl $8, %esp
    iret

/* CPU exceptions 0-31 */
ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 2
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13
ISR_ERR   14
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_NOERR 21
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_NOERR 29
ISR_ERR   30
ISR_NOERR 31

/* Hardware IRQs (PIC remapped to 32-47). */
IRQ_STUB 0
IRQ_STUB 1
IRQ_STUB 2
IRQ_STUB 3
IRQ_STUB 4
IRQ_STUB 5
IRQ_STUB 6
IRQ_STUB 7
IRQ_STUB 8
IRQ_STUB 9
IRQ_STUB 10
IRQ_STUB 11
IRQ_STUB 12
IRQ_STUB 13
IRQ_STUB 14
IRQ_STUB 15

/* int 0x80 syscall gate. */
ISR_NOERR 128

.align 4
isr_stub_table:
    .long isr_stub_0, isr_stub_1, isr_stub_2, isr_stub_3
    .long isr_stub_4, isr_stub_5, isr_stub_6, isr_stub_7
    .long isr_stub_8, isr_stub_9, isr_stub_10, isr_stub_11
    .long isr_stub_12, isr_stub_13, isr_stub_14, isr_stub_15
    .long isr_stub_16, isr_stub_17, isr_stub_18, isr_stub_19
    .long isr_stub_20, isr_stub_21, isr_stub_22, isr_stub_23
    .long isr_stub_24, isr_stub_25, isr_stub_26, isr_stub_27
    .long isr_stub_28, isr_stub_29, isr_stub_30, isr_stub_31

irq_stub_table:
    .long irq_stub_0, irq_stub_1, irq_stub_2, irq_stub_3
    .long irq_stub_4, irq_stub_5, irq_stub_6, irq_stub_7
    .long irq_stub_8, irq_stub_9, irq_stub_10, irq_stub_11
    .long irq_stub_12, irq_stub_13, irq_stub_14, irq_stub_15

/* arch_enter_ring3(entry_eip, user_stack_top) */
arch_enter_ring3:
    cli
    movl 4(%esp), %eax
    movl 8(%esp), %edx

    movw $0x23, %cx
    movw %cx, %ds
    movw %cx, %es
    movw %cx, %fs
    movw %cx, %gs

    pushl $0x23
    pushl %edx
    pushfl
    popl %ecx
    orl $0x200, %ecx
    pushl %ecx
    pushl $0x1B
    pushl %eax
    iret
