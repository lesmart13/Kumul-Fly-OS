/*
 * serial.h — Minimal COM1 serial output for boot diagnostics
 */

#ifndef SERIAL_H
#define SERIAL_H

#include "types.h"

int serial_init(void);
void serial_write_char(char c);
void serial_write_str(const char *s);
void serial_write_hex32(u32 value);
void serial_write_dec(u32 value);

#endif /* SERIAL_H */
