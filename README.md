# x86-64 Disassembler

A lightweight x86-64 instruction disassembler written in C. Reads ELF64 binaries and produces objdump-style output.

## Build

```
make
```

## Usage

```
./disassembler <filename> [offset] [count]
```

- **offset** — hex virtual address (default: auto-detect from ELF entry point)
- **count** — number of bytes to disassemble (default: 128)

### Examples

```
./disassembler test                  # disassemble from entry point
./disassembler test 0x1040 50        # 50 bytes starting at 0x1040
./disassembler test 0x1129           # disassemble main()
```

## Supported Instructions

| Category | Instructions |
|----------|-------------|
| Data movement | `mov`, `lea`, `push`, `pop` |
| Arithmetic | `add`, `sub`, `cmp`, `test`, `and`, `or`, `xor` |
| Shifts | `shl`, `shr`, `sar` |
| Control flow | `jmp`, `je`, `jne`, `call`, `ret` |
| Other | `nop`, `hlt`, `int`, `syscall`, `inc`, `dec`, `endbr64` |

Handles REX prefixes, ModR/M + SIB addressing, 8/32-bit displacements, and 0F two-byte opcodes. Unknown bytes are displayed as `db 0xNN`.
