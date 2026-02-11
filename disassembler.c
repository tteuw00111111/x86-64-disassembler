#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* operand encoding types */
enum operand_type {
    OP_NONE,        /* no operands (nop, ret, hlt, etc.) */
    OP_MODRM,       /* modrm: reg, r/m */
    OP_MODRM_EXT,   /* modrm group: extension in reg field, r/m + imm8 */
    OP_MODRM_EXT32, /* modrm group: extension in reg field, r/m + imm32 */
    OP_MODRM_EXT_NOIMM, /* modrm group: extension in reg field, r/m only */
    OP_REG_IN_OP,   /* register encoded in low 3 bits of opcode */
    OP_REL8,        /* relative 8-bit offset */
    OP_REL32,       /* relative 32-bit offset */
    OP_IMM8,        /* 8-bit immediate (int) */
    OP_MODRM_IMM8,  /* modrm + 8-bit immediate (not extension) */
    OP_REG_IMM,     /* register in opcode + 32-bit immediate */
};

struct instruction_info {
    unsigned char opcode;
    const char *name;
    enum operand_type type;
    unsigned char ext; /* extension field for group opcodes */
    int is_two_byte;   /* 0F-prefixed opcode */
};

struct rex_prefix {
    int present;
    int w; /* 64-bit operand */
    int r; /* extends modrm reg */
    int x; /* extends SIB index */
    int b; /* extends modrm r/m or opcode reg */
};

static const char *regs64[] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
};
static const char *regs32[] = {
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d","r11d","r12d","r13d","r14d","r15d"
};

static struct instruction_info opcode_table[] = {
    /* basic modrm r/m, reg */
    {0x01, "add",  OP_MODRM, 0, 0},
    {0x09, "or",   OP_MODRM, 0, 0},
    {0x21, "and",  OP_MODRM, 0, 0},
    {0x29, "sub",  OP_MODRM, 0, 0},
    {0x31, "xor",  OP_MODRM, 0, 0},
    {0x39, "cmp",  OP_MODRM, 0, 0},
    {0x85, "test", OP_MODRM, 0, 0},
    {0x89, "mov",  OP_MODRM, 0, 0},
    {0x8B, "mov",  OP_MODRM, 0, 0},
    {0x8D, "lea",  OP_MODRM, 0, 0},

    /* register in opcode */
    {0x50, "push", OP_REG_IN_OP, 0, 0},
    {0x58, "pop",  OP_REG_IN_OP, 0, 0},
    {0xB8, "mov",  OP_REG_IMM,   0, 0},

    /* no operands */
    {0x90, "nop",  OP_NONE, 0, 0},
    {0xC3, "ret",  OP_NONE, 0, 0},
    {0xF4, "hlt",  OP_NONE, 0, 0},

    /* relative jumps/calls */
    {0x74, "je",   OP_REL8,  0, 0},
    {0x75, "jne",  OP_REL8,  0, 0},
    {0xEB, "jmp",  OP_REL8,  0, 0},
    {0xE8, "call", OP_REL32, 0, 0},
    {0xE9, "jmp",  OP_REL32, 0, 0},

    /* immediate */
    {0xCD, "int",  OP_IMM8,  0, 0},

    /* 0x83 group: r/m, imm8 */
    {0x83, "add",  OP_MODRM_EXT, 0, 0},
    {0x83, "or",   OP_MODRM_EXT, 1, 0},
    {0x83, "and",  OP_MODRM_EXT, 4, 0},
    {0x83, "sub",  OP_MODRM_EXT, 5, 0},
    {0x83, "cmp",  OP_MODRM_EXT, 7, 0},

    /* 0x81 group: r/m, imm32 */
    {0x81, "add",  OP_MODRM_EXT32, 0, 0},
    {0x81, "sub",  OP_MODRM_EXT32, 5, 0},
    {0x81, "cmp",  OP_MODRM_EXT32, 7, 0},

    /* 0xC1 group: shift r/m, imm8 */
    {0xC1, "shl",  OP_MODRM_EXT, 4, 0},
    {0xC1, "shr",  OP_MODRM_EXT, 5, 0},
    {0xC1, "sar",  OP_MODRM_EXT, 7, 0},

    /* 0xFF group: various */
    {0xFF, "inc",  OP_MODRM_EXT_NOIMM, 0, 0},
    {0xFF, "dec",  OP_MODRM_EXT_NOIMM, 1, 0},
    {0xFF, "call", OP_MODRM_EXT_NOIMM, 2, 0},
    {0xFF, "jmp",  OP_MODRM_EXT_NOIMM, 4, 0},
    {0xFF, "push", OP_MODRM_EXT_NOIMM, 6, 0},

    /* two-byte opcodes (0F prefix) */
    {0x05, "syscall", OP_NONE,  0, 1},
    {0x84, "je",      OP_REL32, 0, 1},
    {0x85, "jne",     OP_REL32, 0, 1},
    {0x1F, "nop",     OP_MODRM_EXT_NOIMM, 0, 1},
};

#define TABLE_SIZE (sizeof(opcode_table) / sizeof(opcode_table[0]))

static const char *reg_name(int idx, int use64)
{
    idx &= 0x0F;
    return use64 ? regs64[idx] : regs32[idx];
}

/* compute extra bytes from modrm (displacement + SIB) */
static int calc_modrm_extra(unsigned char *buf, int remaining, struct rex_prefix *rex)
{
    if (remaining < 1) return 0;
    unsigned char modrm = buf[0];
    int mod = (modrm >> 6) & 3;
    int rm  = modrm & 7;

    if (rex && rex->b) rm |= 8;

    if (mod == 3) return 0; /* register-register, no extra */

    int extra = 0;
    /* SIB byte present when rm=4 (rsp encoding) and mod != 3 */
    if ((modrm & 7) == 4) {
        extra = 1; /* SIB byte */
        if (remaining < 2) return extra;
        unsigned char sib = buf[1];
        int base = sib & 7;
        if (rex && rex->b) base |= 8;
        if (mod == 0 && (base & 7) == 5) {
            extra += 4; /* disp32 with no base */
        }
    }

    if (mod == 0) {
        if ((modrm & 7) == 5) {
            extra += 4; /* RIP-relative (disp32) */
        }
    } else if (mod == 1) {
        extra += 1; /* disp8 */
    } else if (mod == 2) {
        extra += 4; /* disp32 */
    }

    return extra;
}

static struct instruction_info *lookup_opcode(unsigned char opcode, unsigned char modrm, int is_two_byte)
{
    int reg_ext = (modrm >> 3) & 7;

    for (int i = 0; i < (int)TABLE_SIZE; i++) {
        struct instruction_info *info = &opcode_table[i];
        if (info->is_two_byte != is_two_byte) continue;

        if (info->type == OP_REG_IN_OP || info->type == OP_REG_IMM) {
            if (opcode >= info->opcode && opcode <= info->opcode + 7)
                return info;
            continue;
        }

        if (info->opcode != opcode) continue;

        if (info->type == OP_MODRM_EXT || info->type == OP_MODRM_EXT32 ||
            info->type == OP_MODRM_EXT_NOIMM) {
            if (info->ext == reg_ext)
                return info;
        } else {
            return info;
        }
    }
    return NULL;
}

/* format the memory operand from modrm (+SIB+disp) */
static int format_memory_operand(char *out, size_t outsz, unsigned char *buf,
                                 int remaining, struct rex_prefix *rex,
                                 uint64_t addr __attribute__((unused)))
{
    unsigned char modrm = buf[0];
    int mod = (modrm >> 6) & 3;
    int rm  = (modrm & 7) | (rex->b ? 8 : 0);
    int pos = 1; /* past modrm */

    if (mod == 3) {
        /* register direct */
        snprintf(out, outsz, "%s", reg_name(rm, rex->w));
        return 0;
    }

    /* memory operand */
    int has_sib = ((modrm & 7) == 4);
    int base = -1, index = -1, scale = 0;
    int32_t disp = 0;

    if (has_sib) {
        if (pos >= remaining) { snprintf(out, outsz, "[???]"); return 0; }
        unsigned char sib = buf[pos++];
        base  = (sib & 7) | (rex->b ? 8 : 0);
        index = ((sib >> 3) & 7) | (rex->x ? 8 : 0);
        scale = 1 << ((sib >> 6) & 3);
        if ((index & 7) == 4 && !rex->x) index = -1; /* no index (rsp) */
        if (mod == 0 && (base & 7) == 5) base = -1; /* disp32, no base */
    } else if (mod == 0 && (modrm & 7) == 5) {
        /* RIP-relative */
        if (pos + 4 > remaining) { snprintf(out, outsz, "[rip+???]"); return 0; }
        memcpy(&disp, &buf[pos], 4);
        pos += 4;
        /* We don't compute the full target here since we'd need instruction length */
        snprintf(out, outsz, "[rip+0x%x]", disp);
        return pos - 1; /* extra bytes beyond modrm */
    } else {
        base = rm;
    }

    /* read displacement */
    if (mod == 1) {
        if (pos >= remaining) { snprintf(out, outsz, "[???]"); return 0; }
        disp = (int8_t)buf[pos++];
    } else if (mod == 2 || (mod == 0 && base == -1)) {
        if (pos + 4 > remaining) { snprintf(out, outsz, "[???]"); return 0; }
        memcpy(&disp, &buf[pos], 4);
        pos += 4;
    }

    /* build string */
    char tmp[128] = "[";
    if (base >= 0) strcat(tmp, regs64[base & 0xF]);
    if (index >= 0) {
        if (base >= 0) strcat(tmp, "+");
        strcat(tmp, regs64[index & 0xF]);
        if (scale > 1) {
            char s[8];
            snprintf(s, sizeof(s), "*%d", scale);
            strcat(tmp, s);
        }
    }
    if (disp != 0 || (base < 0 && index < 0)) {
        char d[32];
        if ((base >= 0 || index >= 0) && disp > 0)
            snprintf(d, sizeof(d), "+0x%x", disp);
        else if ((base >= 0 || index >= 0) && disp < 0)
            snprintf(d, sizeof(d), "-0x%x", -disp);
        else
            snprintf(d, sizeof(d), "0x%x", (uint32_t)disp);
        strcat(tmp, d);
    }
    strcat(tmp, "]");
    snprintf(out, outsz, "%s", tmp);
    return pos - 1;
}

/* parse ELF64 to find entry point file offset */
static long parse_elf_entry(FILE *f)
{
    unsigned char ident[16];
    fseek(f, 0, SEEK_SET);
    if (fread(ident, 1, 16, f) != 16) return -1;

    /* check ELF magic */
    if (ident[0] != 0x7F || ident[1] != 'E' || ident[2] != 'L' || ident[3] != 'F')
        return -1;
    /* must be 64-bit */
    if (ident[4] != 2) return -1;

    /* read entry point (offset 0x18 in ELF64 header) */
    uint64_t entry;
    fseek(f, 0x18, SEEK_SET);
    if (fread(&entry, 8, 1, f) != 1) return -1;

    /* read program header offset (0x20) and info */
    uint64_t phoff;
    fseek(f, 0x20, SEEK_SET);
    if (fread(&phoff, 8, 1, f) != 1) return -1;

    uint16_t phentsize, phnum;
    fseek(f, 0x36, SEEK_SET);
    if (fread(&phentsize, 2, 1, f) != 1) return -1;
    if (fread(&phnum, 2, 1, f) != 1) return -1;

    /* scan program headers for PT_LOAD containing entry */
    for (int i = 0; i < phnum; i++) {
        long ph_pos = phoff + (long)i * phentsize;
        uint32_t p_type;
        fseek(f, ph_pos, SEEK_SET);
        if (fread(&p_type, 4, 1, f) != 1) return -1;

        if (p_type != 1) continue; /* PT_LOAD = 1 */

        uint64_t p_offset, p_vaddr, p_filesz;
        fseek(f, ph_pos + 0x08, SEEK_SET);
        if (fread(&p_offset, 8, 1, f) != 1) return -1;
        if (fread(&p_vaddr, 8, 1, f) != 1) return -1;
        fseek(f, ph_pos + 0x20, SEEK_SET);
        if (fread(&p_filesz, 8, 1, f) != 1) return -1;

        if (entry >= p_vaddr && entry < p_vaddr + p_filesz) {
            long file_offset = (long)(p_offset + (entry - p_vaddr));
            return file_offset;
        }
    }
    return -1;
}

/* get the virtual address for a file offset using program headers */
static uint64_t get_vaddr_for_offset(FILE *f, long file_offset)
{
    uint64_t phoff;
    fseek(f, 0x20, SEEK_SET);
    if (fread(&phoff, 8, 1, f) != 1) return (uint64_t)file_offset;

    uint16_t phentsize, phnum;
    fseek(f, 0x36, SEEK_SET);
    if (fread(&phentsize, 2, 1, f) != 1) return (uint64_t)file_offset;
    if (fread(&phnum, 2, 1, f) != 1) return (uint64_t)file_offset;

    for (int i = 0; i < phnum; i++) {
        long ph_pos = phoff + (long)i * phentsize;
        uint32_t p_type;
        fseek(f, ph_pos, SEEK_SET);
        if (fread(&p_type, 4, 1, f) != 1) continue;
        if (p_type != 1) continue;

        uint64_t p_offset, p_vaddr, p_filesz;
        fseek(f, ph_pos + 0x08, SEEK_SET);
        if (fread(&p_offset, 8, 1, f) != 1) continue;
        if (fread(&p_vaddr, 8, 1, f) != 1) continue;
        fseek(f, ph_pos + 0x20, SEEK_SET);
        if (fread(&p_filesz, 8, 1, f) != 1) continue;

        if ((uint64_t)file_offset >= p_offset &&
            (uint64_t)file_offset < p_offset + p_filesz) {
            return p_vaddr + ((uint64_t)file_offset - p_offset);
        }
    }
    return (uint64_t)file_offset;
}

/* decode one instruction, return bytes consumed */
static int decode_instruction(unsigned char *buf, int remaining, uint64_t addr)
{
    if (remaining <= 0) return 0;

    int pos = 0;
    struct rex_prefix rex = {0};

    /* check for ENDBR64: F3 0F 1E FA */
    if (remaining >= 4 && buf[0] == 0xF3 && buf[1] == 0x0F &&
        buf[2] == 0x1E && buf[3] == 0xFA) {
        printf("  %4lx:\t", (unsigned long)addr);
        for (int i = 0; i < 4; i++) printf("%02x ", buf[i]);
        printf("           \tendbr64\n");
        return 4;
    }

    /* skip 66 prefix (operand size override) */
    if (buf[pos] == 0x66) {
        pos++;
    }

    /* skip 2E prefix (CS segment override, used in alignment nops) */
    if (pos < remaining && buf[pos] == 0x2E) {
        pos++;
    }

    /* REX prefix: 0x40-0x4F */
    if (pos < remaining && buf[pos] >= 0x40 && buf[pos] <= 0x4F) {
        rex.present = 1;
        rex.w = (buf[pos] >> 3) & 1;
        rex.r = (buf[pos] >> 2) & 1;
        rex.x = (buf[pos] >> 1) & 1;
        rex.b = buf[pos] & 1;
        pos++;
    }

    if (pos >= remaining) goto unknown_byte;

    /* two-byte opcode? */
    int is_two_byte = 0;
    if (buf[pos] == 0x0F) {
        is_two_byte = 1;
        pos++;
        if (pos >= remaining) goto unknown_byte;
    }

    unsigned char opcode = buf[pos++];
    unsigned char modrm = (pos < remaining) ? buf[pos] : 0;

    struct instruction_info *info = lookup_opcode(opcode, modrm, is_two_byte);
    if (!info) goto unknown_byte;

    /* calculate total instruction size */
    int total = pos; /* prefix + opcode so far */

    switch (info->type) {
    case OP_NONE:
        break;
    case OP_MODRM: {
        total++; /* modrm byte */
        int extra = calc_modrm_extra(&buf[pos], remaining - pos, &rex);
        total += extra;
        break;
    }
    case OP_MODRM_EXT:
        total++; /* modrm */
        total += calc_modrm_extra(&buf[pos], remaining - pos, &rex);
        total += 1; /* imm8 */
        break;
    case OP_MODRM_EXT32:
        total++; /* modrm */
        total += calc_modrm_extra(&buf[pos], remaining - pos, &rex);
        total += 4; /* imm32 */
        break;
    case OP_MODRM_EXT_NOIMM:
        total++; /* modrm */
        total += calc_modrm_extra(&buf[pos], remaining - pos, &rex);
        break;
    case OP_REG_IN_OP:
        break;
    case OP_REL8:
        total += 1;
        break;
    case OP_REL32:
        total += 4;
        break;
    case OP_IMM8:
        total += 1;
        break;
    case OP_MODRM_IMM8:
        total++; /* modrm */
        total += calc_modrm_extra(&buf[pos], remaining - pos, &rex);
        total += 1;
        break;
    case OP_REG_IMM:
        total += 4; /* imm32 */
        break;
    }

    if (total > remaining) total = remaining;

    /* print address and bytes */
    printf("  %4lx:\t", (unsigned long)addr);
    for (int i = 0; i < total && i < 8; i++) printf("%02x ", buf[i]);
    /* pad to align mnemonic column */
    for (int i = total; i < 8; i++) printf("   ");
    printf("\t");

    /* print mnemonic and operands */
    int use64 = rex.w;

    switch (info->type) {
    case OP_NONE:
        printf("%s", info->name);
        break;
    case OP_MODRM: {
        int reg = ((modrm >> 3) & 7) | (rex.r ? 8 : 0);
        int mod = (modrm >> 6) & 3;

        /* direction: opcodes 8B, 8D have reg as dest */
        int reg_is_dest = (opcode == 0x8B || opcode == 0x8D);

        if (mod == 3) {
            int rm = (modrm & 7) | (rex.b ? 8 : 0);
            if (reg_is_dest)
                printf("%s %s, %s", info->name, reg_name(reg, use64), reg_name(rm, use64));
            else
                printf("%s %s, %s", info->name, reg_name(rm, use64), reg_name(reg, use64));
        } else {
            char mem[128];
            format_memory_operand(mem, sizeof(mem), &buf[pos], remaining - pos, &rex, addr);
            if (reg_is_dest)
                printf("%s %s, %s", info->name, reg_name(reg, use64), mem);
            else
                printf("%s %s, %s", info->name, mem, reg_name(reg, use64));
        }
        break;
    }
    case OP_MODRM_EXT:
    case OP_MODRM_EXT32: {
        int mod = (modrm >> 6) & 3;
        if (mod == 3) {
            int rm = (modrm & 7) | (rex.b ? 8 : 0);
            int extra_bytes = calc_modrm_extra(&buf[pos], remaining - pos, &rex);
            int imm_off = pos + 1 + extra_bytes;
            if (info->type == OP_MODRM_EXT) {
                int8_t imm = (imm_off < remaining) ? (int8_t)buf[imm_off] : 0;
                printf("%s %s, 0x%x", info->name, reg_name(rm, use64),
                       (unsigned)(uint8_t)imm);
            } else {
                int32_t imm = 0;
                if (imm_off + 4 <= remaining) memcpy(&imm, &buf[imm_off], 4);
                printf("%s %s, 0x%x", info->name, reg_name(rm, use64), (unsigned)imm);
            }
        } else {
            char mem[128];
            format_memory_operand(mem, sizeof(mem), &buf[pos], remaining - pos, &rex, addr);
            int extra_bytes = calc_modrm_extra(&buf[pos], remaining - pos, &rex);
            int imm_off = pos + 1 + extra_bytes;
            if (info->type == OP_MODRM_EXT) {
                int8_t imm = (imm_off < remaining) ? (int8_t)buf[imm_off] : 0;
                printf("%s %s, 0x%x", info->name, mem, (unsigned)(uint8_t)imm);
            } else {
                int32_t imm = 0;
                if (imm_off + 4 <= remaining) memcpy(&imm, &buf[imm_off], 4);
                printf("%s %s, 0x%x", info->name, mem, (unsigned)imm);
            }
        }
        break;
    }
    case OP_MODRM_EXT_NOIMM: {
        int mod = (modrm >> 6) & 3;
        /* for call/jmp indirect, add '*' prefix like objdump */
        int is_indirect = (opcode == 0xFF && (info->ext == 2 || info->ext == 4));
        /* 0xFF group: call/jmp/push are always 64-bit in long mode */
        int grp_use64 = (opcode == 0xFF) ? 1 : use64;
        if (mod == 3) {
            int rm = (modrm & 7) | (rex.b ? 8 : 0);
            if (is_indirect)
                printf("%s *%s", info->name, reg_name(rm, grp_use64));
            else
                printf("%s %s", info->name, reg_name(rm, grp_use64));
        } else {
            char mem[128];
            format_memory_operand(mem, sizeof(mem), &buf[pos], remaining - pos, &rex, addr);
            if (is_indirect)
                printf("%s *%s", info->name, mem);
            else
                printf("%s %s", info->name, mem);
        }
        break;
    }
    case OP_REG_IN_OP: {
        int reg = (opcode - info->opcode) | (rex.b ? 8 : 0);
        printf("%s %s", info->name, reg_name(reg, use64 || info->opcode == 0x50 || info->opcode == 0x58));
        break;
    }
    case OP_REL8: {
        int8_t rel = (pos < remaining) ? (int8_t)buf[pos] : 0;
        uint64_t target = addr + total + (int64_t)rel;
        printf("%s 0x%lx", info->name, (unsigned long)target);
        break;
    }
    case OP_REL32: {
        int32_t rel = 0;
        if (pos + 4 <= remaining) memcpy(&rel, &buf[pos], 4);
        uint64_t target = addr + total + (int64_t)rel;
        printf("%s 0x%lx", info->name, (unsigned long)target);
        break;
    }
    case OP_IMM8: {
        uint8_t imm = (pos < remaining) ? buf[pos] : 0;
        printf("%s 0x%x", info->name, imm);
        break;
    }
    case OP_MODRM_IMM8:
        /* not used yet, placeholder */
        printf("%s ???", info->name);
        break;
    case OP_REG_IMM: {
        int reg = (opcode - info->opcode) | (rex.b ? 8 : 0);
        int32_t imm = 0;
        if (pos + 4 <= remaining) memcpy(&imm, &buf[pos], 4);
        printf("%s %s, 0x%x", info->name, reg_name(reg, use64), (unsigned)imm);
        break;
    }
    }
    printf("\n");
    return total;

unknown_byte:
    printf("  %4lx:\t%02x                      \tdb 0x%02x\n",
           (unsigned long)addr, buf[0], buf[0]);
    return 1;
}

static void disassemble(unsigned char *buf, int length, uint64_t base_addr)
{
    int offset = 0;
    while (offset < length) {
        int consumed = decode_instruction(&buf[offset], length - offset,
                                          base_addr + offset);
        if (consumed <= 0) consumed = 1;
        offset += consumed;
    }
}

static void usage(const char *prog)
{
    fprintf(stderr, "Usage: %s <filename> [offset] [count]\n", prog);
    fprintf(stderr, "  offset: hex offset (default: auto-detect ELF entry point)\n");
    fprintf(stderr, "  count:  bytes to disassemble (default: 128)\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }

    const char *filename = argv[1];
    long offset = -1;
    int count = 128;
    uint64_t base_addr = 0;

    if (argc >= 3) {
        offset = strtol(argv[2], NULL, 16);
    }
    if (argc >= 4) {
        count = atoi(argv[3]);
    }

    FILE *f = fopen(filename, "rb");
    if (!f) {
        fprintf(stderr, "Error: could not open '%s'\n", filename);
        return 1;
    }

    if (offset < 0) {
        /* auto-detect from ELF entry point */
        offset = parse_elf_entry(f);
        if (offset < 0) {
            fprintf(stderr, "Error: not a valid ELF64 file, specify offset manually\n");
            fclose(f);
            return 1;
        }
        /* get virtual address for display */
        base_addr = get_vaddr_for_offset(f, offset);
    } else {
        base_addr = (uint64_t)offset;
        /* if it's an ELF, try to map offset to a vaddr-relative file position */
        unsigned char magic[4];
        fseek(f, 0, SEEK_SET);
        if (fread(magic, 1, 4, f) == 4 &&
            magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
            /* offset is a virtual address, convert to file offset */
            uint64_t phoff;
            fseek(f, 0x20, SEEK_SET);
            if (fread(&phoff, 8, 1, f) == 1) {
                uint16_t phentsize, phnum;
                fseek(f, 0x36, SEEK_SET);
                fread(&phentsize, 2, 1, f);
                fread(&phnum, 2, 1, f);
                for (int i = 0; i < phnum; i++) {
                    long ph_pos = phoff + (long)i * phentsize;
                    uint32_t p_type;
                    fseek(f, ph_pos, SEEK_SET);
                    fread(&p_type, 4, 1, f);
                    if (p_type != 1) continue;
                    uint64_t p_offset, p_vaddr, p_filesz;
                    fseek(f, ph_pos + 0x08, SEEK_SET);
                    fread(&p_offset, 8, 1, f);
                    fread(&p_vaddr, 8, 1, f);
                    fseek(f, ph_pos + 0x20, SEEK_SET);
                    fread(&p_filesz, 8, 1, f);
                    if ((uint64_t)offset >= p_vaddr &&
                        (uint64_t)offset < p_vaddr + p_filesz) {
                        base_addr = (uint64_t)offset;
                        offset = (long)(p_offset + ((uint64_t)offset - p_vaddr));
                        break;
                    }
                }
            }
        }
    }

    unsigned char *buf = malloc(count);
    if (!buf) {
        fprintf(stderr, "Error: memory allocation failed\n");
        fclose(f);
        return 1;
    }

    fseek(f, offset, SEEK_SET);
    int nread = fread(buf, 1, count, f);
    fclose(f);

    if (nread <= 0) {
        fprintf(stderr, "Error: could not read data at offset 0x%lx\n", offset);
        free(buf);
        return 1;
    }

    disassemble(buf, nread, base_addr);
    free(buf);
    return 0;
}
