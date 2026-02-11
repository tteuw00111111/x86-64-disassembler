#include <stdio.h>

int main() {
  const char *registers[] = {"RAX", "RCX", "RDX", "RBX",
                             "RSP", "RBP", "RSI", "RDI"};
  unsigned char modrm = 0xD8;
  unsigned char rm = modrm & 0x07;
  unsigned char reg = (modrm >> 3) & 0x07;

  /*printf("reg field = %s\n", registers[reg]);
  printf("r/m field = %s\n", registers[rm]);*/
  printf("Byte ");
}