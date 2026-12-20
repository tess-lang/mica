# Using `libmica_x64` and `libmica_a64` from C / C++

`mica` publishes two standalone, zero-allocation C11 libraries with generated C11/C++17 headers:

- **`libmica_x64`** (`libmica_x64.a` / `libmica_x64.so` / `libmica_x64.dylib` + `mica_x64.h`)
- **`libmica_a64`** (`libmica_a64.a` / `libmica_a64.so` / `libmica_a64.dylib` + `mica_a64.h`)

Both libraries use short namespaced prefixes (`mx64_` / `Mx64` / `MX64_` and `ma64_` / `Ma64` / `MA64_`), expose typed opaque instruction handles (`Mx64Inst*`, `Ma64Inst*`), fixed-width C11 enum constants (`MX64_TAG_*`, `MX64_REG_*`, `MA64_OP_*`, `MA64_REG_*`, ...), `const`-qualified inputs and `const char*` strings, perform **zero dynamic heap allocations**, are thread-safe when callers supply per-thread instruction buffers, and have **zero symbol or typedef collisions** when both headers and libraries are used in the same C11 or C++17 translation unit.

---

## 1. Building the Libraries & Headers

From the `mica/` directory:

```sh
tess build libs -Dmode=release-safe
```

Artifacts are emitted to:
- `tess-out/include/mica_x64.h`
- `tess-out/include/mica_a64.h`
- `tess-out/lib/libmica_x64.a` and `tess-out/lib/libmica_x64.so` (`.dylib` on macOS, `mica_x64.lib` on Windows)
- `tess-out/lib/libmica_a64.a` and `tess-out/lib/libmica_a64.so` (`.dylib` on macOS, `mica_a64.lib` on Windows)

---

## 2. Linking into a C11 / C++17 Project

### Static linking (single or both ISAs)

```sh
cc -std=c11 -Wall -Wextra -Werror -Wpedantic \
    -I mica/tess-out/include \
    app.c \
    mica/tess-out/lib/libmica_x64.a \
    mica/tess-out/lib/libmica_a64.a \
    -lm -lpthread -o app
```

### Shared linking (Linux / macOS)

```sh
cc -std=c11 -Wall -Wextra -Werror -Wpedantic \
    -I mica/tess-out/include \
    app.c \
    mica/tess-out/lib/libmica_x64.so \
    mica/tess-out/lib/libmica_a64.so \
    -Wl,-rpath,mica/tess-out/lib \
    -lm -lpthread -o app
```

---

## 3. Caller-Owned Opaque Instruction Buffers

To avoid heap allocation and keep the ABI stable across compiler versions, decoded and constructed instructions live in a caller-provided buffer accessed through a distinct opaque pointer (`Mx64Inst*` or `Ma64Inst*`). Query the required size and alignment at runtime (both fit comfortably in a 256-byte, 16-byte-aligned stack buffer):

```c
#include <assert.h>
#include <stdint.h>
#include "mica_x64.h"

_Alignas(16) uint8_t storage[256];
assert(mx64_inst_size() <= sizeof(storage));
Mx64Inst* inst = (Mx64Inst*)storage;
mx64_inst_reset(inst);
```

---

## 4. `libmica_x64` C11 Example

### One-shot & Streaming Disassembly, Inspection, and Encoding

```c
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "mica_x64.h"

int main(void) {
    /* 1. One-shot disassembly loop over a machine-code stream */
    const uint8_t code[] = {
        0x55,                         /* push rbp */
        0x48, 0x89, 0xE5,             /* mov rbp, rsp */
        0x48, 0x8D, 0x05, 0x34, 0x12, 0x00, 0x00, /* lea rax, [rip + 0x1234] */
        0x5D,                         /* pop rbp */
        0xC3                          /* ret */
    };

    uint64_t rip = 0x401000;
    size_t off = 0;
    char text[128];

    while (off < sizeof(code)) {
        uint64_t text_len = 0;
        int32_t n = mx64_disasm_one(
            code + off, sizeof(code) - off,
            rip + off, MX64_FORMAT_FLAGS_RESOLVE_RIP,
            text, sizeof(text), &text_len
        );
        if (n < 0) {
            fprintf(stderr, "decode error %d at +0x%zx\n", n, off);
            return 1;
        }
        printf("0x%llx: %s\n", (unsigned long long)(rip + off), text);
        off += (size_t)n;
    }

    /* 2. Decode -> inspect -> format (Intel & AT&T) -> re-encode */
    _Alignas(16) uint8_t storage[256];
    Mx64Inst* inst = (Mx64Inst*)storage;
    const uint8_t mov_bytes[3] = { 0x48, 0x89, 0xC3 }; /* mov rbx, rax */
    int32_t consumed = mx64_decode(mov_bytes, sizeof(mov_bytes), inst);
    if (consumed != 3) return 2;

    printf("mnemonic=%s op0=%s op1=%s\n",
        mx64_tag_name(mx64_inst_tag(inst)),
        mx64_reg_name(mx64_inst_operand_reg(inst, 0)),
        mx64_reg_name(mx64_inst_operand_reg(inst, 1)));

    mx64_format(inst, 0, 3, MX64_FORMAT_FLAGS_ATT, text, sizeof(text));
    printf("AT&T: %s\n", text); /* mov %rax, %rbx */

    /* 3. Construct `lea rax, [rip + 0x1234]` and encode */
    mx64_inst_reset(inst);
    mx64_inst_set_tag(inst, MX64_TAG_LEA);
    mx64_inst_add_reg(inst, MX64_REG_RAX);
    mx64_inst_add_mem(inst, MX64_MEM_SIZE_NONE, MX64_REG_RIP, 0xFF, 1, 0x1234, 0xFF, false);

    uint8_t out[15];
    int32_t elen = mx64_encode(inst, out, sizeof(out));
    printf("encoded %d bytes\n", elen);
    return 0;
}
```

### `libmica_x64` Reference

- **`Mx64FormatFlags` bitmask** (`mx64_format`, `mx64_disasm_one`):
  - `MX64_FORMAT_FLAGS_NONE` (`0`) — default Intel syntax
  - `MX64_FORMAT_FLAGS_ATT` (`1`) — AT&T syntax
  - `MX64_FORMAT_FLAGS_RESOLVE_RIP` (`2`) — resolve relative branch targets using `rip`
  - `MX64_FORMAT_FLAGS_NO_HEX_PREFIX` (`4`) — omit `0x` hex prefix
  - `MX64_FORMAT_FLAGS_UPPERCASE_HEX` (`8`) — uppercase hexadecimal digits
- **Enums in `mica_x64.h`**: `Mx64Tag` (`MX64_TAG_*`), `Mx64Reg` (`MX64_REG_*`), `Mx64OperandKind` (`MX64_OPERAND_KIND_*`), and `Mx64MemSize` (`MX64_MEM_SIZE_*`).
- **Absent register sentinel**: `0xFF` (for optional `base`, `index`, or `seg` in `mx64_inst_add_mem` and `mx64_inst_operand_mem_*`).
- **Return values**:
  - `mx64_decode` / `mx64_encode` / `mx64_disasm_one`: positive byte count (`1..15`) on success; negative error code on failure (`-100` for null required pointer; `-1..-8` map to `DecodeError` / `EncodeError`).

---

## 5. `libmica_a64` C11 Example

```c
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "mica_a64.h"

int main(void) {
    /* 1. One-shot disassembly of 32-bit A64 words */
    const uint32_t words[] = {
        0xA9BF7BFDu, /* stp x29, x30, [sp, #-16]! */
        0x910003FDu, /* mov x29, sp */
        0x9100A820u, /* add x0, x1, #0x2a */
        0xA8C17BFDu, /* ldp x29, x30, [sp], #16 */
        0xD65F03C0u  /* ret */
    };

    char text[128];
    for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); ++i) {
        int32_t n = ma64_disasm_word(
            words[i], 0x10000 + i * 4, MA64_FORMAT_FLAGS_RESOLVE_PC,
            text, sizeof(text)
        );
        if (n < 0) return 1;
        printf("0x%llx: %s\n", (unsigned long long)(0x10000 + i * 4), text);
    }

    /* 2. Decode -> inspect -> re-encode */
    _Alignas(16) uint8_t storage[256];
    Ma64Inst* inst = (Ma64Inst*)storage;
    if (ma64_decode(0x9100A820u, inst) != 0) return 2;
    printf("op=%s rd=%s rn=%s imm=%lld\n",
        ma64_op_name(ma64_inst_op(inst)),
        ma64_reg_name(ma64_inst_rd(inst)),
        ma64_reg_name(ma64_inst_rn(inst)),
        (long long)ma64_inst_imm(inst));

    uint32_t encoded_word = 0;
    if (ma64_encode(inst, &encoded_word) != 0) return 3;
    printf("re-encoded: 0x%08x\n", encoded_word);

    /* 3. Construct `ret` and encode as 4 LE bytes */
    ma64_inst_reset(inst);
    ma64_inst_set_op(inst, MA64_OP_RET);
    ma64_inst_set_rn(inst, MA64_REG_X30);
    uint8_t out4[4];
    if (ma64_encode_bytes(inst, out4, sizeof(out4)) != 4) return 4;

    /* 4. ARMv8-A logical bitmask immediate codec */
    uint32_t packed = 0;
    if (ma64_encode_bitmask_imm(0x00FF00FF00FF00FFull, true, &packed)) {
        uint64_t val = 0;
        ma64_decode_bitmask_imm(
            (uint8_t)((packed >> 12) & 1u),
            (uint8_t)((packed >> 6) & 63u),
            (uint8_t)(packed & 63u),
            true, &val
        );
        printf("bitmask round-trip: 0x%016llx\n", (unsigned long long)val);
    }
    return 0;
}
```

### `libmica_a64` Reference

- **`Ma64FormatFlags` bitmask** (`ma64_format`, `ma64_disasm_word`):
  - `MA64_FORMAT_FLAGS_NONE` (`0`) — canonical ARM UAL aliases enabled
  - `MA64_FORMAT_FLAGS_NO_ALIASES` (`1`) — disable ARM UAL aliases
  - `MA64_FORMAT_FLAGS_RESOLVE_PC` (`2`) — resolve PC-relative targets (`b`/`bl`/`b.cond`/`cbz`/`adr`/`adrp`/`ldr` literal) using `pc`
  - `MA64_FORMAT_FLAGS_UPPERCASE_HEX` (`4`) — uppercase hexadecimal digits
- **Enums in `mica_a64.h`**: `Ma64Op` (`MA64_OP_*`), `Ma64Reg` (`MA64_REG_*`), `Ma64Cond` (`MA64_COND_*`), `Ma64AddrMode` (`MA64_ADDR_MODE_*`), and `Ma64Arrangement` (`MA64_ARRANGEMENT_*`).
- **Return values**:
  - `ma64_decode` / `ma64_encode`: `0` on success, negative error code on failure (`-100` for null pointer).
  - `ma64_decode_bytes` / `ma64_encode_bytes`: `4` on success, negative error code on failure.
  - `ma64_format` / `ma64_disasm_word`: formatted byte count (excluding NUL) on success, negative error code on failure.

See [test/c_consumer.c](../test/c_consumer.c) for a complete runnable C11 test program compiled with `-std=c11 -Wall -Wextra -Werror -Wpedantic` (and verified under C++17).
