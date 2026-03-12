#ifndef lobfuscator_h
#define lobfuscator_h

#include "llimits.h"
#include "lua.h"
#include "lobject.h"
#include <stdint.h>

#define LUA_CONST_XOR 0xBD
#define LUA_CUSTOM_SIGNATURE "\x1bLUAX"

static inline uint32_t get_inst_key(int idx, uint32_t seed) {
    uint32_t k = seed ^ ((uint32_t)idx * 0x9E3779B9U);
    k = (k ^ (k >> 16)) * 0x85ebca6b;
    k = (k ^ (k >> 13)) * 0xc2b2ae35;
    k = k ^ (k >> 16);
    return k;
}

#define ENCRYPT_INST(i, idx, seed) encrypt_instruction(i, idx, seed)
#define DECRYPT_INST(i, idx, seed) decrypt_instruction(i, idx, seed)

static inline uint32_t encrypt_instruction(uint32_t i, int idx, uint32_t seed) {
  uint32_t k = get_inst_key(idx, seed);
  i ^= k;
  i = (i << 13) | (i >> 19);
  i += k;
  i = (i << 7) | (i >> 25);
  return i;
}

static inline uint32_t decrypt_instruction(uint32_t i, int idx, uint32_t seed) {
  uint32_t k = get_inst_key(idx, seed);
  i = (i >> 7) | (i << 25);
  i -= k;
  i = (i >> 13) | (i << 19);
  i ^= k;
  return i;
}

/* Numerical Obfuscation */
#define LUA_INT_XOR       0x7F2A5B8C9D1E3F40ULL
#define LUA_INT_ADD       0x5A5A5A5A5A5A5A5AULL
#define LUA_INT_MUL       1ULL // Keep it simple for now to avoid inverse issues
#define LUA_INT_MUL_INV   1ULL

#define ENCRYPT_INT(i) (((unsigned long long)(i) ^ LUA_INT_XOR) + LUA_INT_ADD)
#define DECRYPT_INT(i) (((unsigned long long)(i) - LUA_INT_ADD) ^ LUA_INT_XOR)

void obfuscate_proto(lua_State *L, Proto *f, int encrypt_strings);
void lua_security_check(void);
void lua_start_security_thread(void);

#endif
