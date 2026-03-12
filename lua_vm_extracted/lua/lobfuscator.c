#include "lobfuscator.h"
#include "lopcodes.h"
#include "lfunc.h"
#include "ldebug.h"
#include "lmem.h"
#include "lstate.h"
#include "lstring.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>

void lua_security_check(void) {}
void lua_start_security_thread(void) {}

void obfuscate_proto(lua_State *L, Proto *f, int encrypt_k) {
    if (f->obfuscated) return;
    static int seeded = 0;
    if (!seeded) { srand((unsigned int)time(NULL)); seeded = 1; }

    f->scratch_base = f->maxstacksize;
    f->maxstacksize += 4;
    if (f->maxstacksize > 255) f->maxstacksize = 255;

    if (encrypt_k) {
        for (int i = 0; i < f->sizek; i++) {
            if (ttisinteger(&f->k[i])) f->k[i].value_.i = ENCRYPT_INT(f->k[i].value_.i);
        }
    }

    f->inst_seed = (unsigned int)rand();
    for (int i = 0; i < f->sizecode; i++) {
        f->code[i] = ENCRYPT_INST(f->code[i], i, f->inst_seed);
    }

    f->obfuscated = 1;
    f->source = NULL;
    if (f->lineinfo) { luaM_freearray(L, f->lineinfo, f->sizelineinfo); f->lineinfo = NULL; f->sizelineinfo = 0; }

    for (int i = 0; i < f->sizep; i++) obfuscate_proto(L, f->p[i], encrypt_k);
}
