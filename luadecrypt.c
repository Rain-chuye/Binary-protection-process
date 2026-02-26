#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LUA_CORE
#include "lua.h"
#include "lauxlib.h"
#include "lobject.h"
#include "lopcodes.h"
#include "lstate.h"
#include "lfunc.h"
#include "lobfuscator.h"

#define LUAC_DATA_STD "\x19\x93\r\n\x1a\n"

static void restore_proto(lua_State *L, Proto *f) {
    if (!f || !f->obfuscated) return;
    int i;
    for (i = 0; i < f->sizecode; i++) f->code[i] = DECRYPT_INST(f->code[i], i, f->inst_seed);
    if (f->vcode) {
        int vptr = 0;
        while (vptr < f->sizevcode) {
            f->vcode[vptr] = DECRYPT_INST(f->vcode[vptr], vptr, f->inst_seed);
            int count = (int)f->vcode[vptr++];
            for (int j = 0; j < count && vptr < f->sizevcode; j++) {
                f->vcode[vptr] = DECRYPT_INST(f->vcode[vptr], vptr, f->inst_seed);
                vptr++;
            }
        }
        vptr = 0;
        while (vptr < f->sizevcode) {
            int count = (int)f->vcode[vptr++];
            for (int j = 0; j < count && vptr < f->sizevcode; j++) {
                Instruction v_raw = ~f->vcode[vptr];
                OpCode op = (OpCode)(v_raw & 0x3F);
                int b = (v_raw >> 6) & 0x1FF, a = (v_raw >> 15) & 0xFF, c = (v_raw >> 23) & 0x1FF;
                f->vcode[vptr] = CREATE_ABC(op, a, b, c);
                vptr++;
            }
        }
    }
    if (f->op_map) {
        for (i = 0; i < f->sizecode; i++) SET_OPCODE(f->code[i], (OpCode)f->op_map[GET_OPCODE(f->code[i])]);
    }
    for (i = 0; i < f->sizecode; i++) {
        Instruction inst = f->code[i];
        if (GET_OPCODE(inst) == OP_VIRTUAL) {
            int vidx = GETARG_Ax(inst);
            if (f->vcode && vidx >= 0 && vidx < f->sizevcode) {
                int count = (int)f->vcode[vidx];
                for (int j = 0; j < count && (i + j) < f->sizecode; j++) f->code[i + j] = f->vcode[vidx + 1 + j];
                i += count - 1;
            }
        }
    }
    for (i = 0; i < f->sizecode; i++) {
        Instruction inst = f->code[i]; OpCode op = GET_OPCODE(inst); int sc = f->scratch_base;
        if (op == OP_FUSE_GETSUB || op == OP_FUSE_GETADD) {
            int ra = GETARG_A(inst), rb = GETARG_B(inst), rc = GETARG_C(inst), rd = (i+1 < f->sizecode)?GETARG_Ax(f->code[i+1]):0;
            f->code[i] = CREATE_ABC(OP_GETTABLE, sc, rb, rc);
            if (i+1 < f->sizecode) f->code[i+1] = CREATE_ABC(op == OP_FUSE_GETSUB ? OP_SUB : OP_ADD, ra, sc, rd);
            i++;
        } else if (op == OP_FUSE_ADD_TO_FIELD) {
            int t = GETARG_A(inst), k = GETARG_B(inst), v = GETARG_C(inst);
            f->code[i] = CREATE_ABC(OP_GETTABLE, sc, t, k);
            if (i+1 < f->sizecode) f->code[i+1] = CREATE_ABC(OP_ADD, sc, sc, v);
            if (i+2 < f->sizecode) f->code[i+2] = CREATE_ABC(OP_SETTABLE, t, k, sc);
            i += 2;
        }
    }
    for (i = 0; i < f->sizek; i++) if (ttisinteger(&f->k[i])) f->k[i].value_.i = DECRYPT_INT(f->k[i].value_.i);
    if (f->scratch_base > 0) f->maxstacksize = (lu_byte)f->scratch_base;
    f->obfuscated = 0;
    for (i = 0; i < f->sizep; i++) restore_proto(L, f->p[i]);
}

typedef struct { FILE *f; } DumpS;
static void oB(int y, DumpS *D) { unsigned char x = (unsigned char)y; fwrite(&x, 1, 1, D->f); }
static void oI(int x, DumpS *D) { fwrite(&x, sizeof(x), 1, D->f); }
static void oN(lua_Number x, DumpS *D) { fwrite(&x, sizeof(x), 1, D->f); }
static void oJ(lua_Integer x, DumpS *D) { fwrite(&x, sizeof(x), 1, D->f); }
static void oS(const TString *s, DumpS *D) {
    if (s == NULL) oB(0, D);
    else {
        size_t size = tsslen(s) + 1;
        if (size < 0xFF) oB((int)size, D);
        else { oB(0xFF, D); fwrite(&size, sizeof(unsigned int), 1, D->f); }
        fwrite(getstr(s), size - 1, 1, D->f);
    }
}
static void oF(const Proto *f, DumpS *D);
static void oK(const Proto *f, DumpS *D) {
    int i;
    int n = f->sizek; oI(n, D);
    for (i = 0; i < n; i++) {
        const TValue *o = &f->k[i]; int t = ttype(o); oB(t, D);
        if (t == LUA_TBOOLEAN) oB(bvalue(o), D);
        else if (t == LUA_TNUMFLT) oN(fltvalue(o), D);
        else if (t == LUA_TNUMINT) oJ(ivalue(o), D);
        else if (t == LUA_TSHRSTR || t == LUA_TLNGSTR) oS(tsvalue(o), D);
    }
}
static void oC(const Proto *f, DumpS *D) {
    int i;
    oI(f->sizecode, D);
    for (i = 0; i < f->sizecode; i++) {
        Instruction inst = f->code[i]; OpCode op = GET_OPCODE(inst);
        if (op > 46) op = OP_MOVE; SET_OPCODE(inst, op);
        fwrite(&inst, sizeof(Instruction), 1, D->f);
    }
}
static void oU(const Proto *f, DumpS *D) {
    int i;
    int n = f->sizeupvalues; oI(n, D);
    for (i = 0; i < n; i++) { oB(f->upvalues[i].instack, D); oB(f->upvalues[i].idx, D); }
}
static void oP(const Proto *f, DumpS *D) {
    int i;
    int n = f->sizep; oI(n, D);
    for (i = 0; i < n; i++) oF(f->p[i], D);
}
static void oF(const Proto *f, DumpS *D) {
    oS(NULL, D); oI(0, D); oI(0, D);
    oB(f->numparams, D); oB(f->is_vararg, D); oB(f->maxstacksize, D);
    oC(f, D); oK(f, D); oU(f, D); oP(f, D);
    oI(0, D); oI(0, D); oI(0, D);
}

static int l_decrypt(lua_State *L) {
    const char *in = luaL_checkstring(L, 1);
    const char *out = luaL_checkstring(L, 2);
    if (luaL_loadfile(L, in) != LUA_OK) return lua_error(L);
    LClosure *cl = (LClosure *)lua_topointer(L, -1);
    restore_proto(L, cl->p);
    FILE *f = fopen(out, "wb");
    if (!f) return luaL_error(L, "fopen failed");
    DumpS D = {f};
    fwrite(LUA_SIGNATURE, 1, 4, f); oB(0x53, &D); oB(0, &D); fwrite(LUAC_DATA_STD, 1, 6, f);
    oB(4, &D); oB(4, &D); oB(4, &D); oB(8, &D); oB(8, &D);
    oJ(0x5678, &D); oN(370.5, &D);
    oB(cl->p->sizeupvalues, &D); oF(cl->p, &D); fclose(f);
    lua_pushboolean(L, 1); return 1;
}

static const struct luaL_Reg luadecrypt_lib[] = { {"decrypt", l_decrypt}, {NULL, NULL} };
LUALIB_API int luaopen_luadecrypt(lua_State *L) {
    luaL_newlib(L, luadecrypt_lib); return 1;
}
