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
#define LUAC_INT_STD	0x5678
#define LUAC_NUM_STD	370.5

// --- De-obfuscation Logic (In-place) ---

static void restore_proto(lua_State *L, Proto *f) {
    if (!f || !f->obfuscated) return;

    for (int i = 0; i < f->sizecode; i++) {
        f->code[i] = DECRYPT_INST(f->code[i], i, f->inst_seed);
    }
    int vptr = 0;
    while (vptr < f->sizevcode) {
        int vcount_idx = vptr;
        f->vcode[vcount_idx] = DECRYPT_INST(f->vcode[vcount_idx], vcount_idx, f->inst_seed);
        int count = (int)f->vcode[vptr++];
        for (int j = 0; j < count; j++) {
            f->vcode[vptr] = DECRYPT_INST(f->vcode[vptr], vptr, f->inst_seed);
            vptr++;
        }
    }

    vptr = 0;
    while (vptr < f->sizevcode) {
        int count = (int)f->vcode[vptr++];
        for (int j = 0; j < count; j++) {
            Instruction vi = ~f->vcode[vptr];
            OpCode op = (OpCode)(vi & 0x3F);
            int b = (vi >> 6) & 0x1FF;
            int a = (vi >> 15) & 0xFF;
            int c = (vi >> 23) & 0x1FF;
            f->vcode[vptr++] = CREATE_ABC(op, a, b, c);
        }
    }

    if (f->op_map) {
        for (int i = 0; i < f->sizecode; i++) {
            OpCode op = GET_OPCODE(f->code[i]);
            SET_OPCODE(f->code[i], f->op_map[op]);
        }
        vptr = 0;
        while (vptr < f->sizevcode) {
            int count = (int)f->vcode[vptr++];
            for (int j = 0; j < count; j++) {
                OpCode op = GET_OPCODE(f->vcode[vptr]);
                SET_OPCODE(f->vcode[vptr], f->op_map[op]);
                vptr++;
            }
        }
    }

    for (int i = 0; i < f->sizecode; i++) {
        Instruction inst = f->code[i];
        if (GET_OPCODE(inst) == OP_VIRTUAL) {
            int vindex = GETARG_Ax(inst);
            int count = (int)f->vcode[vindex];
            for (int j = 0; j < count; j++) {
                f->code[i + j] = f->vcode[vindex + 1 + j];
            }
            i += count - 1;
        }
    }

    for (int i = 0; i < f->sizecode; i++) {
        Instruction inst = f->code[i];
        OpCode op = GET_OPCODE(inst);
        int scratch = f->scratch_base;
        switch (op) {
            case OP_FUSE_GETSUB: {
                int ra = GETARG_A(inst); int rb = GETARG_B(inst); int rc = GETARG_C(inst);
                int rd = GETARG_Ax(f->code[i+1]);
                f->code[i] = CREATE_ABC(OP_GETTABLE, scratch, rb, rc);
                f->code[i+1] = CREATE_ABC(OP_SUB, ra, scratch, rd);
                i++; break;
            }
            case OP_FUSE_GETADD: {
                int ra = GETARG_A(inst); int rb = GETARG_B(inst); int rc = GETARG_C(inst);
                int rd = GETARG_Ax(f->code[i+1]);
                f->code[i] = CREATE_ABC(OP_GETTABLE, scratch, rb, rc);
                f->code[i+1] = CREATE_ABC(OP_ADD, ra, scratch, rd);
                i++; break;
            }
            case OP_FUSE_GETGETSUB: {
                int ra = GETARG_A(inst); int rb = GETARG_B(inst); int rc = GETARG_C(inst);
                int re_rf = GETARG_Ax(f->code[i+1]);
                int re = (re_rf >> 9) & 0x1FF; int rf = re_rf & 0x1FF;
                f->code[i] = CREATE_ABC(OP_GETTABLE, scratch, rb, rc);
                f->code[i+1] = CREATE_ABC(OP_GETTABLE, scratch + 1, re, rf);
                f->code[i+2] = CREATE_ABC(OP_SUB, ra, scratch, scratch + 1);
                i += 2; break;
            }
            case OP_FUSE_ADD_TO_FIELD: {
                int t = GETARG_A(inst); int k = GETARG_B(inst); int v = GETARG_C(inst);
                f->code[i] = CREATE_ABC(OP_GETTABLE, scratch, t, k);
                f->code[i+1] = CREATE_ABC(OP_ADD, scratch, scratch, v);
                f->code[i+2] = CREATE_ABC(OP_SETTABLE, t, k, scratch);
                i += 2; break;
            }
            default: break;
        }
    }

    for (int i = 0; i < f->sizek; i++) {
        TValue *o = &f->k[i];
        if (ttisinteger(o)) {
            o->value_.i = DECRYPT_INT(o->value_.i);
        }
    }

    if (f->scratch_base > 0) f->maxstacksize = f->scratch_base;
    f->obfuscated = 0;
    for (int i = 0; i < f->sizep; i++) restore_proto(L, f->p[i]);
}

// --- Standard Dump ---

typedef struct { FILE *f; } DState;
static void wB(int y, DState *D) { unsigned char x = (unsigned char)y; fwrite(&x, 1, 1, D->f); }
static void wI(int x, DState *D) { fwrite(&x, sizeof(x), 1, D->f); }
static void wN(lua_Number x, DState *D) { fwrite(&x, sizeof(x), 1, D->f); }
static void wJ(lua_Integer x, DState *D) { fwrite(&x, sizeof(x), 1, D->f); }
static void wS(const TString *s, DState *D) {
  if (s == NULL) wB(0, D);
  else {
    size_t size = tsslen(s) + 1;
    if (size < 0xFF) wB((int)size, D);
    else { wB(0xFF, D); fwrite(&size, sizeof(unsigned int), 1, D->f); }
    fwrite(getstr(s), size - 1, 1, D->f);
  }
}
static void wF(const Proto *f, DState *D);
static void wK(const Proto *f, DState *D) {
  int n = f->sizek; wI(n, D);
  for (int i = 0; i < n; i++) {
    const TValue *o = &f->k[i]; int t = ttype(o); wB(t, D);
    switch (t) {
      case LUA_TNIL: break;
      case LUA_TBOOLEAN: wB(bvalue(o), D); break;
      case LUA_TNUMFLT: wN(fltvalue(o), D); break;
      case LUA_TNUMINT: wJ(ivalue(o), D); break;
      case LUA_TSHRSTR:
      case LUA_TLNGSTR: wS(tsvalue(o), D); break;
    }
  }
}
static void wC(const Proto *f, DState *D) {
  wI(f->sizecode, D);
  for (int i = 0; i < f->sizecode; i++) {
      Instruction inst = f->code[i]; OpCode op = GET_OPCODE(inst);
      if (op > 46) op = OP_MOVE; SET_OPCODE(inst, op);
      fwrite(&inst, sizeof(Instruction), 1, D->f);
  }
}
static void wU(const Proto *f, DState *D) {
  int n = f->sizeupvalues; wI(n, D);
  for (int i = 0; i < n; i++) { wB(f->upvalues[i].instack, D); wB(f->upvalues[i].idx, D); }
}
static void wP(const Proto *f, DState *D) {
  int n = f->sizep; wI(n, D);
  for (int i = 0; i < n; i++) wF(f->p[i], D);
}
static void wF(const Proto *f, DState *D) {
  wS(NULL, D); wI(0, D); wI(0, D);
  wB(f->numparams, D); wB(f->is_vararg, D); wB(f->maxstacksize, D);
  wC(f, D); wK(f, D); wU(f, D); wP(f, D);
  wI(0, D); wI(0, D); wI(0, D);
}
static void wH(DState *D) {
  fwrite(LUA_SIGNATURE, 1, 4, D->f);
  wB(0x53, D); wB(0, D);
  fwrite(LUAC_DATA_STD, 1, 6, D->f);
  wB(sizeof(int), D); wB(sizeof(size_t), D); wB(sizeof(Instruction), D);
  wB(sizeof(lua_Integer), D); wB(sizeof(lua_Number), D);
  wJ(LUAC_INT_STD, D); wN(LUAC_NUM_STD, D);
}

// --- Module Exports ---

static int l_dump(lua_State *L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    const char *path = luaL_checkstring(L, 2);

    LClosure *cl = (LClosure *)lua_topointer(L, 1);
    if (!cl || cl->p == NULL) return luaL_error(L, "Not a Lua function or missing Proto");

    restore_proto(L, cl->p);

    FILE *f = fopen(path, "wb");
    if (!f) return luaL_error(L, "Cannot open output file");

    DState D = {f};
    wH(&D);
    wB(cl->p->sizeupvalues, &D);
    wF(cl->p, &D);
    fclose(f);

    lua_pushboolean(L, 1);
    return 1;
}

static const struct luaL_Reg luadec_funcs[] = {
    {"dump", l_dump},
    {NULL, NULL}
};

LUALIB_API int luaopen_luadecrypt(lua_State *L) {
    luaL_newlib(L, luadec_funcs);
    return 1;
}
