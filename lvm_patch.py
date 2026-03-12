import sys

with open('lua_vm_extracted/lua/lvm.c', 'r') as f:
    lines = f.readlines()

out = []
added_helpers = False
skip_vmfetch = 0

for line in lines:
    if 'void luaV_execute (lua_State *L) {' in line and not added_helpers:
        out.append('static void decrypt_tv(TValue *o) {\n  if (ttisinteger(o)) {\n    o->value_.i = DECRYPT_INT(o->value_.i);\n  }\n}\n\n')
        out.append('static const TValue *get_rk_ptr(TValue *k, int arg, TValue *tmp) {\n  const TValue *c = &k[INDEXK(arg)];\n  if (ttisnumber(c)) {\n    *tmp = *c;\n    decrypt_tv(tmp);\n    return tmp;\n  }\n  return c;\n}\n\n')
        added_helpers = True

    if '  StkId base;' in line:
        out.append(line)
        out.append('  uint32_t prev_cipher;\n')
        continue
    if '  base = ci->u.l.base;' in line:
        out.append(line)
        out.append('  prev_cipher = cl->p->inst_seed;\n')
        continue

    if '#define vmfetch()' in line:
        out.append('#define vmfetch()	{ \\n')
        out.append('  uint32_t raw_i = *(ci->u.l.savedpc++); \\n')
        out.append('  i = DECRYPT_INST(raw_i, (int)(ci->u.l.savedpc - cl->p->code - 1), cl->p->inst_seed, prev_cipher); \\n')
        out.append('  prev_cipher = raw_i; \\n')
        out.append('  if (__builtin_expect(L->hookmask & (LUA_MASKLINE | LUA_MASKCOUNT), 0)) \\n')
        out.append('    Protect(luaG_traceexec(L)); \\n')
        out.append('  ra = RA(i); \\n')
        out.append('}\n')
        skip_vmfetch = 7
        continue

    if skip_vmfetch > 0:
        skip_vmfetch -= 1
        continue

    # Don't change RKB/RKC here because they are already modified in the source to use some form of mapping or decryption
    # We will let the existing source handle RK, but we might need to fix it if it's broken.

    out.append(line)

with open('lua_vm_extracted/lua/lvm.c', 'w') as f:
    f.writelines(out)
