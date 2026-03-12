import sys
with open('lua_vm_extracted/lua/lundump.c', 'r') as f:
    content = f.read()

search = 'f->maxstacksize = LoadByte(S);'
replace = 'f->maxstacksize = LoadByte(S);\n  f->obfuscated = LoadByte(S);\n  f->pos_op = LoadByte(S);\n  f->pos_a = LoadByte(S);\n  f->pos_b = LoadByte(S);\n  f->pos_c = LoadByte(S);\n  f->scratch_base = LoadInt(S);\n  f->inst_seed = LoadInt(S);\n  if (LoadByte(S)) { f->op_map = luaM_newvector(S->L, NUM_OPCODES, lu_byte); LoadVector(S, f->op_map, NUM_OPCODES); } else f->op_map = NULL;'
content = content.replace(search, replace)

with open('lua_vm_extracted/lua/lundump.c', 'w') as f:
    f.write(content)
