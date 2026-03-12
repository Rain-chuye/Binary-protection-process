import sys
with open('lua_vm_extracted/lua/ldump.c', 'r') as f:
    content = f.read()

# Find DumpFunction and insert obfuscate call and pos fields
search = 'DumpByte(f->maxstacksize, D);'
replace = 'DumpByte(f->maxstacksize, D);\n  obfuscate_proto(D->L, (Proto *)f, 1);\n  DumpByte(f->obfuscated, D);\n  DumpByte(f->pos_op, D);\n  DumpByte(f->pos_a, D);\n  DumpByte(f->pos_b, D);\n  DumpByte(f->pos_c, D);\n  DumpInt(f->scratch_base, D);\n  DumpInt(f->inst_seed, D);\n  if (f->op_map) { DumpByte(1, D); DumpVector(f->op_map, NUM_OPCODES, D); } else DumpByte(0, D);'
content = content.replace(search, replace)

with open('lua_vm_extracted/lua/ldump.c', 'w') as f:
    f.write(content)
