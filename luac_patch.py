import sys

with open('lua_vm_extracted/lua/luac.c', 'r') as f:
    lines = f.readlines()

out = []
for line in lines:
    if 'i = DECRYPT_INST(i, pc, f->inst_seed);' in line:
        # We need a way to track prev. For simplicity in luac, we'll use a local static or just handle it in the loop
        # But luac PrintCode is called per instruction.
        # Actually, PrintCode in luac 5.3 is usually inside a loop.
        line = line.replace('i = DECRYPT_INST(i, pc, f->inst_seed);', 'i = DECRYPT_INST(i, pc, f->inst_seed, (pc == 0 ? f->inst_seed : f->code[pc-1]));')

    if 'next_i = DECRYPT_INST(next_i, pc, f->inst_seed);' in line:
        line = line.replace('next_i = DECRYPT_INST(next_i, pc, f->inst_seed);', 'next_i = DECRYPT_INST(next_i, pc, f->inst_seed, (pc == 0 ? f->inst_seed : f->code[pc-1]));')

    if 'next_i = DECRYPT_INST(next_i, pc+1, f->inst_seed);' in line:
        line = line.replace('next_i = DECRYPT_INST(next_i, pc+1, f->inst_seed);', 'next_i = DECRYPT_INST(next_i, pc+1, f->inst_seed, f->code[pc]);')

    if 'luaP_opnames[o]' in line:
        # If luaP_opnames is missing, we might need to define it or include the right header
        # In Lua 5.3, it's usually in lopcodes.c and declared in lopcodes.h
        pass

    out.append(line)

with open('lua_vm_extracted/lua/luac.c', 'w') as f:
    f.writelines(out)
