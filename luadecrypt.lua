-- [[
--  ChuYe Lua 5.3.3 VM Decryptor (Pure Lua for AndroLua)
--  Usage:
--    local luadecrypt = require("luadecrypt")
--    luadecrypt.decrypt("encrypted.luac", "decrypted.luac")
-- ]]

local luadecrypt = {}

-- Auto-adapter for bitwise operations
local bit = bit32 or (function()
    local has_bit, b = pcall(require, "bit")
    if has_bit then return b end
    return nil
end)()

local function _band(a, b) return bit and bit.band(a, b) or (a & b) end
local function _bor(a, b) return bit and bit.bor(a, b) or (a | b) end
local function _bxor(a, b) return bit and bit.bxor(a, b) or (a ~ b) end
local function _lshift(a, b) return bit and bit.lshift(a, b) or (a << b) end
local function _rshift(a, b) return bit and bit.rshift(a, b) or (a >> b) end
local function _bnot(a) return bit and bit.bnot(a) or (~a) end

local B85_MASTER = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+,-./:;<=>?@[]^_{|}~"

local function chuye_xorshift128(s)
    local t = s.d; local st = s.a
    s.d = s.c; s.c = s.b; s.b = st
    t = _bxor(t, _lshift(t, 11))
    t = _band(t, 0xFFFFFFFF)
    t = _bxor(t, _rshift(t, 8))
    s.a = _bxor(_bxor(t, st), _rshift(st, 19))
    s.a = _band(s.a, 0xFFFFFFFF)
    return s.a
end

local function get_alphabet(seed)
    local alpha = {}
    for i = 1, 85 do alpha[i] = B85_MASTER:sub(i, i) end
    local s = {a = seed, b = _bxor(seed, 0x92D68CA2), c = _bxor(seed, 0x475EAD11), d = _bxor(seed, 0x6E0323B9)}
    for i = 84, 1, -1 do
        local j = chuye_xorshift128(s) % (i + 1)
        alpha[i+1], alpha[j+1] = alpha[j+1], alpha[i+1]
    end
    local map = {}
    for i = 1, 85 do map[alpha[i]] = i - 1 end
    return alpha, map
end

local function decode_b85(input)
    if #input < 8 then return nil end
    local seed = 0
    for i = 0, 7 do
        local c = input:sub(i+1, i+1)
        local val = B85_MASTER:find(c, 1, true) - 1
        seed = _bor(seed, _lshift(_band(val or 0, 0x0F), i * 4))
    end
    local alpha, alpha_map = get_alphabet(seed)
    local s = {a = seed, b = _bxor(seed, 0x92D68CA2), c = _bxor(seed, 0x475EAD11), d = _bxor(seed, 0x6E0323B9)}
    local decoded = {}
    local ui, unit = 0, {}
    local in_pos = 9
    while in_pos <= #input do
        local r_noise = chuye_xorshift128(s)
        if r_noise % 13 == 0 then chuye_xorshift128(s); in_pos = in_pos + 1 end
        if in_pos > #input then break end
        local char = input:sub(in_pos, in_pos)
        if char == "." or char == "" then break end
        local r_data = chuye_xorshift128(s)
        local val = alpha_map[char]
        if val then
            val = (val + 85 - (r_data % 85)) % 85
            ui = ui + 1; unit[ui] = val
            if ui == 5 then
                local v = 0
                for j = 1, 5 do v = v * 85 + unit[j] end
                table.insert(decoded, string.char(_band(_rshift(v, 24), 0xFF), _band(_rshift(v, 16), 0xFF), _band(_rshift(v, 8), 0xFF), _band(v, 0xFF)))
                ui = 0
            end
        end
        in_pos = in_pos + 1
    end
    local raw = table.concat(decoded)
    local s2 = {a = seed, b = _bxor(seed, 0x92D68CA2), c = _bxor(seed, 0x475EAD11), d = _bxor(seed, 0x6E0323B9)}
    local final = {}
    for i = 1, #raw do
        local r = chuye_xorshift128(s2); local rot = _band(_rshift(r, 8), 7); local b = raw:byte(i)
        b = _band(_bor(_rshift(b, rot), _lshift(b, 8 - rot)), 0xFF)
        table.insert(final, string.char(_bxor(b, _band(r, 0xFF))))
    end
    return table.concat(final)
end

local function decompress(data)
    local pos = 1; local orig_len = 0; local shift = 0
    repeat
        local b = data:byte(pos); pos = pos + 1
        orig_len = _bor(orig_len, _lshift(_band(b, 0x7F), shift)); shift = shift + 7
    until b < 128
    local bit_buf, bit_cnt = 0, 0
    local function read_bits(n)
        while bit_cnt < n do
            bit_buf = _bor(bit_buf, _lshift(data:byte(pos), bit_cnt)); pos = pos + 1; bit_cnt = bit_cnt + 8
        end
        local val = _band(bit_buf, (1 << n) - 1); bit_buf = _rshift(bit_buf, n); bit_cnt = bit_cnt - n; return val
    end
    local out = {}; local out_pos = 0
    while out_pos < orig_len do
        if read_bits(1) == 1 then
            local mlen = (read_bits(1) == 0) and (read_bits(3) + 3) or (read_bits(8) + 11)
            local off = read_bits(15) + 1
            for i = 1, mlen do
                if out_pos < orig_len then
                    out[out_pos+1] = out[out_pos-off+1]; out_pos = out_pos + 1
                end
            end
        else
            if out_pos < orig_len then
                out[out_pos+1] = read_bits(8); out_pos = out_pos + 1
            end
        end
    end
    local res = {}
    for i = 1, #out do res[i] = string.char(out[i]) end
    return table.concat(res)
end

local function decrypt_inst(i, idx, seed)
    local k = _bxor(seed, _band(idx * 0x9E3779B9, 0xFFFFFFFF))
    local res = _band(i - k, 0xFFFFFFFF)
    res = _bor(_rshift(res, 13), _band(_lshift(res, 19), 0xFFFFFFFF))
    return _bxor(res, k)
end

local function load_proto(s, parent_source)
    local f = {}
    f.source = s.str() or parent_source
    f.linedefined = s.int(); f.lastlinedefined = s.int()
    f.numparams = s.byte(); f.is_vararg = s.byte(); f.maxstacksize = s.byte()
    f.obfuscated = s.byte(); f.scratch_base = s.int(); f.inst_seed = s.uint()
    if s.byte() == 1 then
        f.op_map = {}
        for i = 0, 58 do f.op_map[i] = s.byte() end
    end
    local n = s.int(); f.code = {}
    for i = 0, n - 1 do f.code[i] = s.uint() end
    n = s.int(); f.vcode = {}
    for i = 0, n - 1 do f.vcode[i] = s.uint() end
    n = s.int(); f.k = {}
    for i = 0, n - 1 do
        local t = s.byte()
        if t == 0 then f.k[i] = {t=t}
        elseif t == 1 then f.k[i] = {t=t, v = s.byte() ~= 0}
        elseif t == 3 then f.k[i] = {t=t, v = s.num()}
        elseif t == 19 then f.k[i] = {t=t, v = s.integer()}
        elseif t == 4 or t == 20 then f.k[i] = {t=t, v = s.str()}
        end
    end
    n = s.int(); f.upvalues = {}
    for i = 0, n - 1 do f.upvalues[i] = {instack=s.byte(), idx=s.byte()} end
    n = s.int(); f.p = {}
    for i = 0, n - 1 do f.p[i] = load_proto(s, f.source) end
    n = s.int(); s.pos = s.pos + n*4
    n = s.int(); for i = 1, n do s.str(); s.int(); s.int() end
    n = s.int(); for i = 1, n do s.str() end
    return f
end

local function deobfuscate(f)
    if not f or f.obfuscated == 0 then return end
    for i = 0, #f.code do f.code[i] = decrypt_inst(f.code[i], i, f.inst_seed) end
    local vptr = 0
    while vptr < #f.vcode do
        f.vcode[vptr] = decrypt_inst(f.vcode[vptr], vptr, f.inst_seed)
        local cnt = f.vcode[vptr]; vptr = vptr + 1
        for j = 1, cnt do
            if vptr <= #f.vcode then
                f.vcode[vptr] = decrypt_inst(f.vcode[vptr], vptr, f.inst_seed); vptr = vptr + 1
            end
        end
    end
    vptr = 0
    while vptr < #f.vcode do
        local cnt = f.vcode[vptr]; vptr = vptr + 1
        for j = 1, cnt do
            if vptr <= #f.vcode then
                local vi = _bnot(f.vcode[vptr]); local op = _band(vi, 0x3F)
                local b, a, c = _band(_rshift(vi, 6), 0x1FF), _band(_rshift(vi, 15), 0xFF), _band(_rshift(vi, 23), 0x1FF)
                f.vcode[vptr] = _bor(_bor(_bor(op, _lshift(a, 6)), _lshift(c, 14)), _lshift(b, 23))
                vptr = vptr + 1
            end
        end
    end
    if f.op_map then
        local function remap_code(c)
            for i = 0, #c do c[i] = _bor(_band(c[i], _bnot(0x3F)), f.op_map[_band(c[i], 0x3F)]) end
        end
        remap_code(f.code)
        local vidx = 0
        while vidx < #f.vcode do
            local cnt = f.vcode[vidx]; vidx = vidx + 1
            for j = 1, cnt do
                if vidx <= #f.vcode then
                    f.vcode[vidx] = _bor(_band(f.vcode[vidx], _bnot(0x3F)), f.op_map[_band(f.vcode[vidx], 0x3F)])
                    vidx = vidx + 1
                end
            end
        end
    end
    for i = 0, #f.code do
        if _band(f.code[i], 0x3F) == 51 then -- VIRTUAL
            local vidx = _band(_rshift(f.code[i], 6), 0x3FFFFFF)
            local cnt = f.vcode[vidx]
            for j = 0, cnt - 1 do f.code[i+j] = f.vcode[vidx + 1 + j] end
        end
    end
    for i = 0, #f.code do
        local op = _band(f.code[i], 0x3F); local scratch = f.scratch_base
        if op >= 52 then
            local a, b, c = _band(_rshift(f.code[i], 6), 0xFF), _band(_rshift(f.code[i], 23), 0x1FF), _band(_rshift(f.code[i], 14), 0x1FF)
            if op == 52 or op == 53 then
                local d = _band(_rshift(f.code[i+1], 6), 0x3FFFFFF)
                f.code[i] = _bor(_bor(_bor(7, _lshift(scratch, 6)), _lshift(c, 14)), _lshift(b, 23))
                f.code[i+1] = _bor(_bor(_bor(op == 52 and 14 or 13, _lshift(a, 6)), _lshift(d, 14)), _lshift(scratch, 23))
            elseif op == 54 then
                local re_rf = _band(_rshift(f.code[i+1], 6), 0x3FFFFFF)
                local re, rf = _band(_rshift(re_rf, 9), 0x1FF), _band(re_rf, 0x1FF)
                f.code[i] = _bor(_bor(_bor(7, _lshift(scratch, 6)), _lshift(c, 14)), _lshift(b, 23))
                f.code[i+1] = _bor(_bor(_bor(7, _lshift(scratch + 1, 6)), _lshift(rf, 14)), _lshift(re, 23))
                f.code[i+2] = _bor(_bor(_bor(14, _lshift(a, 6)), _lshift(scratch + 1, 14)), _lshift(scratch, 23))
            elseif op == 58 then
                f.code[i] = _bor(_bor(_bor(7, _lshift(scratch, 6)), _lshift(b, 14)), _lshift(a, 23))
                f.code[i+1] = _bor(_bor(_bor(13, _lshift(scratch, 6)), _lshift(c, 14)), _lshift(scratch, 23))
                f.code[i+2] = _bor(_bor(_bor(10, _lshift(a, 6)), _lshift(scratch, 14)), _lshift(b, 23))
            else f.code[i] = 0 end
        end
    end
    for i = 0, #f.k do
        local k = f.k[i]
        if k.t == 19 then
            local x = _bxor(k.v, 0xDEADBEEFCAFEBABE)
            x = x - 0x123456789ABCDEF0
            k.v = x * -6148914691236517205
        end
    end
    if f.scratch_base > 0 then f.maxstacksize = f.scratch_base end
    f.obfuscated = 0
    for i = 0, #f.p do deobfuscate(f.p[i]) end
end

local function dump_proto(out, f)
    local function w_str(s)
        if not s then out:write("\0") return end
        local len = #s + 1
        if len < 0xFF then out:write(string.pack("B", len))
        else out:write("\255", string.pack("I8", len)) end
        out:write(s)
    end
    w_str(nil); out:write(string.pack("i4i4bbb", 0, 0, f.numparams, f.is_vararg, f.maxstacksize))
    out:write(string.pack("i4", #f.code + 1))
    for i = 0, #f.code do
        local inst = f.code[i]; local op = _band(inst, 0x3F)
        if op > 46 then inst = _bor(_band(inst, _bnot(0x3F)), 0) end
        out:write(string.pack("I4", inst))
    end
    out:write(string.pack("i4", #f.k + 1))
    for i = 0, #f.k do
        local k = f.k[i]; out:write(string.pack("B", k.t))
        if k.t == 1 then out:write(string.pack("B", k.v and 1 or 0))
        elseif k.t == 3 then out:write(string.pack("n", k.v))
        elseif k.t == 19 then out:write(string.pack("j", k.v))
        elseif k.t == 4 or k.t == 20 then w_str(k.v) end
    end
    out:write(string.pack("i4", #f.upvalues + 1))
    for i = 0, #f.upvalues do out:write(string.pack("BB", f.upvalues[i].instack, f.upvalues[i].idx)) end
    out:write(string.pack("i4", #f.p + 1))
    for i = 0, #f.p do dump_proto(out, f.p[i]) end
    out:write(string.pack("i4i4i4", 0, 0, 0))
end

function luadecrypt.decrypt(infile, outfile)
    local f = io.open(infile, "rb"); if not f then return false end
    local data = f:read("*a"); f:close()
    if data:sub(1, 3) == "-- " then
        local payload = ""
        for part in data:gmatch('LuaVMP%x+%("([^"]+)"%)') do
            local unesc = part:gsub("\\(%d%d%d)", function(d) return string.char(tonumber(d)) end)
            local decoded = decode_b85(unesc)
            if decoded and decoded:sub(1, 2) == "\27Z" then decoded = decompress(decoded:sub(3)) end
            if decoded and decoded:sub(1, 4) == "CHYE" then payload = payload .. decoded:sub(13) end
        end
        if payload == "" then return false end
        data = "\27LUAX" .. payload
    end
    if data:sub(1, 5) ~= "\27LUAX" then return false end
    local s = { data = data, pos = 6 }
    function s.byte() local v = s.data:byte(s.pos); s.pos = s.pos + 1; return v end
    function s.int() local v = string.unpack("i4", s.data, s.pos); s.pos = s.pos + 4; return v end
    function s.uint() local v = string.unpack("I4", s.data, s.pos); s.pos = s.pos + 4; return v end
    function s.num() local v = string.unpack("n", s.data, s.pos); s.pos = s.pos + 8; return v end
    function s.integer() local v = string.unpack("j", s.data, s.pos); s.pos = s.pos + 8; return v end
    function s.str()
        local len = s.byte()
        if len == 0xFF then len = string.unpack("I4", s.data, s.pos); s.pos = s.pos + 4 end
        if len == 0 or not len then return nil end
        len = len - 1
        local res = {}
        for i = 1, len do table.insert(res, string.char(_bxor(s.byte(), 0x8F))) end
        return table.concat(res)
    end
    s.pos = 35
    local nup = s.byte(); local main_p = load_proto(s); deobfuscate(main_p)
    local out = io.open(outfile, "wb")
    out:write("\27Lua\x53\0\x19\x93\r\n\x1a\n", string.pack("bbbbb", 4, 8, 4, 8, 8), string.pack("jn", 0x5678, 370.5))
    out:write(string.pack("B", #main_p.upvalues + 1)); dump_proto(out, main_p); out:close()
    return true
end

return luadecrypt
