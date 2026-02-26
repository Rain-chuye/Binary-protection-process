package.cpath = "./?.so;" .. package.cpath
local d_c = require("luadecrypt")
print("C module loaded.")
local ok, err = d_c.decrypt("test.luac", "restored_c.luac")
if not ok then print("C Decrypt error:", err) else print("C Decrypt Success") end

local d_lua = dofile("luadecrypt.lua")
print("Lua module loaded.")
local ok, err = d_lua.decrypt("test.luac", "restored_lua.luac")
if not ok then print("Lua Decrypt error:", err) else print("Lua Decrypt Success") end
