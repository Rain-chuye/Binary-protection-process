package.cpath = "./?.so;" .. package.cpath
local luadecrypt = require("luadecrypt")
print("Module loaded.")

local ok, err = luadecrypt.decrypt("encrypted_verify.luac", "restored_verify.luac")
if ok then
    print("Decryption successful: restored_verify.luac")
else
    print("Decryption failed: " .. tostring(err))
end
