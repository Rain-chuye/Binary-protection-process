package.cpath = "./?.so"
local d = require("luadecrypt")
print("Loading module ok")
local status, err = d.decrypt("test_mod.luac", "restored_final.luac")
if status then
    print("Decryption status: Success")
else
    print("Decryption status: Failed", err)
end
