local luadecrypt = require("luadecrypt")
local f, err = loadfile("test.luac")
if not f then print("Error: " .. err) return end
if luadecrypt.dump(f, "restored_final.luac") then
    print("Successfully restored!")
end
