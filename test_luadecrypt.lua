local luadecrypt = require("luadecrypt")
if luadecrypt.decrypt("test.luac", "restored_test.luac") then
    print("Test: Decryption successful")
else
    print("Test: Decryption failed")
end
