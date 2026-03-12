local d = require("luadecrypt")
if d.decrypt("test.luac", "restored_final.luac") then
    print("Success: Restored standard bytecode to restored_final.luac")
end
