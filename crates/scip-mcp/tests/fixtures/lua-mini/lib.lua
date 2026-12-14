--- A tiny fixture library with known symbols: `greet` is defined
--- here and referenced from main.lua; `helper` is local.

local M = {}

--- Greet someone by name.
---@param name string
---@return string
function M.greet(name)
    return "hello " .. name
end

local function helper(x)
    return x * 2
end

M.helper = helper

return M
