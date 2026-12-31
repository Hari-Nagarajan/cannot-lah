-- Guest-only instrumentation at oui.rpc.call, after GL.iNet authentication.
-- Inspect the installed handler without ever invoking a dry-run operation.
local rpc = dofile('/vm/real-rpc.lua')
local call = rpc.call
local modules = {}
local inventory = {}
for pair in io.lines('/inventory') do inventory[pair] = true end
rpc.call = function(object, method, args)
    if type(args) == 'table' and args.vm_dispatch_only then
        if type(object) ~= 'string' or not object:match('^[%w_-]+$') or
            type(method) ~= 'string' or not inventory[object .. '.' .. method] then
            return -32601
        end
        local script = '/usr/lib/oui-httpd/rpc/' .. object
        if not modules[object] then
            local ok, module = pcall(dofile, script)
            modules[object] = ok and type(module) == 'table' and module or {}
        end
        local kind = 'unresolved'
        if type(modules[object][method]) == 'function' then
            kind = 'lua'
        elseif require('oui.fs').access(script .. '.so') then
            kind = 'native-object'
        end
        return {dispatch=object .. '.' .. method, kind=kind}
    end
    return call(object, method, args)
end
return rpc
