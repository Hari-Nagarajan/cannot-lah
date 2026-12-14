-- The factory status handler shells out only to look for installer processes.
-- The LuCI-off policy forbids starting those scripts from this panel. Supply
-- an empty process listing for the two exact checks and keep the factory's
-- package/config status logic. Any changed command fails closed.
local safe_io = setmetatable({
  popen = function(command)
    if command ~= 'ps | grep -v grep | grep init_luci.sh'
      and command ~= 'ps | grep -v grep | grep uninit_luci.sh' then
      error('unsupported LuCI process check')
    end
    return { read = function(_, format)
      if format ~= '*a' then error('unsupported LuCI read') end
      return ''
    end, close = function() return true end }
  end,
}, { __index = io })
local chunk = assert(loadfile('/usr/lib/oui-httpd/rpc/luci'))
setfenv(chunk, setmetatable({ io = safe_io }, { __index = _G }))
local module = chunk()
module.install_luci = function() return -32603 end
module.uninstall_luci = function() return -32603 end
return module
