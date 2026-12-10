-- Keep factory readback but give it only the four verified listener lines.
-- The protected nginx config and private key remain unreadable to the worker.
local source = debug.getinfo(1, 'S').source
local directory = source:match('^@(.+)/[^/]+$')
assert(directory)
local safe_io = setmetatable({
  lines = function(path)
    if path ~= '/etc/nginx/conf.d/gl.conf' then
      error('unsupported local-access file read')
    end
    return assert(io.lines(directory .. '/nginx-listen.conf'))
  end,
}, { __index = io })
local chunk = assert(loadfile('/usr/lib/oui-httpd/rpc/local-access'))
setfenv(chunk, setmetatable({ io = safe_io }, { __index = _G }))
local module = chunk()
module.set_config = function() return -32603 end
return module
