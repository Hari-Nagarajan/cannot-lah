local module = dofile('/usr/lib/oui-httpd/rpc/logread')
local ubus = require 'oui.ubus'
module.get_system_log = function(args)
  if type(args) ~= 'table' or args.level ~= 'all' or args.keyword ~= ''
    or args.lines ~= 10 or type(args.module) ~= 'table' or #args.module ~= 1
    or args.module[1] ~= 'all' then return -32602 end
  local count = 0
  for key in pairs(args) do
    if key ~= 'level' and key ~= 'keyword' and key ~= 'lines' and key ~= 'module'
      then return -32602 end
    count = count + 1
  end
  if count ~= 4 then return -32602 end
  local res = ubus.call('cannotlah', 'read_system_log', { sid = ngx.ctx.sid, lines = 10 })
  if not res then return -32603 end
  if res.code ~= 0 then return res.code end
  return res.data or {}
end
return module
