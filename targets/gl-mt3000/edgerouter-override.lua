local module = dofile('/usr/lib/oui-httpd/rpc/edgerouter')
local ubus = require 'oui.ubus'
module.set_config = function(args)
  if type(args) ~= 'table' or type(args.enable) ~= 'boolean' then return -32602 end
  if args.enable and type(args.ignore) ~= 'boolean' then return -32602 end
  local allowed = { enable = true, ignore = true, ip = true,
    netmask = true, gateway = true, dns = true }
  local count = 0
  for key in pairs(args) do
    if not allowed[key] then return -32602 end
    count = count + 1
  end
  if count ~= (args.enable and 6 or 1) then return -32602 end
  local request = { sid = ngx.ctx.sid, enable = args.enable }
  if args.enable then
    request.ignore = args.ignore
    request.ip = args.ip
    request.netmask = args.netmask
    request.gateway = args.gateway
    request.dns = args.dns
  end
  local result = ubus.call('cannotlah', 'set_edgerouter_shadow', request)
  if not result then return -32603 end
  if result.code ~= 0 then return result.code end
  return result.data or {}
end
-- The factory status read launches a shell and can commit network config.
module.get_status = function(args)
  if type(args) ~= 'table' or next(args) ~= nil then return -32602 end
  local result = ubus.call('cannotlah', 'edgerouter_status', { sid = ngx.ctx.sid })
  if not result then return -32603 end
  if result.code ~= 0 then return result.code end
  return result.data or {}
end
return module
