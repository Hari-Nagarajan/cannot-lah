local module = dofile('/usr/lib/oui-httpd/rpc/dns')
local ubus = require 'oui.ubus'
local original_get_config = module.get_config
module.get_config = function(args)
  local config = original_get_config(args)
  if type(config) ~= 'table' or type(config.server_auto) ~= 'table'
    or #config.server_auto ~= 0 then return config end
  local automatic = {}
  for _, interface in ipairs({'wan', 'wwan'}) do
    local status = ubus.call('network.interface.' .. interface, 'status', {})
    local data = status
    if status and (status.code == nil or status.code == 0)
      and type(data) == 'table' and data.up == true
      and type(data['dns-server']) == 'table' then
      for _, server in ipairs(data['dns-server']) do
        if type(server) == 'string' and #server <= 64
          and server:match('^[%x%.:]+$') then
          automatic[#automatic + 1] = interface .. ' ' .. server
        end
      end
    end
  end
  config.server_auto = automatic
  return config
end
local allowed = { mode = true, force_dns = true, override_vpn = true, rebind_protection = true }
module.set_config = function(args)
  if type(args) ~= 'table' then return -32602 end
  local count = 0
  for key in pairs(args) do
    if not allowed[key] then return -32602 end
    count = count + 1
  end
  if count ~= 4 or args.mode ~= 'auto' or type(args.force_dns) ~= 'boolean'
    or type(args.override_vpn) ~= 'boolean' or type(args.rebind_protection) ~= 'boolean' then
    return -32602
  end
  local res = ubus.call('cannotlah', 'set_dns_rebind', {
    sid = ngx.ctx.sid, mode = args.mode, force_dns = args.force_dns,
    override_vpn = args.override_vpn, rebind_protection = args.rebind_protection
  })
  if not res then return -32603 end
  if res.code ~= 0 then return res.code end
  return res.data or {}
end
return module
