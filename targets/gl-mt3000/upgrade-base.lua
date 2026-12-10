local module = dofile('/usr/lib/oui-httpd/rpc/upgrade')
local ubus = require 'oui.ubus'
module.set_config = function(args)
  if type(args) ~= 'table' or type(args.prompt) ~= 'boolean'
    or type(args.upgrade_enable) ~= 'boolean' then return -32602 end
  local count = 0
  for key in pairs(args) do
    if key ~= 'prompt' and key ~= 'upgrade_enable' then return -32602 end
    count = count + 1
  end
  if count ~= 2 then return -32602 end
  local res = ubus.call('cannotlah', 'set_upgrade_config_shadow', {
    sid = ngx.ctx.sid, prompt = args.prompt,
    upgrade_enable = args.upgrade_enable
  })
  if not res then return -32603 end
  if res.code ~= 0 then return res.code end
  return {}
end
module.check_firmware_local = function(args)
  if type(args) ~= 'table' or next(args) ~= nil then return -32602 end
  local res = ubus.call('cannotlah', 'check_firmware_local', { sid = ngx.ctx.sid })
  if not res then return -32603 end
  if res.code ~= 0 then return res.code end
  return res.data or {}
end
module.upgrade_local = function(args)
  if type(args) ~= 'table' or type(args.keep_config) ~= 'boolean'
    or type(args.keep_package) ~= 'boolean'
    or args.keep_config ~= args.keep_package then return -32602 end
  local count = 0
  for key in pairs(args) do
    if key ~= 'keep_config' and key ~= 'keep_package' then return -32602 end
    count = count + 1
  end
  if count ~= 2 then return -32602 end
  local res = ubus.call('cannotlah', 'prepare_firmware_install', {
    sid = ngx.ctx.sid,
    keep_config = args.keep_config,
    keep_package = args.keep_package
  })
  if not res then return -32603 end
  return res.code
end
