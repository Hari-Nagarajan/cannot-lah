module.check_firmware_online = function(args)
  if type(args) ~= 'table' or next(args) ~= nil then return -32602 end
  local res = ubus.call('cannotlah', 'check_firmware_online', { sid = ngx.ctx.sid })
  if not res then return -32603 end
  if res.code ~= 0 then return res.code end
  return res.data or {}
end
