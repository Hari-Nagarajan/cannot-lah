local module = dofile('/usr/lib/oui-httpd/rpc/ui')
local ubus = require 'oui.ubus'
module.set_lang = function(args)
  local res = ubus.call('cannotlah', 'set_lang', { sid = ngx.ctx.sid, lang = args and args.lang })
  if not res then return -32603 end
  if res.code ~= 0 then return res.code end
  return res.data or {}
end
return module
