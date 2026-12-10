-- Disposable, deliberately narrow WebSocket path. The vendor handler opens a
-- privileged event socket and loads arbitrary event modules from the factory
-- tree; this handler grants only one exact read through the session broker.
local cjson = require 'cjson'
local ubus = require 'oui.ubus'
local server = require 'resty.websocket.server'

local args = ngx.req.get_uri_args()
local sid = args and args.sid
if type(sid) ~= 'string' or #sid < 16 or #sid > 128 or
  not sid:match('^[%w_-]+$') then
  return ngx.exit(ngx.HTTP_UNAUTHORIZED)
end
local session = ubus.call('gl-session', 'session', { sid = sid })
if not session or session.aclgroup ~= 'root' then
  return ngx.exit(ngx.HTTP_UNAUTHORIZED)
end

local ws = server:new({ max_payload_len = 65535, timeout = 30000 })
if not ws then return ngx.exit(ngx.HTTP_BAD_REQUEST) end

while true do
  local data, typ = ws:recv_frame()
  if not data then break end
  if typ == 'close' then break end
  if typ == 'ping' then
    if not ws:send_pong(data) then break end
  elseif typ == 'text' then
    if #data > 1024 then
      ws:send_close(1009, 'frame too large')
      break
    end
    local ok, msg = pcall(cjson.decode, data)
    if not ok or type(msg) ~= 'table' or
      msg.cmd ~= 'subscribe' or msg.name ~= 'repeater.status' then
      ws:send_close(1008, 'subscription denied')
      break
    end
    local status = ubus.call('repeater', 'status', {})
    if type(status) ~= 'table' then
      ws:send_close(1011, 'status unavailable')
      break
    end
    local sent = ws:send_text(cjson.encode({ name = 'repeater.status', data = status }))
    if not sent then
      break
    end
  else
    ws:send_close(1008, 'frame denied')
    break
  end
end
ws:send_close()
