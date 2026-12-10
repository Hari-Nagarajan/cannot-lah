-- Disposable download route: one exact, harmless log-bundle stand-in.
-- The file path below is replaced with the trial's root-owned private file.
local ubus = require 'oui.ubus'
local file_path = '__CANNOTLAH_LOG_STANDIN__'

if ngx.req.get_method() ~= 'POST' then
  return ngx.exit(ngx.HTTP_FORBIDDEN)
end
local content_type = ngx.req.get_headers()['content-type']
if type(content_type) ~= 'string' or
  not content_type:match('^application/x%-www%-form%-urlencoded') then
  return ngx.exit(ngx.HTTP_FORBIDDEN)
end
ngx.req.read_body()
local body = ngx.req.get_body_data()
if type(body) ~= 'string' or #body > 1024 then
  return ngx.exit(ngx.HTTP_REQUEST_ENTITY_TOO_LARGE)
end
local params, err = ngx.decode_args(body, 8)
if err == 'truncated' or type(params) ~= 'table' then
  return ngx.exit(ngx.HTTP_FORBIDDEN)
end
for key, value in pairs(params) do
  if (key ~= 'sid' and key ~= 'path' and key ~= 'filename') or
    type(value) ~= 'string' then
    return ngx.exit(ngx.HTTP_FORBIDDEN)
  end
end
if params.path ~= '/tmp/logread.tar' then
  return ngx.exit(ngx.HTTP_FORBIDDEN)
end
local sid = params.sid
if type(sid) ~= 'string' or #sid < 16 or #sid > 128 or
  not sid:match('^[%w_-]+$') then
  return ngx.exit(ngx.HTTP_UNAUTHORIZED)
end
local filename = params.filename or 'logread.tar'
if #filename == 0 or #filename > 80 or filename:find('%.%.') or
  not filename:match('^[%w._-]+$') then
  return ngx.exit(ngx.HTTP_FORBIDDEN)
end
local session = ubus.call('gl-session', 'session', { sid = sid })
if not session or session.aclgroup ~= 'root' then
  return ngx.exit(ngx.HTTP_UNAUTHORIZED)
end
local file = io.open(file_path, 'rb')
if not file then return ngx.exit(ngx.HTTP_NOT_FOUND) end
local content = file:read(4097)
file:close()
if not content or #content > 4096 then
  return ngx.exit(ngx.HTTP_REQUEST_ENTITY_TOO_LARGE)
end
ngx.header['Content-Type'] = 'application/octet-stream'
ngx.header['Content-Disposition'] = 'attachment; filename="' .. filename .. '"'
ngx.header['X-Content-Type-Options'] = 'nosniff'
ngx.print(content)
