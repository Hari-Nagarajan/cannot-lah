-- Disposable firmware staging route. The worker has no writable host path.
-- A root acceptor opens only a trial scratch file; its parser child is
-- confined before it reads the session or image stream.
local upload = require 'resty.upload'
local socket_path = '__CANNOTLAH_STAGE_SOCK__'
local max_image = 128 * 1024 * 1024

if ngx.req.get_method() ~= 'POST' then return ngx.exit(ngx.HTTP_FORBIDDEN) end
local content_type = ngx.req.get_headers()['content-type']
if type(content_type) ~= 'string' or
   not content_type:match('^multipart/form%-data;%s*boundary=') then
  return ngx.exit(ngx.HTTP_FORBIDDEN)
end
local form, err = upload:new(40960)
if not form then return ngx.exit(ngx.HTTP_BAD_REQUEST) end
form:set_timeout(15000)

local fields = { 'sid', 'size', 'path', 'file' }
local index, name, value = 1, nil, ''
local sid, size, received, stream
local function deny(code)
  if stream then stream:close() end
  return ngx.exit(code or ngx.HTTP_FORBIDDEN)
end
while true do
  local kind, data = form:read()
  if not kind then return deny(ngx.HTTP_BAD_REQUEST) end
  if kind == 'header' then
    if type(data) ~= 'table' then return deny() end
    local header = data[1]:lower()
    if header == 'content-disposition' then
      if name ~= nil or index > 4 then return deny() end
      local field = data[2]:match('^form%-data;%s*name="([%w]+)"')
      if field ~= fields[index] then return deny() end
      name, value = field, ''
    elseif header ~= 'content-type' or name ~= 'file' then
      return deny()
    end
  elseif kind == 'body' then
    if name == nil or type(data) ~= 'string' then return deny() end
    if name == 'file' then
      if not stream then
        stream = ngx.socket.tcp()
        stream:settimeouts(5000, 15000, 15000)
        local ok = stream:connect('unix:' .. socket_path)
        if not ok then return deny(ngx.HTTP_SERVICE_UNAVAILABLE) end
        local header = 'BPFWUP1' .. string.char(#sid) .. sid ..
          string.char(math.floor(size / 16777216) % 256,
            math.floor(size / 65536) % 256,
            math.floor(size / 256) % 256, size % 256)
        ok = stream:send(header)
        if not ok then return deny(ngx.HTTP_SERVICE_UNAVAILABLE) end
        local ready = stream:receive(1)
        if ready ~= '\001' then return deny(ngx.HTTP_UNAUTHORIZED) end
        received = 0
      end
      received = received + #data
      if received > size then return deny(ngx.HTTP_REQUEST_ENTITY_TOO_LARGE) end
      if #data > 0 and not stream:send(data) then
        return deny(ngx.HTTP_SERVICE_UNAVAILABLE)
      end
    else
      value = value .. data
      if #value > 128 then return deny(ngx.HTTP_REQUEST_ENTITY_TOO_LARGE) end
    end
  elseif kind == 'part_end' then
    if name ~= fields[index] then return deny() end
    if name == 'sid' then
      if #value < 16 or #value > 128 or not value:match('^[%w_-]+$') then
        return deny(ngx.HTTP_UNAUTHORIZED)
      end
      sid = value
    elseif name == 'size' then
      if not value:match('^[1-9][0-9]*$') or #value > 9 then return deny() end
      size = tonumber(value)
      if size > max_image then return deny(ngx.HTTP_REQUEST_ENTITY_TOO_LARGE) end
    elseif name == 'path' then
      -- Never interpret a client path as a pattern or a C string prefix.
      if value:find('%c') or value ~= '/tmp/firmware.img' then return deny() end
    elseif name == 'file' then
      if not stream or received ~= size then return deny() end
    end
    name, value, index = nil, '', index + 1
  elseif kind == 'eof' then
    if index ~= 5 or name ~= nil then return deny() end
    if not stream:send('C') then return deny(ngx.HTTP_SERVICE_UNAVAILABLE) end
    local complete = stream:receive(1)
    stream:close()
    stream = nil
    if complete ~= '\001' then return deny(ngx.HTTP_SERVICE_UNAVAILABLE) end
    ngx.header['Content-Type'] = 'application/json'
    ngx.say('{}')
    return
  else
    return deny()
  end
end
