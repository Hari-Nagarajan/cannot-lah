-- Guard the pinned factory handlers before their cleanup and file branches.
-- This module is for the separate factory-compatible mode, not the confined
-- worker profile. The shipped handler remains responsible for upload behavior.
local M = {}

local function root_session(sid)
  if type(sid) ~= 'string' or #sid < 16 or #sid > 128 or
     not sid:match('^[%w_-]+$') then return false end
  local session = require('oui.ubus').call('gl-session', 'session', {sid=sid})
  return type(session) == 'table' and session.aclgroup == 'root'
end

local function cookie_session()
  local cookie = ngx.req.get_headers()['cookie']
  if type(cookie) ~= 'string' then return nil end
  for item in cookie:gmatch('[^;]+') do
    local sid = item:match('^%s*Admin%-Token=([%w_-]+)%s*$')
    if sid then return sid end
  end
end

local function safe_name(name)
  if #name < 1 or #name > 128 or name:find('..', 1, true) or
     name:find('~', 1, true) or name:sub(1, 1) == '.' then return false end
  for i = 1, #name do
    local byte = name:byte(i)
    if byte < 32 or byte == 127 or byte == 47 or byte == 92 then return false end
  end
  return true
end

local paths = {
  ['/tmp/firmware.img'] = true,
  ['/tmp/upgrade_cellular/firmware.zip'] = true,
  ['/www/js/mac-template.csv'] = true
}
local families = {
  {prefix='/tmp/ovpn_upload/', ext={zip=true,tar=true,gz=true,conf=true,txt=true,ovpn=true}},
  {prefix='/tmp/wg_upload/', ext={zip=true,tar=true,gz=true,conf=true,txt=true}},
  {prefix='/tmp/log_feedback/img/', ext={jpg=true,JPG=true,jpeg=true,JPEG=true,png=true,PNG=true}}
}

function M.allowed_path(path, feedback)
  if type(path) ~= 'string' or #path > 255 then return false end
  for i = 1, #path do
    local byte = path:byte(i)
    if byte < 32 or byte == 127 then return false end
  end
  if not feedback and paths[path] then return true end
  for _, family in ipairs(families) do
    if (not feedback or family.prefix == '/tmp/log_feedback/img/') and
       path:sub(1, #family.prefix) == family.prefix then
      local name = path:sub(#family.prefix + 1)
      local ext = name:match('%.([^%.]+)$')
      return safe_name(name) and ext ~= nil and family.ext[ext] == true
    end
  end
  return false
end

function M.part_name(disposition)
  if type(disposition) ~= 'string' or #disposition > 512 then return nil end
  for i = 1, #disposition do
    local byte = disposition:byte(i)
    if byte < 32 or byte == 127 then return nil end
  end
  local name, tail = disposition:match('^form%-data;%s*name="([%w]+)"(.*)$')
  if not name or tail:find(';%s*name%s*=') then return nil end
  return name
end

function M.run(vendor, feedback)
  if ngx.req.get_method() ~= 'POST' then return ngx.exit(ngx.HTTP_FORBIDDEN) end
  if feedback and not root_session(cookie_session()) then
    return ngx.exit(ngx.HTTP_UNAUTHORIZED)
  end

  local real_upload = require('resty.upload')
  local guarded_upload = {}
  function guarded_upload:new(chunk_size)
    local form, err = real_upload:new(chunk_size)
    if not form then return nil, err end
    local field, value, authed, path_ok, size_ok = nil, '', false, false, false
    local guarded = {}
    function guarded:set_timeout(timeout) return form:set_timeout(timeout) end
    function guarded:read()
      local typ, data, reason = form:read()
      if typ == 'header' and type(data) == 'table' and
         type(data[1]) == 'string' and data[1]:lower() == 'content-disposition' then
        if field or (data[1] ~= 'Content-Disposition' and
                     data[1] ~= 'content-disposition') then
          return ngx.exit(ngx.HTTP_FORBIDDEN)
        end
        field = M.part_name(data[2])
        value = ''
        if not field then return ngx.exit(ngx.HTTP_FORBIDDEN) end
      elseif typ == 'body' then
        if not field then return ngx.exit(ngx.HTTP_FORBIDDEN) end
        if field == 'file' then
          if not authed or not path_ok or not size_ok then
            return ngx.exit(ngx.HTTP_UNAUTHORIZED)
          end
        elseif field then
          value = value .. data
          if #value > 1024 then return ngx.exit(ngx.HTTP_FORBIDDEN) end
        end
      elseif typ == 'part_end' then
        if not field then return ngx.exit(ngx.HTTP_FORBIDDEN) end
        if field == 'sid' then
          authed = root_session(value)
          if not authed then return ngx.exit(ngx.HTTP_UNAUTHORIZED) end
        elseif field == 'path' then
          if not authed then return ngx.exit(ngx.HTTP_UNAUTHORIZED) end
          path_ok = M.allowed_path(value, feedback)
          if not path_ok then return ngx.exit(ngx.HTTP_FORBIDDEN) end
        elseif field == 'size' then
          if not authed then return ngx.exit(ngx.HTTP_UNAUTHORIZED) end
          size_ok = value:match('^[1-9][0-9]*$') ~= nil and
                    #value <= 10 and tonumber(value) <= 1073741824
          if not size_ok then return ngx.exit(ngx.HTTP_FORBIDDEN) end
        end
        field, value = nil, ''
      end
      return typ, data, reason
    end
    return guarded
  end

  local env = setmetatable({require=function(name)
    if name == 'resty.upload' then return guarded_upload end
    return require(name)
  end}, {__index=_G})
  local handler, err = loadfile(vendor)
  if not handler then
    ngx.log(ngx.ERR, 'factory upload handler unavailable: ', err)
    return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)
  end
  setfenv(handler, env)
  return handler()
end

return M
