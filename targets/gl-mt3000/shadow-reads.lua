-- Read non-secret fields from the private configuration and installed package
-- inventory. Never forward native calls or use a caller-supplied filename.
local uci = require 'uci'
local function groups(wg)
  local result = {}
  local c = uci.cursor()
  c:foreach(wg and 'wireguard' or 'ovpnclient', 'groups', function(s)
    local id = tonumber(s.group_id or s['.name']:match('^group_(%d+)$'))
    if id and s.group_name then
      result[#result+1] = {group_id=id, group_name=s.group_name}
    end
  end)
  if not wg then
    c:foreach('ovpnclient', 'providers', function(s)
      if s.provider then result[#result+1]={group_name=s.provider} end
    end)
  end
  return result
end

local function server(wg, config)
  local c = uci.cursor()
  local package = wg and 'wireguard_server' or 'ovpnserver'
  local s = assert(c:get_all(package, wg and 'main_server' or 'global'))
  local result = {local_access=s.access=='ACCEPT'}
  if not config then
    result.masq=s.masq=='1'
    if wg then result.client_to_client=s.client_to_client=='1' end
    return result
  end
  local vpn = wg and s or assert(c:get_all(package,'vpn'))
  result.port=assert(tonumber(vpn.port))
  if wg then
    result.address_v4=vpn.address_v4
    result.initialization=vpn.private_key~=nil
  else
    result.initialization=vpn.ca~=nil
    result.cipher=vpn.cipher
    result.auth=vpn.auth
    result.client_to_client=vpn.client_to_client=='1'
  end
  return result
end

local function packages()
  local status=assert(io.open('/usr/lib/opkg/status','r'))
  local count, name, version, busybox = 0
  for line in status:lines() do
    if line:match('^Package: ') then
      name=line:sub(10)
      version=nil
    elseif line:match('^Version: ') then
      version=line:sub(10)
      if name=='busybox' then busybox=version end
    elseif line:match('^Status: .* installed$') then
      count=count+1
    end
  end
  status:close()
  return count,busybox
end

local function sources()
  local result={}
  for line in io.lines('/etc/opkg/distfeeds.conf') do
    local name=line:match('^src/gz%s+([%w_-]+)%s+')
    if name then result[#result+1]={name=name,system=true} end
  end
  return {source=result}
end

local function names(package, section)
  local list = {}
  uci.cursor():foreach(package,section,function(s)
    if s.name then list[#list+1]={name=s.name} end
  end)
  return list
end

local reads = {
  ['ovpn-client.get_group_list']=function() return {groups=groups(false)} end,
  ['wg-client.get_group_list']=function() return {groups=groups(true)} end,
  ['ovpn-client.get_config_list']=function(a)
    local clients={}
    uci.cursor():foreach('ovpnclient','client',function(s)
      if tonumber(s.group_id)==a.group_id then clients[#clients+1]={name=s.name} end
    end)
    return {clients=clients}
  end,
  ['wg-client.get_config_list']=function(a)
    local peers={}
    uci.cursor():foreach('wireguard','peers',function(s)
      if tonumber(s.group_id)==a.group_id then peers[#peers+1]={name=s.name} end
    end)
    return {auth_type=0,peers=peers}
  end,
  ['ovpn-server.get_config']=function() return server(false,true) end,
  ['wg-server.get_config']=function() return server(true,true) end,
  ['ovpn-server.get_setting']=function() return server(false,false) end,
  ['wg-server.get_setting']=function() return server(true,false) end,
  ['ovpn-server.get_user_list']=function() return {user_list=names('ovpnserver','user')} end,
  ['wg-server.get_peer_list']=function() return {peers=names('wireguard_server','peers')} end,
  ['plugins.get_config']=sources,
  ['plugins.get_list']=function() return names('gl_plug_ins','plugin') end,
  ['plugins.get_package_info']=function()
    local _,version=packages()
    return {info='Package: busybox\nVersion: '..assert(version)..'\n'}
  end,
  ['plugins.get_repository_status']=function()
    local count=packages()
    assert(count>0)
    -- The offline package view contains only installed packages.
    return {status=0,count_all=count,count_installed=count,count_not_installed=0,
      count_reserve=0,count_updatable=0,time_last_update=0,time_current=os.time()}
  end,
  ['ddns.get_status']=function()
    if uci.cursor():get('gl_ddns','ddns','enabled')=='1' then return -32603 end
    return {status=1}
  end,
  ['zerotier.get_status']=function()
    local enabled=false
    uci.cursor():foreach('zerotier','zerotier',function(s)
      if s.enabled=='1' then enabled=true end
    end)
    if enabled then return -32603 end
    return {}
  end,
  ['network.get_available_address_list']=function()
    local addresses={}
    local c=uci.cursor()
    for _,iface in ipairs({'wan','wwan'}) do
      local ip=c:get('network',iface,'ipaddr')
      if type(ip)=='string' and ip:match('^[%d.]+$') then
        addresses[#addresses+1]=ip
      end
    end
    -- No external address discovery in a network-isolated worker.
    return {domain={},pub_ip={},wan_ip=addresses}
  end,
}
return reads
