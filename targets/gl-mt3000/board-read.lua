-- SSH-side collector. No request input. The worker cannot read the output file.
local c=require('uci').cursor()
local json=require 'cjson'
local packages,package,version,busybox={}
for line in io.lines('/usr/lib/opkg/status') do
  if line:match('^Package: ') then package=line:sub(10); version=nil
  elseif line:match('^Version: ') then version=line:sub(10)
  elseif line:match('^Status: .* installed$') then
    assert(#packages<1024 and #package<=128 and package:match('^[%w.+_-]+$'))
    assert(#version<=128 and version:match('^[%w.+_~:-]+$'))
    packages[#packages+1]={package,version}
    if package=='busybox' then busybox=version end
  end
end
assert(busybox)
if arg[1]=='support' then
  table.sort(packages,function(a,b) return a[1]<b[1] end)
  local function timer(name,fields)
    local raw=assert(c:get_all('gl_timer',name))
    local row={enable=raw.enable=='1',week={}}
    for day in assert(raw.week):gmatch('%S+') do
      assert(day:match('^[0-6]$') and #row.week<7)
      table.insert(row.week,tonumber(day))
    end
    for field in fields:gmatch('%S+') do
      local v=assert(raw[field])
      assert(v:match('^%d%d$') or v=='Low' or v=='Max' or v=='Medium' or v=='High')
      row[field]=v
    end
    return row
  end
  local hours='turnon_hour turnon_min turnoff_hour turnoff_min'
  local power='switch_hour switch_min switch_power restore_hour restore_min restore_power'
  local wifi={wifi={}}
  for _,band in ipairs({'2G','5G'}) do
    local func=c:get('gl_timer','global',band..'_func')
    assert(func=='turn_onoff' or func=='power_switch')
    wifi['wifi_func_'..band]=func
    for _,kind in ipairs({'wifi','guestwifi','txpowerwifi'}) do
      local tx=kind=='txpowerwifi'
      local row=timer(band:lower()..kind,tx and power or hours)
      row.band, row.guest, row.func=band,kind=='guestwifi',tx and 'power_switch' or 'turn_onoff'
      table.insert(wifi.wifi,row)
    end
  end
  local empty=c:get('route_policy','global','enabled')=='0'
  c:foreach('route_policy',nil,function(s)
    local kind=s['.type']
    if kind~='policy' and kind~='default' and kind~='rule_process' then empty=false end
  end)
  local count=0
  c:foreach('repeater','network',function() count=count+1 end)
  local z=c:get_all('zerotier','gl')
  local disabled=z and z['.type']=='zerotier' and z.enabled=='0' and z.nat=='0'
      and z.wan_nat=='0' and not z.id and not z.network
  -- Only factory-visible fields. Never copy a DHCP section or saved AP.
  local binds={}
  local function mac(v)
    return type(v)=='string' and v:match('^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$')
  end
  c:foreach('dhcp','host',function(s)
    if not binds then return end
    if #binds>=128 or not mac(s.mac) or type(s.ip)~='string'
        or not s.ip:match('^%d%d?%d?%.%d%d?%d?%.%d%d?%d?%.%d%d?%d?$') then
      binds=nil
      return
    end
    local row={ip=s.ip,mac=s.mac}
    for _,k in ipairs({'tag','name'}) do
      if s[k] then
        if type(s[k])~='string' or #s[k]>63 or not s[k]:match('^[%w._-]+$') then binds=nil; return end
        row[k]=s[k]
      end
    end
    table.insert(binds,row)
  end)
  local dfs=assert(io.open('/proc/gl-hw-info/dfs','r'))
  local capability=dfs:read(8)
  dfs:close()
  local radio=mac(c:get('repeater','@main[0]','macaddr'))
  if not capability or not capability:match('^True%s*$') then radio=nil end
  local blob=json.encode({binds=binds,radio=radio,packages=packages,saved=count,disabled=disabled,wifi=wifi,reboot=timer('reboot','hour min'),screen=timer('screen',hours),empty=empty})
  assert(#blob<=65536)
  io.write(blob)
  return
end
local result={}
local function put(key,value)
  assert(result[key]==nil and type(value)=='table')
  result[key]=value
end
local function label(value)
  assert(type(value)=='string' and #value<=128 and not value:find('%c'))
  return value
end
local function names(package,kind)
  local items={}
  c:foreach(package,kind,function(s)
    if s.name then items[#items+1]={name=label(s.name)} end
  end)
  return items
end
-- Closed projections for the unconfigured provider and server profiles.
-- Never copy a credential, certificate, or arbitrary path from UCI.
local function provider(s,wg,id)
  local row={group_id=id,group_name=label(s.group_name)}
  local kind,auth,proc=tonumber(s.group_type),tonumber(s.auth_type),tonumber(s.procedure)
  if (kind~=1 and kind~=3) or (auth~=1 and auth~=2) or (proc~=0 and proc~=1)
      or s.show~='0' or s.username or s.password or s.askpass or s.token or s.work_mode then
    return row
  end
  row.group_type,row.auth_type,row.procedure,row.show=kind,auth,proc,false
  row.username=''
  if auth==1 then row.password='' end
  if not wg then row.askpass,row.askpass_exist,row.work_mode='',false,'modern' end
  return row
end

local function server_details(config,s,wg)
  if s.ipv6_enable~='0' then return end
  local address=wg and s.address_v6 or s.subnetv6
  if not address or #address>48 or not address:match('^[%x:]+/%d%d?%d?$') then return end
  if wg then
    if s.private_key or s.public_key or s.obfuscation then return end
    config.address_v6,config.obfuscation=address,0
    config.private_key,config.public_key='',''
    return
  end
  if s.ca or s.dh or s.hmac or s.lzo or s.comp~='adaptive' or s.dev_type~='tun'
      or s.proto~='udp' or s.verb~='3' or s.access_scope~='1' or s.client_auth~='1' then return end
  for _,key in ipairs({'start','end','mask','subnetv4','tap_address','tap_mask'}) do
    if not s[key] or not s[key]:match('^%d%d?%d?%.%d%d?%d?%.%d%d?%d?%.%d%d?%d?$') then return end
  end
  -- The factory response includes the public DH parameters. Only use
  -- the read-only ROM object, never the writable certificate directory.
  local f=io.open('/rom/etc/openvpn/cert/dh1024.pem','r')
  if not f then return end
  local public=f:read(246)
  f:close()
  if not public or #public~=245 or not public:match('^%-%-%-%-%-BEGIN DH PARAMETERS%-%-%-%-%-\n[%w+/=\n]+%-%-%-%-%-END DH PARAMETERS%-%-%-%-%-\n$') then return end
  config.dh,config.subnetv6=public,address
  config.hmac,config.lzo,config.verb=false,false,'3'
  config.mode,config.proto,config.access_scope,config.client_auth='tun','udp',1,1
  for _,key in ipairs({'start','end','mask','subnetv4','tap_address','tap_mask'}) do config[key]=s[key] end
end

for _,vpn in ipairs({'ovpn','wg'}) do
  local wg=vpn=='wg'
  local client=wg and 'wireguard' or 'ovpnclient'
  local server=wg and 'wireguard_server' or 'ovpnserver'
  local groups,configs={},{}
  c:foreach(client,'groups',function(s)
    local id=tonumber(s.group_id or s['.name']:match('^group_(%d+)$'))
    if id and s.group_name then
      groups[#groups+1]=provider(s,wg,id)
    end
  end)
  c:foreach(client,wg and 'peers' or 'client',function(s)
    local id=tonumber(s.group_id)
    if id and s.name then
      configs[tostring(id)]=configs[tostring(id)] or {}
      local list=configs[tostring(id)]
      list[#list+1]={name=label(s.name)}
    end
  end)
  for _,row in ipairs(groups) do
    if row.group_type then
      row[wg and 'peer_count' or 'client_count']=#(configs[tostring(row.group_id)] or {})
    end
  end
  put(vpn..'-client.get_group_list',{groups=groups})
  put(vpn..'-client.get_config_list',configs)
  local main=wg and 'main_server' or 'global'
  local section=wg and main or 'vpn'
  local access=c:get(server,main,'access')=='ACCEPT'
  local settings={local_access=access,masq=c:get(server,main,'masq')=='1'}
  local config={local_access=access,port=assert(tonumber(c:get(server,section,'port')))}
  if wg then
    settings.client_to_client=c:get(server,main,'client_to_client')=='1'
    config.address_v4=label(c:get(server,main,'address_v4'))
    assert(config.address_v4:match('^[%d%.]+/%d+$'))
    config.initialization=c:get(server,main,'private_key')~=nil
    put('wg-server.get_peer_list',{peers=names(server,'peers')})
  else
    config.initialization=c:get(server,section,'ca')~=nil
    config.cipher=label(c:get(server,section,'cipher'))
    config.auth=label(c:get(server,section,'auth'))
    config.client_to_client=c:get(server,section,'client_to_client')=='1'
    put('ovpn-server.get_user_list',{user_list=names(server,'user')})
  end
  server_details(config,assert(c:get_all(server,section)),wg)
  put(vpn..'-server.get_setting',settings)
  put(vpn..'-server.get_config',config)
end
local feeds,official={},{}
for line in io.lines('/rom/etc/opkg/distfeeds.conf') do
  local url=line:match('^src/gz%s+[%w_-]+%s+(https://[%w./_-]+)$')
  if url and #url<=256 and (url:match('^https://fw%.gl%-inet%.com/releases/')
      or url:match('^https://downloads%.openwrt%.org/releases/')) then official[line]=url end
end
for line in io.lines('/etc/opkg/distfeeds.conf') do
  local name=line:match('^src/gz%s+([%w_-]+)%s+')
  if name then feeds[#feeds+1]={name=label(name),system=true,url=official[line]} end
end
put('plugins.get_config',{source=feeds})
put('plugins.get_list',names('gl_plug_ins','plugin'))
local installed=#packages
-- The native BusyBox info view omits the internal Auto-Installed flag.
-- Never serve overlay data. An update falls back to name and version.
local function busybox_info(path)
  local file=io.open(path,'r')
  if not file then return end
  local lines
  for line in file:lines() do
    if line=='Package: busybox' then
      if lines then file:close(); return end
      lines={}
    end
    if lines then
      if line=='' then break end
      if #line>512 or #lines>=16 or line:find('%c') then file:close(); return end
      lines[#lines+1]=line
    end
  end
  file:close()
  if not lines or lines[2]~='Version: '..busybox then return end
  return table.concat(lines,'\n')..'\n\n'
end
local info='Package: busybox\nVersion: '..busybox..'\n'
local rom=busybox_info('/rom/usr/lib/opkg/status')
if rom and rom==busybox_info('/usr/lib/opkg/status') then
  info=rom:gsub('\nAuto%-Installed: yes\n','\n')
end
put('plugins.get_package_info',{info=info})
-- Report only installed and reserved packages when no remote indexes exist.
-- The backup list is whitespace separated and may have no final newline.
local function reserved(body)
  assert(body and #body<=16384)
  local seen,n={},0
  for _,pkg in ipairs(packages) do seen[pkg[1]]=true end
  for name in body:gmatch('%S+') do
    assert(#name<=128 and name:match('^[%w][%w.+_-]*$'))
    if not seen[name] then
      assert(n<1024)
      n=n+1
      seen[name]=true
    end
  end
  return n
end
if arg[1]=='installed-only' then
  local list=io.open('/etc/backup/installed_packages.txt','r')
  local reserve=0
  if list then
    reserve=reserved(list:read(16385) or '')
    list:close()
  end
  put('plugins.get_repository_status',{status=0,count_all=installed+reserve,count_installed=installed,
    count_not_installed=0,count_reserve=reserve,count_updatable=0,time_last_update=0,time_current=os.time()})
end
if c:get('gl_ddns','ddns','enabled')~='1' and c:get('gl_ddns','ddns','enable')~='1' then
  put('ddns.get_status',{status=1})
end
local active=false
c:foreach('zerotier','zerotier',function(s) active=active or s.enabled=='1' end)
if not active then put('zerotier.get_status',{}) end
-- Use only one unambiguous directly assigned IPv4 address on a default route.
-- Behind NAT the public address cannot be inferred from a private lease.
local function direct_address(addresses,defaults)
  if #addresses~=1 or #defaults~=1 or defaults[1][1]~=addresses[1] then return {} end
  local ip=addresses[1]
  local a,b,c,d=ip:match('^(%d+)%.(%d+)%.(%d+)%.(%d+)$')
  if not a then return {} end
  for _,n in ipairs({a,b,c,d}) do
    if #n>3 or tonumber(n)>255 or tostring(tonumber(n))~=n then return {} end
  end
  a,b,c=tonumber(a),tonumber(b),tonumber(c)
  if a==0 or a==10 or a==127 or a>=224 or (a==100 and b>=64 and b<=127)
    or (a==169 and b==254) or (a==172 and b>=16 and b<=31)
    or (a==192 and (b==168 or (b==0 and (c==0 or c==2)) or (b==88 and c==99)))
    or (a==198 and (b==18 or b==19 or (b==51 and c==100)))
    or (a==203 and b==0 and c==113) then return {} end
  return {ip}
end
local addresses,interfaces,defaults={},{},{}
local bus=assert(require('ubus').connect())
for _,name in ipairs({'wan','wan6','wwan','wwan6'}) do
  local state=bus:call('network.interface.'..name,'status',{})
  local ips={}
  if state and state.up then
    for _,route in ipairs(state.route or {}) do
      if route.target=='0.0.0.0' and route.mask==0 and not route.table then
        -- Retain the address list of this route owner, populated below.
        defaults[#defaults+1]=ips
      end
    end
    for _,entry in ipairs(state['ipv4-address'] or {}) do
      local ip=entry.address
      if ip and ip:match('^%d+%.%d+%.%d+%.%d+$') then addresses[#addresses+1]=ip; ips[#ips+1]=ip end
    end
  end
  if name~='wan' or #ips>0 then interfaces[#interfaces+1]={interface=name,ip=ips} end
end
bus:close()
if result['ddns.get_status'] and #addresses>0 then
  result['ddns.get_status']={status=2,ips=interfaces}
end
local device=assert(io.open('/proc/gl-hw-info/device_ddns','r'))
local id=device:read(32)
device:close()
local domains={}
if id and id:match('^%w%w%w%w%w%w%w%s*$') then domains[1]=id:match('^%w+')..'.glddns.com' end
put('network.get_available_address_list',{domain=domains,pub_ip=direct_address(addresses,defaults),wan_ip=addresses})
local output=json.encode(result)
assert(#output<=65536)
io.write(output)
