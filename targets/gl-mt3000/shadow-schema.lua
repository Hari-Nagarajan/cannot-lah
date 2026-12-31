-- Closed schemas for the panel's volatile settings. No command or path fields.
local function integer(lo, hi)
  return function(v) return type(v)=='number' and v>=lo and v<=hi and v%1==0 end
end
local function enum(...)
  local values = {}
  for _,v in ipairs({...}) do values[v]=true end
  return function(v) return values[v]==true end
end
local function text(pattern, limit)
  return function(v) return type(v)=='string' and #v<=limit and v:match(pattern)~=nil end
end
local function record(fields)
  return function(v)
    if type(v)~='table' then return false end
    for k in pairs(v) do if not fields[k] then return false end end
    for k,check in pairs(fields) do if not check(v[k]) then return false end end
    return true
  end
end
local function list(check, limit)
  return function(v)
    if type(v)~='table' or #v>limit then return false end
    local n = 0
    for k,item in pairs(v) do
      if not integer(1,#v)(k) or not check(item) then return false end
      n=n+1
    end
    return n==#v
  end
end
local function ipv4(v)
  if not text('^%d+%.%d+%.%d+%.%d+$',15)(v) then return false end
  for octet in v:gmatch('%d+') do
    if #octet>3 or tonumber(octet)>255 or tostring(tonumber(octet))~=octet then return false end
  end
  return true
end
local function hosts(v)
  if type(v)~='string' or #v>4096 or v:find('[^%w%.%-%s]') then return false end
  for line in v:gmatch('[^\n]+') do
    local ip,host = line:match('^(%S+)[ \t]+([%w%.%-]+)$')
    if not ipv4(ip) or #host>253 then return false end
  end
  return true
end
local function port(v) return text('^%d+$',5)(v) and integer(1,65535)(tonumber(v)) end
local function boolean(v) return type(v)=='boolean' end
local function empty(v) return type(v)=='table' and next(v)==nil end
local name = text('^[%w_%-]+$',48)
local mac = text('^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$',17)
local flag = enum(0,1)
local count = text('^%d+$',8)
local function clock(limit)
  return function(v) return text('^%d%d$',2)(v) and tonumber(v)<limit end
end
local hour,minute,week = clock(24),clock(60),list(integer(0,6),7)
local timer = record{enable=boolean,turnoff_hour=hour,turnoff_min=minute,
  turnon_hour=hour,turnon_min=minute,week=week}
local function identified(fields)
  local copy={id=name}
  for k,v in pairs(fields) do copy[k]=v end
  return record(copy)
end
local zones=enum('wan','lan')
local protocol=enum('tcp','udp')
local rule={name=name,src=zones,dest=zones,dest_ip=ipv4,dest_port=port,proto=protocol,
  enabled=boolean,target=enum('REJECT','DROP')}
local acl={name=name,proto=protocol,family=enum('ipv4'),dest=zones,dest_ip=list(ipv4,16),
  dest_port=port,src=zones,src_ip=list(ipv4,16),src_port=enum(''),enabled=boolean,target=rule.target}
local forward={name=name,proto=protocol,dest=zones,src=zones,dest_port=port,
  src_dport=port,enabled=boolean,dest_ip=ipv4}
local group={name=name,macs=list(mac,32),schedules_enabled=enum(false),
  schedules_days=enum('everyday'),schedules=empty,apps=empty,blacklist=empty,
  category=list(name,16),enable=boolean,enabled=boolean}
local order=record{id_list=list(name,128)}
local remove=record{id=name}
local id=integer(1,2147483647)
local schemas={
  ['led.set_config']=record{led_enable=boolean},
  ['fan.set_config']=record{temperature=integer(30,90),warn_temperature=integer(30,95)},
  ['switch-button.set_config']=record{func=enum('led','none')},
  ['igmp.set_config']=record{enable=boolean,version=enum(2,3)},
  ['sqm.set_config']=record{enable=boolean,upload=integer(0,1000000),download=integer(0,1000000),qdisc=enum('cake','fq_codel')},
  ['repeater.set_channel_prompt']=record{chan_prompt_en=boolean,popup_prompt_en=boolean},
  ['repeater.set_config']=record{auto=boolean,smart_reconnect=boolean},
  ['system.set_usb_config']=record{protocol=enum('usb2.0','usb3.0')},
  ['network.set_advance_config']=record{nat_enable=flag,sip_enable=flag},
  ['flow_statistics.set_statistics_rule']=record{enable=boolean,time=enum('day','week','month'),type=enum(1)},
  ['parental-control.set_config']=record{enable=boolean},
  ['adguardhome.set_config']=record{enabled=boolean,dns_enabled=boolean},
  ['firewall.set_wan_access']=record{enable_https=boolean,enable_ping=boolean,enable_ssh=boolean,
    enable_whitelist=boolean,whitelist=list(ipv4,16)},
  ['dns.set_host']=record{content=hosts},
  ['ipv6.set_ipv6']=record{enable=boolean,lan_mode=enum('nat6','relay'),lan_dns_mode=boolean},
  ['ovpn-server.set_setting']=record{local_access=boolean,masq=boolean},
  ['wg-server.set_setting']=record{local_access=boolean,masq=boolean,client_to_client=boolean},
  ['kmwan.set_sensitivity']=record{sensitivity=record{level=enum('low','medium','high'),val=integer(1,100)}},
  ['black_white_list.set_config']=record{mode=enum('white','black'),mac=list(mac,64)},
  ['dpi.set_qos']=record{enable=boolean,upload=count,download=count,mode=enum('1'),
    high=list(name,32),low=list(name,32),middle=list(name,32)},
  ['dpi.set_content_protection']=record{enable=boolean,app_list=list(name,32),category_list=list(name,32)},
  ['timer.set_led']=timer, ['timer.set_screen']=timer,
  ['timer.set_reboot']=record{enable=boolean,hour=hour,min=minute,week=week},
  ['tor.set_config']=record{enable=boolean,manual=boolean,countries=list(text('^%l%l$',2),16)},
  ['tailscale.set_config']=record{enabled=boolean,wan_enabled=boolean,lan_enabled=boolean,masq=boolean},
  ['lan.set_static_bind']=record{mac=mac,ip=ipv4,name=name,old_mac=mac},
  ['lan.remove_static_bind']=record{mode=enum(0),mac=mac},
  ['lan.add_static_bind']=record{mac=mac,ip=ipv4,name=name},
  ['plugins.set_config']=record{source=list(record{name=name,system=enum(false),
    url=text('^https?://[%w%.%-]+/[%w%._/%-]+$',200)},8)},
  ['ddns.set_config']=record{enable_ddns=boolean},
  ['firewall.set_rule']=identified(rule), ['firewall.remove_rule']=remove,
  ['firewall.add_rule']=record(rule), ['firewall.order_acl_rule']=order,
  ['firewall.edit_acl_rule']=identified(acl), ['firewall.delete_acl_rule']=remove,
  ['firewall.add_acl_rule']=record(acl), ['firewall.order_port_forward']=order,
  ['firewall.set_port_forward']=identified(forward), ['firewall.remove_port_forward']=remove,
  ['firewall.add_port_forward']=record(forward),
  ['firewall.set_dmz']=record{enabled=boolean,priority=boolean,dest_ip=ipv4},
  ['parental-control.set_group']=identified(group), ['parental-control.remove_group']=remove,
  ['parental-control.add_group']=record(group),
}
for _,obj in ipairs({'ovpn-client','wg-client'}) do
  schemas[obj..'.set_group']=record{group_id=id,group_name=name}
  schemas[obj..'.remove_group']=record{group_id=id}
  schemas[obj..'.add_group']=record{group_name=name}
end
return {writes=schemas,empty=empty,group=record{group_id=id},
  package=record{name=enum('busybox'),package=enum('busybox')}}
