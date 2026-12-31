-- Private panel preferences. Never execute a factory setter. State is scoped
-- to an authenticated session and cannot be consumed by a privileged service.
local schema=require 'shadow-schema'
local reads=require 'shadow-reads'
local edit=require 'shadow-edit'
local json=require 'cjson'
local store=ngx.shared.panel_shadow
local getters={}
local writes={}
local function setting(obj,read,methods)
  local key=obj..'.'..read
  getters[key]=true
  for method in methods:gmatch('%S+') do
    local op=obj..'.'..method
    assert(schema.writes[op])
    writes[op]=key
  end
end
for _,obj in ipairs({'led','fan','switch-button','igmp','sqm','repeater','parental-control',
  'adguardhome','black_white_list','tor','tailscale','plugins','ddns'}) do
  setting(obj,'get_config','set_config')
end
setting('repeater','get_channel_prompt','set_channel_prompt')
setting('system','get_usb_config','set_usb_config')
setting('network','get_advance_config','set_advance_config')
setting('flow_statistics','get_statistics_rule','set_statistics_rule')
setting('dns','get_host','set_host')
setting('ipv6','get_ipv6','set_ipv6')
setting('kmwan','get_sensitivity','set_sensitivity')
setting('dpi','get_qos','set_qos')
setting('dpi','get_content_protection','set_content_protection')
for _,kind in ipairs({'led','screen','reboot'}) do setting('timer','get_'..kind,'set_'..kind) end
for _,vpn in ipairs({'ovpn','wg'}) do
  setting(vpn..'-server','get_setting','set_setting')
  setting(vpn..'-client','get_group_list','add_group set_group remove_group')
end
setting('lan','get_static_bind_list','add_static_bind set_static_bind remove_static_bind')
setting('parental-control','get_config','add_group set_group remove_group')
setting('firewall','get_wan_access','set_wan_access')
setting('firewall','get_dmz','set_dmz')
setting('firewall','get_rule_list','add_rule set_rule remove_rule')
setting('firewall','get_acl_rule_list','order_acl_rule edit_acl_rule delete_acl_rule add_acl_rule')
setting('firewall','get_port_forward_list','order_port_forward set_port_forward remove_port_forward add_port_forward')
for key in pairs(schema.writes) do assert(writes[key]) end
-- Additional parameterless reads in the offline comparison. Never take
-- a factory method or argument from an unchecked request.
for pair in ([[
  clients.get_status clients.get_list dns.get_info dpi.get_apps dpi.get_dpi_config
  dpi.get_dpi_stats fan.get_status firewall.get_acl_zone_list firewall.get_zone_list
  flow_statistics.get_flow_statistics flow_statistics.get_app_flow_statistics
  flow_statistics.get_top_app_flow_statistics kmwan.get_config kmwan.get_status
  lan.get_wan_info logread.get_nginx_log mptun.get_config netmode.get_mode
  network.get_arp_list network.get_ipv6_neigh_list parental-control.get_app_list
  repeater.get_saved_ap_list switch-button.get_funcs system.get_usb_info
  tailscale.get_exit_node_list tailscale.get_status tethering.get_config
  tor.get_status upgrade.get_cellular_upgrade_status vpn-client.get_tunnel
  vpn-client.get_vpn_using_status wifi.get_environment_config zerotier.get_config
]]):gmatch('%S+') do getters[pair]=true end

local params={
  ['plugins.get_package_info']=schema.package,
  ['ovpn-client.get_config_list']=schema.group,
  ['wg-client.get_config_list']=schema.group,
}

local function initial(key,args)
  if reads[key] then return reads[key](args) end
  -- Only the fixed parameterless getter from the registry can be loaded.
  assert(getters[key])
  local obj,method=key:match('^([%w_%-]+)%.(get_[%w_]+)$')
  if obj=='ddns' then
    return {enable_ddns=require('uci').cursor():get('gl_ddns','ddns','enabled')=='1',device_id=''}
  end
  local module=dofile('/usr/lib/oui-httpd/rpc/'..obj)
  return module[method]({})
end

local function apply(obj,method,op,args,sid)
  local write=writes[op]
  local key=write or op
  local slot=sid..':'..key
  local raw=store:get(slot)
  if not write then
    if raw then return json.decode(raw) end
    -- Keep the existing gate and broker on the original read path.
    if op=='ddns.get_config' or op=='network.get_advance_config' then return nil end
    local result=initial(key,args)
    if result==nil and obj=='flow_statistics' then return {} end
    return result
  end
  local state=raw and json.decode(raw) or initial(key,{})
  if type(state)~='table' then return -32603 end
  local ok,reply=pcall(edit,obj,method,args,state)
  if not ok then return -32602 end
  local encoded=json.encode(state)
  if #encoded>32768 then return -32602 end
  -- No yielding calls in the critical section. Reject a stale read after
  -- initialization, and never evict another setting to make space.
  local lock='lock:'..slot
  if not store:safe_add(lock,true,2) then return -32603 end
  local saved=store:get(slot)==raw and store:safe_set(slot,encoded,1800)
  store:delete(lock)
  if not saved then return -32603 end
  return reply or {}
end

return function(obj,method,args)
  if type(obj)~='string' or type(method)~='string' or
     not obj:match('^[%w_-]+$') or not method:match('^[%w_]+$') then return nil end
  local op=obj..'.'..method
  if not (reads[op] or getters[op] or writes[op]) then return nil end
  local sid=ngx.ctx.sid
  if type(sid)~='string' or #sid<16 or #sid>128 or not sid:match('^[%w_-]+$') then return nil end
  local session=require('oui.ubus').call('gl-session','session',{sid=sid})
  if not session or session.aclgroup~='root' then return -32000 end
  if not (schema.writes[op] or params[op] or schema.empty)(args) then return -32602 end
  -- Factory reads can yield through the local session/status socket.
  -- Lua 5.1 cannot yield across pcall.
  return apply(obj,method,op,args,sid)
end
