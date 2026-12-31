-- Run from the repository root with Lua 5.1 or LuaJIT.
local file = assert(io.open(arg and arg[1] or 'targets/gl-mt3000/rpc-guard.lua'))
local guard = file:read('*a')
file:close()
local dispatch = assert(loadstring('return function(object, method, args)\n' ..
    guard .. '\nreturn "reached" end'))()
for _, pair in ipairs({
    {'network', 'set_advance_config'}, {'wifi', 'set_config'},
    {'wifi', 'set_txpower'}, {'repeater', 'connect'}, {'lan', 'set_config'},
    {'system', 'set_password'}, {'glc', 'get_config'}, {'ddns', 'set_config'},
    {'file', 'read'}, {'samba', 'set_config'}, {'media', 'scan'},
    {'minidlna', 'get_config'}, {'unknown', 'get_status'},
    {'../wifi', 'get_config'}, {'wifi', 'get_config\0'}, {false, {}}
}) do
    assert(dispatch(pair[1], pair[2], {}) == -32601)
end
for _, pair in ipairs({
    {'network', 'get_advance_config'}, {'wifi', 'get_config'},
    {'ddns', 'get_config'}, {'ui', 'check_initialized'}
}) do
    assert(dispatch(pair[1], pair[2], {}) == 'reached')
    assert(dispatch(pair[1], pair[2], {cmd='unexpected'}) == -32602)
end
assert(dispatch('dns', 'set_config', {mode='auto'}) == 'reached')
assert(dispatch('edgerouter', 'set_config', {enable=false}) == 'reached')

-- Boot and worker trials have an nginx shared dictionary registry but no
-- offline panel settings. Preserve the error contract without any lookup.
ngx = {shared = {}}
for _, pair in ipairs({
    {'luci', 'install_luci'}, {'luci', 'uninstall_luci'}, {'local-access', 'set_config'}
}) do
    assert(dispatch(pair[1], pair[2], {}) == -32603)
end
assert(dispatch('network', 'set_advance_config', {nat_enable=1, sip_enable=1}) == -32601)
assert(dispatch('ddns', 'set_config', {enable_ddns=true}) == -32601)
assert(dispatch('plugins', 'get_list', {}) == -32601)
assert(dispatch('led', 'set_config', {led_enable=false}) == -32601)
ngx.shared.live_led = {}
ngx.ctx = {sid='synthetic-session'}
local calls = {}
package.loaded['oui.ubus'] = {call=function(object, method, params)
    assert(object == 'cannotlah' and params.sid == ngx.ctx.sid)
    table.insert(calls, method)
    return {code=0, data={led_enable=true}}
end}
assert(dispatch('led', 'get_config', {path='other'}) == -32602)
assert(dispatch('led', 'set_config', {led_enable=false, path='other'}) == -32602)
assert(dispatch('led', 'set_config', {led_enable=1}) == -32602)
assert(dispatch('led', 'set_config', {}) == -32602)
assert(dispatch('led', 'run', {}) == -32601)
assert(#calls == 0)
assert(dispatch('led', 'get_config', {}).led_enable)
dispatch('led', 'set_config', {led_enable=false})
dispatch('led', 'set_config', {led_enable=true})
assert(table.concat(calls, ',') == 'led_read,led_off,led_on')
ngx.shared = {live_board={}}
local board_getters={
  {71,'firewall','get_rule_list'},
  {72,'firewall','get_acl_rule_list'},
  {73,'firewall','get_port_forward_list'},
  {116,'kmwan','get_sensitivity'},
  {117,'igmp','get_config'},
  {118,'dns','get_host'},
  {119,'repeater','get_config'},
  {120,'lan','get_static_bind_list'},
  {80,'tor','get_config'},
  {81,'adguardhome','get_config'},
  {82,'tailscale','get_config'},
  {95,'parental-control','get_config'},
  {100,'firewall','get_dmz'},
  {101,'firewall','get_wan_access'},
  {103,'black_white_list','get_config'},
  {111,'ipv6','get_ipv6'},
  {113,'dpi','get_content_protection'},
}
local request,observed
ngx.NOTICE=5
ngx.log=function(level,label,...)
  assert(level==5 and select('#',...)==0 and label:match('^board_ok=%d+$'))
  observed=label
end
package.loaded['oui.ubus'] = {call=function(object, method, params)
  assert(object=='cannotlah' and method=='board' and params.sid==ngx.ctx.sid)
  request=params
  return {code=0,data={}}
end}
for _,test in ipairs({
  {'switch-button','set_config',{func='wifi'}},
  {'switch-button','set_config',{func='led',sync=true}},
  {'switch-button','check_sync_status',{func='wifi'}},
  {'switch-button','check_sync_status',{func='led',sync=false}},
  {'fan','set_config',{temperature='71'}},
  {'fan','set_config',{temperature=71,warn_temperature=80}},
  {'fan','set_config',{temperature=70,warn_temperature=81}},
  {'fan','set_config',{warn_temperature=80}},
  {'fan','set_config',{temperature=70,warn_temperature=80,path='extra'}},
  {'repeater','get_config',{network='other'}},
  {'lan','get_static_bind_list',{mac='other'}},
  {'fan','set_config',{temperature=72}},
  {'fan','get_status',{path='/tmp'}},
  {'vpn-client','get_tunnel',{id=1}},
  {'timer','get_wifi',{band='2G'}},
  {'repeater','get_saved_ap_list',{key=true}},
  {'sqm','set_config',{enable=true,upload=42,download=55,qdisc='cake'}},
  {'sqm','set_config',{enable=false,upload=42,download=55,qdisc='cake',interface='br-lan'}},
  {'sqm','set_config',{enable=false,upload='42',download=55,qdisc='cake'}},
  {'sqm','set_config',{enable=false,upload=42,download=54,qdisc='cake'}},
  {'sqm','set_config',{enable=false,upload=42,download=55,qdisc='other'}},
  {'flow_statistics','set_statistics_rule',{enable=true,time='week',type=1}},
  {'flow_statistics','set_statistics_rule',{enable=false,time='week',type='1'}},
  {'flow_statistics','set_statistics_rule',{enable=false,time='week',type=2}},
  {'flow_statistics','set_statistics_rule',{enable=false,time='week',type=1,path='/tmp/test'}},
  {'flow_statistics','set_statistics_rule',{enable=false,time='day',type=1}},
  {'flow_statistics','set_statistics_rule',{enable=true,time='week',type='app'}},
  {'flow_statistics','set_statistics_rule',{enable=false,time='week',type='app',path='other'}},
  {'flow_statistics','set_statistics_rule',{enable=false,time='day',type='app'}},
  {'flow_statistics','set_statistics_rule',{time='week',type='app'}},
  {'repeater','get_channel_prompt',{path='/tmp/other'}},
  {'repeater','set_channel_prompt',{}},
  {'repeater','set_channel_prompt',{chan_prompt_en=true}},
  {'repeater','set_channel_prompt',{chan_prompt_en=0}},
  {'repeater','set_channel_prompt',{popup_prompt_en=false,path='/tmp/other'}},
  {'repeater','set_channel_prompt',{popup_prompt_en=false,auto=false}},
  {'zerotier','get_config',{id=1}},
  {'switch-button','set_config',{func='led',extra=1}},
  {'wg-client','get_config_list',{group_id=0}},
  {'wg-client','get_config_list',{group_id=1.5}},
  {'plugins','get_package_info',{name='busybox',package='../other'}},
  {'plugins','get_package_info',{name='other'}},
  {'plugins','get_list',{page=1,limit=8,status=4,search_condition='../other'}},
  {'plugins','get_list',{page=1,limit=8,status=4,path='test'}},
  {'plugins','get_list',{page=1,limit=9,status=4}},
  {'plugins','get_list',{page=1.5,limit=8,status=4}},
  {'plugins','get_list',{page=129,limit=8,status=4}},
  {'plugins','get_list',{page=0,limit=8,status=4}},
  {'plugins','get_list',{page=1,limit=8,status=2}},
  {'ddns','get_status',{path='other'}}
}) do assert(dispatch(unpack(test))==-32602) end
assert(dispatch('plugins','install_package',{})==-32601)
assert(request==nil)
local function qos()
  return {enable=false,upload='23',download='42',mode='1',high={'game'},middle={},low={}}
end
for k,v in pairs({enable=true,upload=23,download='0',mode='2',high={'game','other'},middle={'game'},low={'other'},path='extra'}) do
  local args=qos()
  args[k]=v
  assert(dispatch('dpi','set_qos',args)==-32602)
end
for _,obj in ipairs({'ovpn-client','wg-client'}) do
  local id=obj=='wg-client' and 4621 or 24621
  assert(dispatch(obj,'add_group',{group_name='Existing'})==-32602)
  assert(dispatch(obj,'add_group',{group_name='Lab',path='test'})==-32602)
  assert(dispatch(obj,'set_group',{group_id=id,group_name='Changed',key='test'})==-32602)
  assert(dispatch(obj,'set_group',{group_id=id+1,group_name='Changed'})==-32602)
  assert(dispatch(obj,'remove_group',{group_id=id+1})==-32602)
  assert(dispatch(obj,'remove_group',{group_id=id,all=true})==-32602)
end
assert(observed==nil)
do
  local args={local_access=true,masq=false}
  assert(dispatch('ovpn-server','preflight_set_setting',args)==-32601 and not request)
  ngx.shared.board_preflight={}
  assert(dispatch('ovpn-server','set_setting',args)==-32602 and not request)
  assert(dispatch('led','preflight_set_config',{led_enable=false})==-32601 and not request)
  dispatch('ovpn-server','preflight_set_setting',args)
  assert(request.code==131 and request.group==0)
  request=nil
  args.extra=true
  dispatch('ovpn-server','preflight_set_setting',args)
  assert(request.code==130 and request.group==0 and request.extra==nil)
  request=nil
  dispatch('firewall','preflight_set_dmz',{enabled=true,priority=true,dest_ip='192.168.8.88'})
  assert(request.code==130 and request.group==0)
  request=nil
  ngx.shared.board_preflight=nil
end
do
  local record={enable=true,app_list={},category_list={'malware'}}
  local function submit()
    request=nil
    return dispatch('dpi','set_content_protection',record)
  end
  assert(submit()==-32602 and not request)
  ngx.shared.malware_trial={}
  submit()
  assert(request.code==136 and request.group==0 and request.category_list==nil)
  for _,key in ipairs({'category_list','app_list'}) do
    table.insert(record[key],'foreign')
    assert(submit()==-32602 and not request)
    table.remove(record[key])
  end
  record.domain_list={}
  assert(submit()==-32602 and not request)
  record.domain_list=nil
  record.category_list={'gambling'}
  assert(submit()==-32602 and not request)
  ngx.shared.malware_trial=nil
end
for _,test in ipairs(board_getters) do
  local code,obj,method=unpack(test)
  request=nil
  assert(dispatch(obj,method,{path='/tmp/test'})==-32602 and request==nil)
  assert(dispatch(obj,method,{sid='other'})==-32602 and request==nil)
  dispatch(obj,method,{})
  assert(request.code==code and request.group==0)
  request=nil
  ngx.shared.live_board=nil
  assert(dispatch(obj,method,{})==-32601 and request==nil)
  ngx.shared.live_board=true
end
for _,test in ipairs({
  {104,'kmwan','set_sensitivity',{sensitivity={level='high',val=1}}},
  {105,'ipv6','set_ipv6',{enable=false,lan_mode='nat6',lan_dns_mode=true}},
  {106,'network','set_advance_config',{nat_enable=0,sip_enable=0}},
  {107,'dpi','set_content_protection',{enable=false,app_list={},category_list={'gambling','adult','malware'}}},
  {108,'ddns','set_config',{enable_ddns=false}},
  {109,'plugins','set_config',{source={}}},
}) do
  local code,obj,method,args=unpack(test)
  dispatch(obj,method,args)
  assert(request.code==code and request.group==0)
  args.file='/tmp/x'
  assert(dispatch(obj,method,args)==-32602)
  args.file=nil
  if code==104 then args.sensitivity.val=0
  elseif code==105 then args.enable=true
  elseif code==106 then args.nat_enable=1
  elseif code==107 then args.category_list={}
  elseif code==108 then args.enable_ddns=true
  else args.source={{name='lab',url='http://packages.invalid'}} end
  assert(dispatch(obj,method,args)==-32602)
end
for _,test in ipairs({
  {96,'firewall','set_dmz',{enabled=false,priority=true,dest_ip='192.168.8.88'}},
  {97,'firewall','set_wan_access',{enable_https=false,enable_ping=false,enable_ssh=false,enable_whitelist=false,whitelist={}}},
  {98,'igmp','set_config',{enable=true,version=2}},
  {99,'black_white_list','set_config',{mode='black',mac={'02:11:22:33:44:56'}}},
}) do
  local code,obj,method,args=unpack(test)
  dispatch(obj,method,args)
  assert(request.code==code and request.group==0)
  args.extra='x'
  assert(dispatch(obj,method,args)==-32602)
  args.extra=nil
  if code==96 then args.dest_ip='192.168.8.1'
  elseif code==97 then args.enable_ssh=true
  elseif code==98 then args.version=1
  else args.mode='white' end
  assert(dispatch(obj,method,args)==-32602)
end
for _,test in ipairs({
  {91,'set_config',{enable=true}},
  {92,'add_group',{name='Test',macs={'02:11:22:33:44:55'},enabled=true,default_rule='drop',schedules_enabled=false,schedules_days='everyday'}},
  {93,'set_group',{id='group1234567',name='Edited',macs={'02:11:22:33:44:55'},enabled=true,default_rule='drop',schedules_enabled=false,schedules_days='everyday'}},
  {94,'remove_group',{id='group1234567'}},
}) do
  local code,method,args=unpack(test)
  dispatch('parental-control',method,args)
  assert(request.code==code and request.group==0)
  args.path='/tmp/other'
  assert(dispatch('parental-control',method,args)==-32602)
  args.path=nil
  if code==91 then args.enable=false
  elseif code==92 then args.default_rule='accept'
  else args.id='group0000000' end
  assert(dispatch('parental-control',method,args)==-32602)
end
for _,method in ipairs({'add_group','set_group'}) do
  local edit=method=='set_group'
  local args={apps={},blacklist={},category={'gambling'},enable=true,enabled=true,macs={'02:11:22:33:44:55'},name=edit and 'Edited' or 'Test',schedules={},schedules_days='everyday',schedules_enabled=false}
  if edit then args.id='group1234567' end
  local function send() return dispatch('parental-control',method,args) end
  assert(send()==-32602)
  ngx.shared.category_trial={}
  send()
  assert(request.code==(edit and 129 or 128) and request.group==0)
  for _,key in ipairs({'apps','schedules','blacklist','category','macs'}) do
    table.insert(args[key],'other')
    assert(send()==-32602)
    table.remove(args[key])
  end
  args.id='group7654321'
  assert(send()==-32602)
  assert(dispatch('parental-control','remove_group',{id='group1234567'})==-32602)
  ngx.shared.category_trial=nil
end
assert(dispatch('parental-control','get_trial_groups',{extra=true})==-32602)
for _,test in ipairs({
  {84,'dns','set_host',{content='127.0.0.1 localhost\n192.0.2.1 lab.invalid\n'}},
  {121,'lan','add_static_bind',{mac='02:11:22:33:44:22',ip='192.168.8.22',name='Existing'}},
  {122,'lan','set_static_bind',{mac='02:11:22:33:44:22',old_mac='02:11:22:33:44:22',ip='192.168.8.23',name='Changed'}},
  {123,'lan','remove_static_bind',{mac='02:11:22:33:44:22',mode=0}},
  {85,'lan','add_static_bind',{mac='02:11:22:33:44:55',ip='192.168.8.45',name='lab'}},
  {86,'lan','set_static_bind',{mac='02:11:22:33:44:55',old_mac='02:11:22:33:44:55',ip='192.168.8.23',name='Changed'}},
  {87,'lan','remove_static_bind',{mac='02:11:22:33:44:55',mode=0}},
  {88,'ovpn-server','set_setting',{local_access=false,masq=false}},
  {89,'wg-server','set_setting',{local_access=false,masq=false,client_to_client=false}},
}) do
  local code,obj,method,args=unpack(test)
  dispatch(obj,method,args)
  assert(request.code==code and request.group==0)
  args.file='/tmp/extra'
  assert(dispatch(obj,method,args)==-32602)
  args.file=nil
  if code==84 then args.content='127.0.0.1 other'
  elseif code<=87 or code>=121 then args.mac='02:11:22:33:44:56'
  else args.local_access=true end
  assert(dispatch(obj,method,args)==-32602)
end
assert(dispatch('dns','get_trial_records',{file='anything'})==-32602)
for _,test in ipairs({
  {74,'tor','set_config',{enable=false,manual=true,countries={'de'}}},
  {75,'adguardhome','set_config',{enabled=false,dns_enabled=true}},
  {76,'tailscale','set_config',{enabled=false,lan_enabled=false,wan_enabled=false,masq=true}},
  {77,'repeater','set_config',{auto=false,smart_reconnect=false}},
  {124,'timer','set_reboot',{enable=true,hour='03',min='15',week={0,1,2,3,4,5,6}}},
  {78,'timer','set_reboot',{enable=false,hour='03',min='15',week={0,1,2,3,4,5,6}}},
  {79,'timer','set_screen',{enable=true,turnon_hour='07',turnon_min='00',turnoff_hour='22',turnoff_min='15',week={0,1,2,3,4,5,6}}},
}) do
  local code,obj,method,args=unpack(test)
  dispatch(obj,method,args)
  assert(request.code==code and request.group==0)
  args.path='/tmp/test'
  assert(dispatch(obj,method,args)==-32602)
  args.path=nil
  if code==78 or code==124 then args.min='16'
  elseif args.enabled~=nil then args.enabled=true
  elseif args.auto~=nil then args.auto=true
  else args.enable=not args.enable end
  assert(dispatch(obj,method,args)==-32602)
end
assert(dispatch('tailscale','set_config',{enabled=false,lan_enabled=true,wan_enabled=true,masq=true})==-32602)
for _,test in ipairs({
  {125,'inactive_ovpn','ovpn-server','set_setting',{local_access=true,masq=false}},
  {126,'inactive_wg','wg-server','set_setting',{local_access=true,masq=false,client_to_client=true}},
  {127,'inactive_tailscale','tailscale','set_config',{enabled=false,lan_enabled=true,wan_enabled=true,masq=true}},
}) do
  local id,profile,obj,op,args=unpack(test)
  for _,choice in ipairs({'inactive_ovpn','inactive_wg','inactive_tailscale'}) do
    request=nil
    ngx.shared[choice]={}
    if choice==profile then
      dispatch(obj,op,args)
      assert(request.code==id and request.group==0)
      request=nil
      args.extra=true
      assert(dispatch(obj,op,args)==-32602 and not request)
      args.extra=nil
      args.masq=not args.masq
      assert(dispatch(obj,op,args)==-32602 and not request)
      args.masq=not args.masq
    else
      assert(dispatch(obj,op,args)==-32602 and not request)
    end
    ngx.shared[choice]=nil
  end
end
assert(dispatch('tor','get_trial_config',{extra=true})==-32602)
for _,test in ipairs({
  {58,'add_rule',{name='Test',src='wan',dest='lan',dest_ip='192.168.8.44',dest_port='8081',proto='tcp',enabled=true,target='REJECT'}},
  {59,'set_rule',{id='lab',name='Changed',src='wan',dest='lan',dest_ip='192.168.8.24',dest_port='8082',proto='tcp',enabled=true,target='REJECT'}},
  {60,'remove_rule',{id='lab'}},
  {61,'add_acl_rule',{name='Temporary',proto='tcp',family='ipv4',dest='wan',dest_ip={'192.0.2.1'},dest_port='80',src='lan',src_ip={'192.168.8.45'},src_port='',enabled=true,target='REJECT'}},
  {62,'add_acl_rule',{name='Beta',proto='tcp',family='ipv4',dest='wan',dest_ip={'192.0.2.1'},dest_port='80',src='lan',src_ip={'192.168.8.11'},src_port='',enabled=true,target='REJECT'}},
  {63,'order_acl_rule',{id_list={'beta','alpha'}}},
  {64,'edit_acl_rule',{name='Edited',proto='tcp',family='ipv4',dest='wan',dest_ip={'192.0.2.1'},dest_port='80',src='lan',src_ip={'192.168.8.45'},src_port='',enabled=true,target='REJECT',id='alpha'}},
  {65,'delete_acl_rule',{id='beta'}},
  {66,'add_port_forward',{name='CLWeb',proto='tcp',dest='lan',src='wan',dest_port='80',src_dport='8000',enabled=false,dest_ip='192.168.8.45'}},
  {67,'add_port_forward',{name='CLForward',proto='tcp',dest='lan',src='wan',dest_port='80',src_dport='8001',enabled=false,dest_ip='192.168.8.45'}},
  {68,'order_port_forward',{id_list={'test','web'}}},
  {69,'set_port_forward',{name='CLNew',proto='tcp',dest='lan',src='wan',dest_port='80',src_dport='8081',enabled=false,dest_ip='192.168.8.45',id='web'}},
  {70,'remove_port_forward',{id='test'}},
}) do
  local code,method,args=unpack(test)
  dispatch('firewall',method,args)
  assert(request.code==code and request.group==0)
  args.extra=1
  assert(dispatch('firewall',method,args)==-32602)
  args.extra=nil
  if args.target then args.target='ACCEPT'
  elseif args.enabled~=nil then args.enabled=true
  elseif args.id then args.id='other'
  else args.id_list[3]='other' end
  assert(dispatch('firewall',method,args)==-32602)
end
assert(dispatch('firewall','set_dmz',{enabled=true})==-32601)
assert(dispatch('firewall','get_trial_acl',{path='/etc'})==-32602)
for _,obj in ipairs({'ovpn-client','wg-client'}) do
  local id=obj=='wg-client' and 4621 or 24621
  local code=obj=='wg-client' and 55 or 52
  dispatch(obj,'add_group',{group_name='Lab'})
  assert(request.code==code and request.group==0)
  dispatch(obj,'set_group',{group_name='Changed',group_id=id})
  assert(request.code==code+1 and request.group==0)
  dispatch(obj,'remove_group',{group_id=id})
  assert(request.code==code+2 and request.group==0)
end
dispatch('dpi','set_qos',qos())
assert(request.code==51)
dispatch('dpi','get_qos',{})
assert(request.code==50)
dispatch('sqm','set_config',{enable=false,upload=42,download=55,qdisc='cake'})
assert(request.code==49)
dispatch('sqm','get_config',{})
assert(request.code==48)
request=nil
assert(type(dispatch('flow_statistics','set_statistics_rule',{enable=false,time='week',type='app'}))=='table')
assert(request.code==47)
request=nil
assert(type(dispatch('flow_statistics','set_statistics_rule',{enable=false,time='week',type=1}))=='table')
assert(request.code==47 and request.group==0 and request.type==nil)
dispatch('flow_statistics','get_statistics_rule',{})
assert(request.code==46)
dispatch('repeater','get_channel_prompt',{})
assert(request.code==42)
dispatch('repeater','set_channel_prompt',{chan_prompt_en=false})
assert(request.code==43)
dispatch('repeater','set_channel_prompt',{popup_prompt_en=false})
assert(request.code==44)
dispatch('repeater','set_channel_prompt',{popup_prompt_en=false,chan_prompt_en=false})
assert(request.code==45)
assert(dispatch('plugins','update_repository',{})==-32601)
assert(dispatch('plugins','uninstall_package',{name='busybox'})==-32601)
dispatch('plugins','get_list',{})
assert(request.code==11 and request.group==0)
dispatch('plugins','get_list',{status=4,page=2,limit=8})
assert(request.code==40 and request.group==2)
dispatch('plugins','get_list',{status=4,page=1,limit=8,search_condition='busybox'})
assert(request.code==41 and request.group==0)
dispatch('plugins','get_package_info',{name='busybox'})
assert(request.code==12 and request.group==0)
dispatch('repeater','get_saved_ap_list',{})
assert(request.code==38 and observed=='board_ok=38')
dispatch('zerotier','get_config',{})
assert(request.code==39 and observed=='board_ok=39')
dispatch('fan','set_config',{temperature=70,warn_temperature=80})
assert(request.code==36 and request.group==0 and request.warn_temperature==nil)
dispatch('fan','set_config',{temperature=71})
assert(request.code==37)
dispatch('fan','set_config',{temperature=70})
assert(request.code==36)
dispatch('switch-button','check_sync_status',{func='led'})
assert(request.code==33)
dispatch('switch-button','set_config',{func='led',sync=false})
assert(request.code==20 and request.group==0)
dispatch('wg-client','get_config_list',{group_id=5})
assert(request.code==1 and request.group==5)
dispatch('plugins','get_package_info',{name='busybox',package='busybox'})
assert(request.code==12 and request.group==0)
request=nil
assert(dispatch('system','set_usb_config',{protocol='usb3.0'})==-32602)
assert(dispatch('led','set_config',{led_enable=true})==-32602)
local schedule={enable=true,turnon_hour='07',turnon_min='00',turnoff_hour='22',turnoff_min='15',week={0,1,2,3,4,5}}
assert(dispatch('timer','set_led',schedule)==-32602)
schedule.week[7]=6
schedule.extra='x'
assert(dispatch('timer','set_led',schedule)==-32602)
assert(request==nil)
schedule.extra=nil
dispatch('timer','set_led',schedule)
assert(request.code==26)
schedule.turnoff_min='16'
dispatch('timer','set_led',schedule)
assert(request.code==27)
dispatch('system','set_usb_config',{protocol='usb2.0'})
assert(request.code==24)
dispatch('led','set_config',{led_enable=false})
assert(request.code==22)
-- No private, alternate, or caller-supplied files in the public language loader.
local savedOpen, savedJson = io.open, package.loaded.cjson
local opened=0
io.open=function(path,mode)
  assert(path:match('^/rom/www/i18n/gl%-sdk4%-ui%-[%w%-]+%.en%.json$') and mode=='r')
  opened=opened+1
  return {read=function() return '{}' end,close=function() end}
end
package.loaded.cjson={decode=function() return {} end}
for _,args in ipairs({{}, {locale='../en'}, {locale='en\0'}, {locale='en',path='other'},
                      {locale='fr'}, {locale={'en'}}}) do
  assert(dispatch('ui','load_locales',args)==-32602)
end
assert(opened==0)
assert(#dispatch('ui','load_locales',{locale='en'}).locales==42 and opened==42)
io.open=function() return nil end
assert(dispatch('ui','load_locales',{locale='en'})==-32603)
io.open,package.loaded.cjson=savedOpen,savedJson

-- Run in both the host and the isolated firmware interpreter.
do
  local collector=assert(io.open(arg and arg[2] or 'targets/gl-mt3000/board-read.lua'))
  local body=collector:read('*a')
  local addr=assert(body:match("(local function direct_address.-)local addresses,interfaces"))
  local direct=assert(loadstring(addr..'return direct_address'))()
  for _,ip in ipairs({'10.0.0.1','127.0.0.1','100.64.0.1','169.254.1.1','172.31.1.1',
      '192.168.8.1','192.0.2.1','198.51.100.1','203.0.113.1','224.0.0.1','999.1.1.1','01.1.1.1','bad'}) do
    assert(#direct({ip},{{ip}})==0)
  end
  local ips={'1.2.3.4'}
  assert(direct(ips,{ips})[1]=='1.2.3.4')
  assert(#direct(ips,{})==0 and #direct(ips,{ips,ips})==0)
  assert(#direct({'1.2.3.4','1.2.3.5'},{ips})==0)
  assert(#direct(ips,{{}})==0 and #direct(ips,{{'1.2.3.5'}})==0)
  local collect=assert(body:match('(local function direct_address.-)bus:close%(%)'))
  local run=assert(loadstring("return function(bus) local require=function() return {connect=function() return bus end} end\n"..
    collect.."return direct_address(addresses,defaults) end"))()
  local route={target='0.0.0.0',mask=0}
  local state={wan={up=true,route={route}},wwan={up=true,['ipv4-address']={{address='1.2.3.4'}}}}
  local bus={call=function(_,name) return state[name:match('%.(%w+)$')] end}
  assert(#run(bus)==0)
  state.wwan.route={route}
  assert(#run(bus)==0)
  state.wan.up=false
  assert(run(bus)[1]=='1.2.3.4')
  route.table=100
  assert(#run(bus)==0)
  local code=assert(body:match("(local function reserved.-)if arg%[1%]=='installed%-only'"))
  collector:close()
  local reserved=assert(loadstring('local packages={{"test","1"}}\n'..code..'return reserved'))()
  assert(reserved("one test two one")==2 and reserved("")==0)
  for _,v in ipairs({"../bad","--option",string.rep("x",129),string.rep(" ",16385)}) do
    assert(not pcall(reserved,v))
  end
end
