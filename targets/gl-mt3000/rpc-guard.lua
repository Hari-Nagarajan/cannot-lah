-- Inserted first in oui.rpc.call, before any factory Lua or native lookup.
-- Reads take no parameters. Only the listed adapters may consume arguments.
do
  -- The hardware and VM clients expect the same explicit refusal.
  if (object == 'luci' and (method == 'install_luci' or method == 'uninstall_luci')) or
     (object == 'local-access' and method == 'set_config') then return -32603 end
  if object=='ui' and method=='load_locales' and ngx and ngx.shared.live_board then
    local languages={en=true,de=true,es=true,it=true,ja=true,['zh-cn']=true,['zh-tw']=true}
    if type(args)~='table' or next(args)~='locale' or next(args,'locale') or
       type(args.locale)~='string' or not languages[args.locale] then return -32602 end
    -- Fixed public assets on the read-only factory image, never the overlay.
    local locales={}
    local json=require 'cjson'
    for component in ([[
      acl-view adguardhome admin-password advanced astrowarp bridge btnsettings clients
      cloud core dnsview dynamicdns edgerouter firewallview flowstatistics home igmp
      internet internet2 ipv6 lanip login logview multiwan nasview netadvanced netnat
      netport overview parental-control plugins process reset tailscaleview timedtask
      timezone torview upgrade vpndashboard welcome wireless zerotierview
    ]]):gmatch('%S+') do
      local f=io.open('/rom/www/i18n/gl-sdk4-ui-'..component..'.'..args.locale..'.json','r')
      if not f then return -32603 end
      local content=f:read(262145)
      f:close()
      if not content or #content>262144 then return -32603 end
      local ok,messages=pcall(json.decode,content)
      if not ok or type(messages)~='table' then return -32603 end
      locales[#locales+1]=messages
    end
    return {locales=locales}
  end
  if ngx and ngx.shared.live_board and type(object)=='string' and type(method)=='string' then
    local operations={
      ['ovpn-client.get_config_list']=0, ['wg-client.get_config_list']=1,
      ['ovpn-client.get_group_list']=2, ['wg-client.get_group_list']=3,
      ['ovpn-server.get_config']=4, ['wg-server.get_config']=5,
      ['ovpn-server.get_setting']=6, ['wg-server.get_setting']=7,
      ['ovpn-server.get_user_list']=8, ['wg-server.get_peer_list']=9,
      ['plugins.get_config']=10, ['plugins.get_list']=11, ['plugins.get_package_info']=12,
      ['plugins.get_repository_status']=13, ['ddns.get_status']=14, ['zerotier.get_status']=15,
      ['network.get_available_address_list']=16, ['switch-button.get_config']=17,
      ['switch-button.get_funcs']=18, ['switch-button.set_config']=19, ['led.get_config']=21,
      ['led.set_config']=22, ['system.get_usb_config']=23, ['system.set_usb_config']=24,
      ['timer.get_led']=25, ['timer.set_led']=26,
      ['timer.get_wifi']=28, ['timer.get_reboot']=29, ['timer.get_screen']=30,
      ['vpn-client.get_tunnel']=31, ['switch-button.check_sync_status']=32,
      ['fan.get_config']=34, ['fan.get_status']=35, ['fan.set_config']=36,
      ['repeater.get_saved_ap_list']=38, ['zerotier.get_config']=39,
      ['repeater.get_channel_prompt']=42, ['repeater.set_channel_prompt']=43,
      ['flow_statistics.get_statistics_rule']=46, ['flow_statistics.set_statistics_rule']=47,
      ['sqm.get_config']=48, ['sqm.set_config']=49,
      ['dpi.get_qos']=50, ['dpi.set_qos']=51,
      ['ovpn-client.add_group']=52, ['ovpn-client.set_group']=53, ['ovpn-client.remove_group']=54,
      ['wg-client.add_group']=55, ['wg-client.set_group']=56, ['wg-client.remove_group']=57,
      ['kmwan.set_sensitivity']=104, ['ipv6.set_ipv6']=105, ['network.set_advance_config']=106,
      ['dpi.set_content_protection']=107, ['ddns.set_config']=108, ['plugins.set_config']=109,
      ['kmwan.get_trial_sensitivity']=110, ['ipv6.get_trial_config']=111,
      ['network.get_trial_advance']=112, ['dpi.get_trial_protection']=113,
      ['ddns.get_trial_config']=114, ['plugins.get_trial_feeds']=115,
      ['firewall.set_dmz']=96, ['firewall.set_wan_access']=97,
      ['igmp.set_config']=98, ['black_white_list.set_config']=99,
      ['firewall.get_trial_dmz']=100, ['firewall.get_trial_wan']=101,
      ['igmp.get_trial_config']=102, ['black_white_list.get_trial_config']=103,
      ['parental-control.set_config']=91, ['parental-control.add_group']=92,
      ['parental-control.set_group']=93, ['parental-control.remove_group']=94,
      ['parental-control.get_trial_groups']=95,
      ['dns.set_host']=84, ['lan.add_static_bind']=85, ['lan.set_static_bind']=86,
      ['lan.remove_static_bind']=87, ['ovpn-server.set_setting']=88, ['wg-server.set_setting']=89,
      ['dns.get_trial_records']=90,
      ['tor.set_config']=74, ['adguardhome.set_config']=75, ['tailscale.set_config']=76,
      ['repeater.set_config']=77, ['timer.set_reboot']=78, ['timer.set_screen']=79,
      ['tor.get_config']=80,
      ['adguardhome.get_config']=81,
      ['tailscale.get_config']=82,
      ['parental-control.get_config']=95,
      ['firewall.get_dmz']=100,
      ['firewall.get_wan_access']=101,
      ['black_white_list.get_config']=103,
      ['ipv6.get_ipv6']=111,
      ['dpi.get_content_protection']=113,
      ['tor.get_trial_config']=80, ['adguardhome.get_trial_config']=81,
      ['tailscale.get_trial_config']=82, ['repeater.get_trial_config']=83,
      ['firewall.get_rule_list']=71,
      ['firewall.get_acl_rule_list']=72,
      ['firewall.get_port_forward_list']=73,
      ['kmwan.get_sensitivity']=116,
      ['igmp.get_config']=117,
      ['dns.get_host']=118, ['repeater.get_config']=119, ['lan.get_static_bind_list']=120,
      ['firewall.get_trial_rejects']=71,
      ['firewall.get_trial_acl']=72,
      ['firewall.get_trial_redirects']=73,
      ['firewall.add_rule']=58,
      ['firewall.set_rule']=59,
      ['firewall.remove_rule']=60,
      ['firewall.add_acl_rule']=61,
      ['firewall.order_acl_rule']=63,
      ['firewall.edit_acl_rule']=64,
      ['firewall.delete_acl_rule']=65,
      ['firewall.add_port_forward']=66,
      ['firewall.order_port_forward']=68,
      ['firewall.set_port_forward']=69,
      ['firewall.remove_port_forward']=70
    }
    local probe=method:sub(1,10)=='preflight_'
    if probe then
      if not ngx.shared.board_preflight then return -32601 end
      method=method:sub(11)
    end
    local code=operations[object..'.'..method]
    if probe and not ({[66]=1,[69]=1,[76]=1,[88]=1,[89]=1,[92]=1,[93]=1,[96]=1,[97]=1,[99]=1,
        [105]=1,[106]=1,[107]=1,[108]=1,[109]=1})[code] then return -32601 end
    if code and not object:find('.',1,true) and not method:find('.',1,true) then
      local group=0
      if args==nil then args={} end
      if type(args)~='table' then return -32602 end
      local function validate()
      if code<2 then
        group=args.group_id
        if next(args)~='group_id' or next(args,'group_id') or type(group)~='number'
          or group<1 or group>2147483647 or group%1~=0 then return -32602 end
      elseif code==11 and next(args) then
        for k in pairs(args) do
          if k~='status' and k~='limit' and k~='page' and k~='search_condition' then return -32602 end
        end
        if (args.status~=4 and args.status~=1) or args.limit~=8 or type(args.page)~='number'
            or args.page%1~=0 or args.page<1 or args.page>128 then return -32602 end
        code,group=40,args.page
        if args.search_condition~=nil then
          if args.search_condition~='busybox' or group~=1 then return -32602 end
          code,group=41,0
        end
      elseif code==12 then
        if args.name~='busybox' or (args.package~=nil and args.package~='busybox') then return -32602 end
        for k in pairs(args) do if k~='name' and k~='package' then return -32602 end end
      elseif code==19 or code==32 then
        for k,v in pairs(args) do
          if k~='func' and not (code==19 and k=='sync' and v==false) then return -32602 end
        end
        if args.func~='none' and args.func~='led' then return -32602 end
        if args.func=='led' then code=code+1 end
      elseif (code>=58 and code<=70) or (code>=74 and code<=79) or (code>=84 and code<=89) or (code>=91 and code<=94) or (code>=96 and code<=99) or (code>=104 and code<=109) then
        if code==96 and args.enabled~=false then return -32601 end
        local function exact(want,got)
          if type(want)~='table' then return want==got end
          if type(got)~='table' then return false end
          for k in pairs(got) do if want[k]==nil then return false end end
          for k,v in pairs(want) do if not exact(v,got[k]) then return false end end
          return true
        end
        if code>=74 then
          if code>=85 and code<=87 and args.mac=='02:11:22:33:44:22' then code=code+36 end
          if code==78 and args.enable==true then code=124 end
          if code==88 and args.local_access==true and (probe or ngx.shared.inactive_ovpn) then code=125 end
          if code==89 and args.local_access==true and (probe or ngx.shared.inactive_wg) then code=126 end
          if code==76 and args.lan_enabled==true and (probe or ngx.shared.inactive_tailscale) then code=127 end
          if (probe or ngx.shared.category_trial) and code>=91 and code<=94 then
            if code~=92 and code~=93 then return -32602 end
            code=code+36
          end
          if code==107 and args.enable==true and not probe and ngx.shared.malware_trial then code=136 end
          local prefs={
          [136]={enable=true,app_list={},category_list={'malware'}},
          [128]={apps={},blacklist={},category={'gambling'},enable=true,enabled=true,macs={'02:11:22:33:44:55'},name='Test',schedules={},schedules_days='everyday',schedules_enabled=false},
          [129]={id='group1234567',apps={},blacklist={},category={'gambling'},enable=true,enabled=true,macs={'02:11:22:33:44:55'},name='Edited',schedules={},schedules_days='everyday',schedules_enabled=false},
          [125]={local_access=true,masq=false},
          [126]={local_access=true,masq=false,client_to_client=true},
          [127]={enabled=false,lan_enabled=true,wan_enabled=true,masq=true},
          [124]={enable=true,hour='03',min='15',week={0,1,2,3,4,5,6}},
          [121]={mac='02:11:22:33:44:22',ip='192.168.8.22',name='Existing'},
          [122]={mac='02:11:22:33:44:22',old_mac='02:11:22:33:44:22',ip='192.168.8.23',name='Changed'},
          [123]={mac='02:11:22:33:44:22',mode=0},
          [104]={sensitivity={level='high',val=1}},
          [105]={enable=false,lan_mode='nat6',lan_dns_mode=true},
          [106]={nat_enable=0,sip_enable=0},
          [107]={enable=false,app_list={},category_list={'gambling','adult','malware'}},
          [108]={enable_ddns=false},
          [109]={source={}},
          [96]={enabled=false,priority=true,dest_ip='192.168.8.88'},
          [97]={enable_https=false,enable_ping=false,enable_ssh=false,enable_whitelist=false,whitelist={}},
          [98]={enable=true,version=2},
          [99]={mode='black',mac={'02:11:22:33:44:56'}},
          [91]={enable=true},
          [92]={name='Test',macs={'02:11:22:33:44:55'},enabled=true,default_rule='drop',schedules_enabled=false,schedules_days='everyday'},
          [93]={id='group1234567',name='Edited',macs={'02:11:22:33:44:55'},enabled=true,default_rule='drop',schedules_enabled=false,schedules_days='everyday'},
          [94]={id='group1234567'},
          [84]={content='127.0.0.1 localhost\n192.0.2.1 lab.invalid\n'},
          [85]={mac='02:11:22:33:44:55',ip='192.168.8.45',name='lab'},
          [86]={mac='02:11:22:33:44:55',old_mac='02:11:22:33:44:55',ip='192.168.8.23',name='Changed'},
          [87]={mac='02:11:22:33:44:55',mode=0},
          [88]={local_access=false,masq=false},
          [89]={local_access=false,masq=false,client_to_client=false},
          [74]={enable=false,manual=true,countries={'de'}},
          [75]={enabled=false,dns_enabled=true},
          [76]={enabled=false,lan_enabled=false,wan_enabled=false,masq=true},
          [77]={auto=false,smart_reconnect=false},
          [78]={enable=false,hour='03',min='15',week={0,1,2,3,4,5,6}},
          [79]={enable=true,turnon_hour='07',turnon_min='00',turnoff_hour='22',turnoff_min='15',week={0,1,2,3,4,5,6}},
          }
          if not exact(prefs[code],args) then return -32602 end
        else
        local scenarios={
          [58]={method='add_rule',args={name='Test',src='wan',dest='lan',dest_ip='192.168.8.44',dest_port='8081',proto='tcp',enabled=true,target='REJECT'}},
          [59]={method='set_rule',args={id='lab',name='Changed',src='wan',dest='lan',dest_ip='192.168.8.24',dest_port='8082',proto='tcp',enabled=true,target='REJECT'}},
          [60]={method='remove_rule',args={id='lab'}},
          [61]={method='add_acl_rule',args={name='Temporary',proto='tcp',family='ipv4',dest='wan',dest_ip={'192.0.2.1'},dest_port='80',src='lan',src_ip={'192.168.8.45'},src_port='',enabled=true,target='REJECT'}},
          [62]={method='add_acl_rule',args={name='Beta',proto='tcp',family='ipv4',dest='wan',dest_ip={'192.0.2.1'},dest_port='80',src='lan',src_ip={'192.168.8.11'},src_port='',enabled=true,target='REJECT'}},
          [63]={method='order_acl_rule',args={id_list={'beta','alpha'}}},
          [64]={method='edit_acl_rule',args={name='Edited',proto='tcp',family='ipv4',dest='wan',dest_ip={'192.0.2.1'},dest_port='80',src='lan',src_ip={'192.168.8.45'},src_port='',enabled=true,target='REJECT',id='alpha'}},
          [65]={method='delete_acl_rule',args={id='beta'}},
          [66]={method='add_port_forward',args={name='CLWeb',proto='tcp',dest='lan',src='wan',dest_port='80',src_dport='8000',enabled=false,dest_ip='192.168.8.45'}},
          [67]={method='add_port_forward',args={name='CLForward',proto='tcp',dest='lan',src='wan',dest_port='80',src_dport='8001',enabled=false,dest_ip='192.168.8.45'}},
          [68]={method='order_port_forward',args={id_list={'test','web'}}},
          [69]={method='set_port_forward',args={name='CLNew',proto='tcp',dest='lan',src='wan',dest_port='80',src_dport='8081',enabled=false,dest_ip='192.168.8.45',id='web'}},
          [70]={method='remove_port_forward',args={id='test'}},
        }
        code=nil
        for candidate,s in pairs(scenarios) do
          if method==s.method and exact(s.args,args) then code=candidate; break end
        end
        if not code then return -32602 end
        end
      elseif code>=52 and code<=57 then
        local id=code<55 and 24621 or 4621
        if method=='add_group' then
          if args.group_name~='Lab' or next(args)~='group_name' or next(args,'group_name') then return -32602 end
        elseif method=='set_group' then
          if args.group_id~=id or args.group_name~='Changed' then return -32602 end
          for k in pairs(args) do if k~='group_id' and k~='group_name' then return -32602 end end
        elseif args.group_id~=id or next(args)~='group_id' or next(args,'group_id') then return -32602 end
      elseif code==51 then
        local fields={enable=true,upload=true,download=true,mode=true,high=true,middle=true,low=true}
        for k in pairs(args) do if not fields[k] then return -32602 end end
        if args.enable~=false or args.upload~='23' or args.download~='42' or args.mode~='1'
            or type(args.high)~='table' or next(args.high)~=1 or args.high[1]~='game' or next(args.high,1)
            or type(args.middle)~='table' or next(args.middle)
            or type(args.low)~='table' or next(args.low) then return -32602 end
      elseif code==49 then
        for k in pairs(args) do
          if k~='enable' and k~='upload' and k~='download' and k~='qdisc' then return -32602 end
        end
        if args.enable~=false or args.upload~=42 or args.download~=55 or args.qdisc~='cake' then return -32602 end
      elseif code==47 then
        for k in pairs(args) do
          if k~='type' and k~='enable' and k~='time' then return -32602 end
        end
        if (args.type~='app' and args.type~=1) or args.enable~=false or args.time~='week' then return -32602 end
      elseif code==43 then
        if not next(args) then return -32602 end
        for k,v in pairs(args) do
          if v~=false or (k~='chan_prompt_en' and k~='popup_prompt_en') then return -32602 end
        end
        if args.popup_prompt_en==false then code=args.chan_prompt_en==false and 45 or 44 end
      elseif code==36 then
        -- The factory setter uses only temperature. Never send the UI warning to the broker.
        for k,v in pairs(args) do
          if k~='temperature' and not (k=='warn_temperature' and v==80 and args.temperature==70) then return -32602 end
        end
        if args.temperature==71 then code=37 elseif args.temperature~=70 then return -32602 end
      elseif code==22 then
        if next(args)~='led_enable' or next(args,'led_enable') or args.led_enable~=false then return -32602 end
      elseif code==24 then
        if next(args)~='protocol' or next(args,'protocol') or args.protocol~='usb2.0' then return -32602 end
      elseif code==26 then
        local allowed={enable=true,turnon_hour=true,turnon_min=true,turnoff_hour=true,turnoff_min=true,week=true}
        for k in pairs(args) do if not allowed[k] then return -32602 end end
        if args.enable~=true or args.turnon_hour~='07' or args.turnon_min~='00' or args.turnoff_hour~='22'
            or (args.turnoff_min~='15' and args.turnoff_min~='16') or type(args.week)~='table' then return -32602 end
        local count=0
        for k,v in pairs(args.week) do
          if type(k)~='number' or k%1~=0 or k<1 or k>7 or v~=k-1 then return -32602 end
          count=count+1
        end
        if count~=7 then return -32602 end
        if args.turnoff_min=='16' then code=27 end
      elseif next(args) then return -32602 end
      end
      local failed=validate()
      if probe then
        -- A probe never sends a write opcode, even for a valid payload.
        if failed then code=130
        elseif code>=125 and code<=129 then code=code+6
        else return -32602 end
      elseif failed then return failed end
      local res=require('oui.ubus').call('cannotlah','board',{sid=ngx.ctx.sid,code=code,group=group})
      if not res then return -32603 end
      if res.code~=0 then return res.code end
      -- Only the fixed operation number, never a session, argument or response.
      ngx.log(ngx.NOTICE,'board_ok='..code)
      if code==13 and res.data then res.data.time_current=os.time() end
      -- Keep trial evidence separate from the stock reply schema.
      if code==72 and method=='get_acl_rule_list' then
        local rules=res.data.trial_rules
        if type(res.data.retained)=='table' then table.insert(rules,1,res.data.retained) end
        return rules
      end
      if (code==71 and method=='get_rule_list') or (code==73 and method=='get_port_forward_list') then
        return {res=res.data.trial_rules}
      end
      if code==103 and method=='get_config' then return {mode=res.data.mode} end
      if code==101 and method=='get_wan_access' then
        local r=res.data
        return {enable_ssh=r.ssh,enable_https=r.https,enable_ping=r.ping,
          enable_whitelist=r.enable_whitelist,whitelist=r.whitelist}
      end
      if code==95 and method=='get_config' then
        local r=res.data
        if r.count~=0 and not (ngx.shared.category_trial and r.count==1 and r.groups[1].id=='group1234567'
          and r.groups[1].category and r.groups[1].category[1]=='gambling') then return -32603 end
        return {enable=r.enable,groups=r.groups,init=r.init}
      end
      return res.data or {}
    end
  end
  if object == 'led' and ngx and ngx.shared.live_led then
    local op
    if method == 'get_config' then
      if args ~= nil and (type(args) ~= 'table' or next(args)) then return -32602 end
      op = 'led_read'
    elseif method == 'set_config' then
      if type(args) ~= 'table' or type(args.led_enable) ~= 'boolean' or
         next(args) ~= 'led_enable' or next(args, 'led_enable') then return -32602 end
      op = args.led_enable and 'led_on' or 'led_off'
    else
      return -32601
    end
    local res = require('oui.ubus').call('cannotlah', op, {sid=ngx.ctx.sid})
    if not res then return -32603 end
    if res.code ~= 0 then return res.code end
    return res.data or {}
  end
  if ngx and ngx.shared.panel_shadow then
    local result = require('panel-shadow')(object, method, args)
    if result ~= nil then return result end
  end
  local reads = {
    cable = { get_ports_config = true },
    ddns = { get_config = true },
    dns = { get_config = true },
    dpi = { get_subscribe_popup = true },
    edgerouter = { get_config = true, get_status = true },
    lan = { get_config_list = true },
    ['local-access'] = { get_config = true },
    logread = { get_config = true, get_module_name = true },
    luci = { get_status = true },
    network = { get_advance_config = true, get_netnat_config = true },
    system = { get_info = true, get_load = true, get_network_status = true,
               get_status = true, get_timezone_config = true, get_timezone_list = true },
    ui = { check_initialized = true, get_lang = true, get_menu_list = true },
    upgrade = { get_config = true, get_online_upgrade_status = true },
    wifi = { get_config = true, get_status = true }
  }
  local adapters = {
    dns = { set_config = true },
    edgerouter = { set_config = true },
    logread = { get_system_log = true },
    ui = { set_lang = true },
    upgrade = { check_firmware_local = true, check_firmware_online = true,
                set_config = true, upgrade_local = true }
  }
  if type(object) ~= 'string' or type(method) ~= 'string' then return -32601 end
  if reads[object] and reads[object][method] then
    if args ~= nil and (type(args) ~= 'table' or next(args) ~= nil) then return -32602 end
  elseif not (adapters[object] and adapters[object][method]) then
    return -32601
  end
end
