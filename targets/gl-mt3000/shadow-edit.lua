-- Mutate a private decoded copy. Validation failure discards the entire edit.
local function find(items,key,value)
  for i,item in ipairs(items) do
    if item[key]==value then return i end
  end
end

local function reorder(items,ids)
  assert(#items==#ids)
  local result,seen={},{}
  for i,id in ipairs(ids) do
    assert(not seen[id])
    result[i]=items[assert(find(items,'id',id))]
    seen[id]=true
  end
  for i,item in ipairs(result) do items[i]=item end
end

local function replace(items,key,old,item)
  local index=old and assert(find(items,key,old))
  if item then
    local conflict=find(items,key,item[key])
    assert(not conflict or conflict==index)
    items[index or (#items+1)]=item
  else
    table.remove(items,assert(index))
  end
  assert(#items<=128)
end

local function binding(method,a,state)
  local old=method=='set_static_bind' and a.old_mac or nil
  if method=='remove_static_bind' then
    replace(state.static_bind_list,'mac',a.mac)
  else
    replace(state.static_bind_list,'mac',old,{mac=a.mac,ip=a.ip,tag=a.name})
  end
end

local function group(method,a,state,parental)
  local groups=state.groups
  local key=parental and 'id' or 'group_id'
  if method=='remove_group' then
    replace(groups,key,a[key])
    return
  end
  if parental then
    a.enable=nil
    if not a.schedules_enabled then a.schedules=nil end
  end
  if method=='add_group' then
    local number=math.floor(ngx.now()*1000)%1000000000
    while find(groups,key,parental and ('group'..number) or number) do number=number+1 end
    a[key]=parental and ('group'..number) or number
    replace(groups,key,nil,a)
    if parental then
      state.init=false
      return {id=a.id}
    end
  else
    replace(groups,key,a[key],a)
  end
end

-- Allocate anonymous names using libuci's in-memory section allocator. This
-- cursor is never saved or committed. Reparse order places plain rules before ACLs.
local function allocate(port,items)
  local c=require('uci').cursor()
  local package=port and 'port_forward' or 'firewall'
  local kind=port and 'redirect' or 'rule'
  local id=assert(c:add(package,kind))
  c:close()
  local serial,suffix=id:match('^cfg(%x%x)(%x%x%x%x)$')
  -- A redirect follows the remaining ordered forwards. The firewall
  -- allocator also counts the WAN access policy section.
  local n=port and (#items+1) or (assert(tonumber(serial,16))+1)
  id=string.format('cfg%02x%s',n,suffix)
  while find(items,'id',id) do
    n=n+1
    id=string.format('cfg%02x%s',n,suffix)
  end
  return id,n,suffix
end

local function firewall(method,a,state)
  local acl=method:find('acl',1,true)
  local port=method:find('port_forward',1,true)~=nil
  local items=acl and state or state.res
  if a.id_list then
    reorder(items,a.id_list)
  elseif method:match('^remove_') or method:match('^delete_') then
    replace(items,'id',a.id)
  elseif method:match('^add_') then
    local id,n,suffix=allocate(port,items)
    a.id=id
    if not acl and not port then
      a.gl_prio='2'
      local count=0
      require('uci').cursor():foreach('firewall','rule',function(s)
        if s.name and s.name:match('^GLACL_') then count=count+1 end
      end)
      a.id=string.format('cfg%02x%s',n-count,suffix)
    end
    replace(items,'id',nil,a)
    if not acl then return {id=id} end
  else
    if port then a.target='DNAT' end
    if not acl and not port then
      a.gl_prio='2'
      -- A disabled UCI section may be missing from the visible list.
      if not find(items,'id',a.id) then
        assert(require('uci').cursor():get('firewall',a.id)=='rule')
        replace(items,'id',nil,a)
        return
      end
    end
    replace(items,'id',a.id,a)
  end
end

return function(obj,method,a,state)
  if obj=='lan' then return binding(method,a,state) end
  if method:match('_group$') then return group(method,a,state,obj=='parental-control') end
  if obj=='firewall' and method~='set_wan_access' and method~='set_dmz' then
    return firewall(method,a,state)
  end
  if obj=='plugins' then
    for _,source in ipairs(state.source) do
      if source.system then a.source[#a.source+1]=source end
    end
  elseif obj=='black_white_list' then
    state.white_mac,state.black_mac=nil,nil
    a[a.mode..'_mac']=a.mac
    a.mac=nil
  elseif obj=='flow_statistics' then a.type='app'
  elseif obj=='fan' then a.warn_temperature=nil
  elseif obj=='igmp' then a.enable=nil
  elseif obj=='tor' and not a.enable then a.countries=nil
  elseif method=='set_qos' and not a.enable then a.high,a.low,a.middle=nil,nil,nil
  end
  for k,v in pairs(a) do state[k]=v end
  if obj=='switch-button' then return {func=state.func} end
end
