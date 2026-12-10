local module = dofile('/usr/lib/lua/oui/iwinfo.lua')
local ubus = require 'oui.ubus'
module.freqlist = function(device)
  if device ~= 'phy0' and device ~= 'phy1' then return {} end
  local data = ubus.call('iwinfo', 'freqlist', { device = device })
  if type(data) ~= 'table' or type(data.results) ~= 'table'
    or #data.results > 64 then return {} end
  local result = {}
  for _, entry in ipairs(data.results) do
    if type(entry) ~= 'table' or type(entry.channel) ~= 'number'
      or type(entry.mhz) ~= 'number' or type(entry.restricted) ~= 'boolean'
      or entry.channel < 1 or entry.channel > 196
      or entry.mhz < 2300 or entry.mhz > 7200 then return {} end
    result[#result + 1] = { channel = entry.channel, mhz = entry.mhz,
      restricted = entry.restricted }
  end
  return result
end
return module
