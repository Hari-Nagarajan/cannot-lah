local module = dofile('/usr/lib/oui-httpd/rpc/system')
local original_get_info = module.get_info
module.get_info = function(args)
  local result = original_get_info(args)
  local feature = type(result) == 'table' and result.software_feature
  local value = type(feature) == 'table' and feature.minimum_temperature
  if type(value) == 'string' and #value <= 3 and value:match('^%d+$') then
    feature.minimum_temperature = tonumber(value)
  end
  return result
end
return module
