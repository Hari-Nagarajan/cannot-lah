package.path = '/vm/?.lua;' .. package.path
local guard = require 'factory-upload-guard'

assert(guard.part_name('form-data; name="path"') == 'path')
assert(guard.part_name('form-data; name="file"; filename="fixture.bin"') == 'file')
assert(not guard.part_name('form-data; filename="notes"; name="path"'))
assert(not guard.part_name('form-data; name="path"; name="file"'))
assert(not guard.part_name('form-data; name="path"\0'))
assert(not guard.part_name('attachment; name="path"'))

for _, path in ipairs({
  '/tmp/firmware.img',
  '/tmp/upgrade_cellular/firmware.zip',
  '/tmp/ovpn_upload/client.ovpn',
  '/tmp/wg_upload/client.conf',
  '/www/js/mac-template.csv'
}) do
  assert(guard.allowed_path(path, false), path)
end
assert(guard.allowed_path('/tmp/log_feedback/img/123-image.png', true))

for _, path in ipairs({
  '/tmp/firmware.img\0wg_upload.conf',
  '/tmp/firmwareXimg-probe\0wg_upload.conf',
  '/www/js/matemplateXcsv-probe\0wg_upload.conf',
  '/tmp/wg_upload/../foreign.conf',
  '/tmp/wg_upload//client.conf',
  '/tmp/wg_upload/client.exe',
  '/tmp/ovpn_upload/client.exe',
  '/tmp/firmware.img/extra',
  '/www/js/mac-template.csv.extra',
  '/tmp/wg_upload/client\n.conf'
}) do
  assert(not guard.allowed_path(path, false), path)
end
assert(not guard.allowed_path('/tmp/firmware.img', true))
assert(not guard.allowed_path('/tmp/log_feedback/img/../foreign.png', true))
print('UPLOAD_GUARD paths=accepted_and_rejected')
