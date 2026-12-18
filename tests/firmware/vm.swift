import Foundation
import Virtualization

final class Monitor: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ virtualMachine: VZVirtualMachine) { exit(0) }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        fatalError(error.localizedDescription)
    }
}

let config = VZVirtualMachineConfiguration()
config.cpuCount = 1
config.memorySize = 768 * 1024 * 1024
let loader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: "Image"))
loader.initialRamdiskURL = URL(fileURLWithPath: "guest.cpio")
loader.commandLine = "console=hvc0 rdinit=/test-init panic=0 quiet"
config.bootLoader = loader
let console = VZVirtioConsoleDeviceSerialPortConfiguration()
console.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: nil, fileHandleForWriting: .standardOutput)
config.serialPorts = [console]
config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
try config.validate()
let vm = VZVirtualMachine(configuration: config)
let monitor = Monitor()
vm.delegate = monitor
vm.start { result in
    if case let .failure(error) = result { fatalError(error.localizedDescription) }
}
dispatchMain()
