import Foundation
import IOBluetooth
import CoreAudio

// Explicitly invoked hardware feasibility tool. Never launched by the application.
// No call control commands or media recording are performed.
final class Probe: NSObject {
    private var handsFree: IOBluetoothHandsFreeDevice?
    private var timeout: Timer?
    private var inspection: Timer?

    func run(address: String) {
        guard let device = IOBluetoothDevice(addressString: address), device.isPaired(),
              let hf = IOBluetoothHandsFreeDevice(device: device, delegate: self) else {
            fputs("A phone already paired in macOS Bluetooth Settings is required.\n", stderr)
            exit(2)
        }
        handsFree = hf
        print("Opening HFP service connection. No calls will be placed or accepted.")
        hf.connect()
        var requestedSCO = false
        // Bounded 30-second hardware probe, not a production polling service.
        inspection = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            guard let self, let hf = self.handsFree else { return }
            if hf.isConnected && !requestedSCO {
                print("HFP service connection established; requesting SCO.")
                requestedSCO = true; hf.connectSCO()
            }
            if hf.isSCOConnected() {
                print("SCO connection established. This does NOT prove two-way call audio.")
                self.listAudioDevices()
                self.finish(code: 0)
            }
        }
        timeout = Timer.scheduledTimer(withTimeInterval: 30, repeats: false) { [weak self] _ in
            print("Timed out: no SCO connection verified. See docs/CALL_AUDIO_FEASIBILITY.md.")
            self?.listAudioDevices(); self?.finish(code: 3)
        }
        RunLoop.main.run()
    }
    func listAudioDevices() {
        var address = AudioObjectPropertyAddress(mSelector: kAudioHardwarePropertyDevices,
            mScope: kAudioObjectPropertyScopeGlobal, mElement: kAudioObjectPropertyElementMain)
        var size: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &address, 0, nil, &size) == noErr else {
            print("Unable to enumerate CoreAudio devices."); return
        }
        var devices = [AudioDeviceID](repeating: 0, count: Int(size) / MemoryLayout<AudioDeviceID>.size)
        let status = devices.withUnsafeMutableBytes {
            AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &address, 0, nil, &size, $0.baseAddress!)
        }
        guard status == noErr else { print("CoreAudio enumeration failed."); return }
        // Only IDs and channel counts: no phone names, numbers, or call content in probe output.
        for device in devices {
            print("CoreAudio device \(device): input streams=\(streamCount(device, scope: kAudioDevicePropertyScopeInput)), output streams=\(streamCount(device, scope: kAudioDevicePropertyScopeOutput))")
        }
    }
    func streamCount(_ device: AudioDeviceID, scope: AudioObjectPropertyScope) -> Int {
        var property = AudioObjectPropertyAddress(mSelector: kAudioDevicePropertyStreams,
            mScope: scope, mElement: kAudioObjectPropertyElementMain)
        var bytes: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(device, &property, 0, nil, &bytes) == noErr else { return 0 }
        return Int(bytes) / MemoryLayout<AudioStreamID>.size
    }
    func finish(code: Int32) {
        inspection?.invalidate(); timeout?.invalidate()
        handsFree?.disconnectSCO(); handsFree?.disconnect()
        exit(code)
    }
}

let args = CommandLine.arguments
guard args.count == 3, args[1] == "--connect-paired-phone" else {
    print("Usage: CallAudioProbe --connect-paired-phone AA-BB-CC-DD-EE-FF")
    print("Explicit opt-in: connects HFP/SCO for at most 30 seconds; may change phone audio routing.")
    print("Pair in macOS Settings first. It does not place calls, accept calls, or capture audio.")
    exit(0)
}
Probe().run(address: args[2])
