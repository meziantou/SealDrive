import Foundation
import IOKit.pwr_mgt

/// Holds the sleep of the Mac until the vaults are locked. The notification of `NSWorkspace` can't: the Mac sleeps as soon as its
/// observer returns, and a save takes longer.
@MainActor
final class SleepGuard {
    // The macros of IOMessage.h, which Swift doesn't import.
    private static let canSleep: UInt32 = 0xE000_0270, willSleep: UInt32 = 0xE000_0280
    /// The system waits for 30 seconds at most.
    private static let limit = Duration.seconds(25)

    private let prepare: @MainActor () async -> Void
    private var root: io_connect_t = 0

    init(_ prepare: @escaping @MainActor () async -> Void) {
        self.prepare = prepare
        var port: IONotificationPortRef?
        var notifier: io_object_t = 0
        let me = Unmanaged.passUnretained(self).toOpaque()
        root = IORegisterForSystemPower(me, &port, { me, _, message, argument in
            guard let me else { return }
            let argument = Int(bitPattern: argument)
            MainActor.assumeIsolated { Unmanaged<SleepGuard>.fromOpaque(me).takeUnretainedValue().receive(message, argument) }
        }, &notifier)
        guard root != 0, let port else { return }
        CFRunLoopAddSource(CFRunLoopGetMain(), IONotificationPortGetRunLoopSource(port).takeUnretainedValue(), .commonModes)
    }

    private func receive(_ message: UInt32, _ argument: Int) {
        switch message {
        case Self.canSleep: IOAllowPowerChange(root, argument)
        case Self.willSleep:
            var answered = false
            let answer = { @MainActor [root] in
                if !answered { IOAllowPowerChange(root, argument) }
                answered = true
            }
            Task {
                await prepare()
                answer()
            }
            Task {
                try? await Task.sleep(for: Self.limit)
                answer()
            }
        default: break
        }
    }
}
