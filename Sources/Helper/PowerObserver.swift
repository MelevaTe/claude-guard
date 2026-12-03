import Foundation
import IOKit
import IOKit.pwr_mgt

final class PowerObserver {
    private var port: IONotificationPortRef?
    private var registration: io_object_t = 0
    private var connection: io_connect_t = 0
    private let engine: FirewallEngine

    init(engine: FirewallEngine) {
        self.engine = engine
        connection = IORegisterForSystemPower(Unmanaged.passUnretained(self).toOpaque(), &port, { reference, _, message, argument in
            guard let reference else { return }
            let observer = Unmanaged<PowerObserver>.fromOpaque(reference).takeUnretainedValue()
            let acknowledgement = Int(bitPattern: argument)
            switch message {
            case UInt32(CGPowerCanSleep):
                IOAllowPowerChange(observer.connection, acknowledgement)
            case UInt32(CGPowerWillSleep):
                Task {
                    await observer.engine.willSleep()
                    IOAllowPowerChange(observer.connection, acknowledgement)
                }
            case UInt32(CGPowerDidWake):
                Task { await observer.engine.didWake() }
            default:
                break
            }
        }, &registration)
        if let port, connection != 0 {
            IONotificationPortSetDispatchQueue(port, DispatchQueue(label: "ClaudeGuard.power"))
        }
    }

    deinit {
        if registration != 0 { IODeregisterForSystemPower(&registration) }
        if connection != 0 { IOServiceClose(connection) }
        if let port { IONotificationPortDestroy(port) }
    }
}
