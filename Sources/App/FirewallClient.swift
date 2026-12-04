import Foundation

enum FirewallRequest: Equatable {
    case status
    case selectCountry(String)
    case checkNetwork
    case diagnostics
    case enable
    case approveHappServer(UUID)
    case testHealthExpiry
    case testHealthFailure
    case trial45
    case trial
    case disable

    var replyTimeout: TimeInterval { self == .status ? 2 : 25 }

    init?(cliOption: String, argument: String?) throws {
        switch cliOption {
        case "--status": self = .status
        case "--select-country":
            guard let argument else { throw FirewallCommandNotSent(message: "Выберите страну выхода") }
            self = .selectCountry(argument)
        case "--check-network": self = .checkNetwork
        case "--diagnostics": self = .diagnostics
        case "--enable": self = .enable
        case "--test-health-expiry": self = .testHealthExpiry
        case "--test-health-failure": self = .testHealthFailure
        case "--trial-45": self = .trial45
        case "--trial": self = .trial
        case "--disable": self = .disable
        default: return nil
        }
    }
}

private final class FirewallReply<T> {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?
    init(_ continuation: CheckedContinuation<T, Error>) { self.continuation = continuation }
    func finish(_ result: Result<T, Error>) {
        lock.lock(); let continuation = self.continuation; self.continuation = nil; lock.unlock()
        continuation?.resume(with: result)
    }
}

@MainActor
final class FirewallClient {
    private var connection: NSXPCConnection?
    func connect() {
        guard connection == nil else { return }
        let connection = NSXPCConnection(machServiceName: FirewallConstants.service, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: FirewallControl.self)
        let reset: () -> Void = { [weak self, weak connection] in
            Task { @MainActor in
                if self?.connection === connection { self?.connection = nil }
            }
        }
        connection.interruptionHandler = reset
        connection.invalidationHandler = reset
        self.connection = connection
        connection.resume()
    }

    func disconnect() {
        let previous = connection
        connection = nil
        previous?.invalidate()
    }
    func call(_ request: FirewallRequest) async throws -> FirewallStatus {
        connect()
        guard let connection else { throw FirewallCommandNotSent(message: "Фоновая служба недоступна") }
        let data: Data = try await withCheckedThrowingContinuation { continuation in
            let once = FirewallReply<Data>(continuation)
            let proxy = connection.remoteObjectProxyWithErrorHandler { once.finish(.failure($0)) } as? FirewallControl
            guard let proxy else {
                once.finish(.failure(FirewallCommandNotSent(message: "Фоновая служба недоступна")))
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + request.replyTimeout) {
                once.finish(.failure(GuardError.unavailable("Служба не ответила. Проверьте состояние защиты")))
            }
            let reply: (Data) -> Void = { once.finish(.success($0)) }
            switch request {
            case .status: proxy.status(reply: reply)
            case let .selectCountry(country): proxy.selectCountry(country, reply: reply)
            case .checkNetwork: proxy.checkNetwork(reply: reply)
            case .diagnostics: proxy.diagnostics(reply: reply)
            case .enable: proxy.enable(reply: reply)
            case let .approveHappServer(candidateID): proxy.approveHappServer(candidateID.uuidString, reply: reply)
            case .testHealthExpiry: proxy.testHealthExpiry(reply: reply)
            case .testHealthFailure: proxy.testHealthFailure(reply: reply)
            case .trial45: proxy.trial45(reply: reply)
            case .trial: proxy.trial(reply: reply)
            case .disable: proxy.disable(reply: reply)
            }
        }
        return try JSONDecoder().decode(FirewallStatus.self, from: data)
    }
}
