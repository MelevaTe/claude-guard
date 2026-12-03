import Foundation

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
    func call(_ action: String, country: String? = nil, candidateID: UUID? = nil) async throws -> FirewallStatus {
        connect()
        guard let connection else { throw FirewallCommandNotSent(message: "Фоновая служба недоступна") }
        let data: Data = try await withCheckedThrowingContinuation { continuation in
            let once = FirewallReply<Data>(continuation)
            let proxy = connection.remoteObjectProxyWithErrorHandler { once.finish(.failure($0)) } as? FirewallControl
            guard let proxy else {
                once.finish(.failure(FirewallCommandNotSent(message: "Фоновая служба недоступна")))
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + (action == "status" ? 2 : 25)) {
                once.finish(.failure(GuardError.unavailable("Служба не ответила. Проверьте состояние защиты")))
            }
            let reply: (Data) -> Void = { once.finish(.success($0)) }
            switch action {
            case "select-country":
                guard let country else {
                    once.finish(.failure(FirewallCommandNotSent(message: "Выберите страну выхода")))
                    return
                }
                proxy.selectCountry(country, reply: reply)
            case "check-network": proxy.checkNetwork(reply: reply)
            case "diagnostics": proxy.diagnostics(reply: reply)
            case "enable": proxy.enable(reply: reply)
            case "approve-happ-server":
                guard let candidateID else {
                    once.finish(.failure(FirewallCommandNotSent(message: "Выберите кандидата HAPP")))
                    return
                }
                proxy.approveHappServer(candidateID.uuidString, reply: reply)
            case "test-health-expiry": proxy.testHealthExpiry(reply: reply)
            case "test-health-failure": proxy.testHealthFailure(reply: reply)
            case "trial-45": proxy.trial45(reply: reply)
            case "trial": proxy.trial(reply: reply)
            case "block": proxy.block(reply: reply)
            case "disable": proxy.disable(reply: reply)
            default: proxy.status(reply: reply)
            }
        }
        return try JSONDecoder().decode(FirewallStatus.self, from: data)
    }
}
