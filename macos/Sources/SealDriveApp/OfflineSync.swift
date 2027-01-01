import SealDriveKit
import Foundation
import Network

/// Synchronizes the copies of the unlocked vaults with their storage: at unlock, after a change made on this Mac, when the
/// network changes, and every 30 seconds.
@MainActor
final class OfflineSync {
    private static let interval = Duration.seconds(30)
    /// Small enough to send a change soon, during a long copy.
    private static let step: UInt64 = 64 << 20
    private static let mountInterval = Duration.seconds(300)

    private struct Session {
        let vault: Vault
        let task: Task<Void, Never>
        /// To synchronize now.
        var wake = true
        var lastMount: ContinuousClock.Instant?
    }

    private let registry: VaultRegistry
    private var sessions: [String: Session] = [:]
    private let network = NWPathMonitor()
    /// Called when the state of a vault changes; nil: it has no session any more.
    var changed: (String, OfflineState?) -> Void = { _, _ in }
    /// Something the user must know about a vault.
    var report: (VaultEntry, String) -> Void = { _, _ in }

    init(registry: VaultRegistry) {
        self.registry = registry
        network.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor in self?.networkChanged() }
        }
        network.start(queue: .main)
    }

    private func networkChanged() {
        for id in sessions.keys {
            sessions[id]?.wake = true
            sessions[id]?.lastMount = nil
        }
    }

    /// One session per unlocked vault with a copy.
    func update(_ entries: [VaultEntry], unlocked: [String: Vault]) {
        let wanted = entries.filter { $0.offline != nil && unlocked[$0.vaultID] != nil }
        for (id, session) in sessions where !wanted.contains(where: { $0.vaultID == id }) || unlocked[id] !== session.vault {
            session.task.cancel()
            sessions[id] = nil
            changed(id, nil)
        }
        for entry in wanted where sessions[entry.vaultID] == nil {
            guard let vault = unlocked[entry.vaultID] else { continue }
            start(entry, vault)
        }
    }

    private func start(_ entry: VaultEntry, _ vault: Vault) {
        sessions[entry.vaultID] = Session(vault: vault, task: Task { [weak self] in await self?.run(entry, vault) })
    }

    /// Stops or resumes the use of the storage.
    func setWorkingOffline(_ on: Bool, for entry: VaultEntry) throws {
        try registry.setWorkingOffline(on, for: entry.vaultID)
        // A new session, as the current one may be waiting for a storage that doesn't answer.
        guard let session = sessions[entry.vaultID] else { return }
        session.task.cancel()
        start(entry, session.vault)
    }

    /// Asks for the password of the share if needed. Returns whether it is connected.
    func connect(_ entry: VaultEntry) async -> Bool {
        guard let share = entry.offline?.remountURL else { return false }
        let ok = await ShareMounter.mount(share, askingUser: true) == 0
        sessions[entry.vaultID]?.wake = true
        return ok
    }

    private func isCurrent(_ entry: VaultEntry, _ vault: Vault) -> Bool {
        !Task.isCancelled && sessions[entry.vaultID]?.vault === vault
    }

    /// The previous count when the changes can't be counted: the next synchronization says why.
    private func countChanges(_ id: String, _ state: OfflineState) -> Int {
        (try? registry.pendingOfflineChanges(for: id)) ?? state.status.pending_changes
    }

    private func run(_ entry: VaultEntry, _ vault: Vault) async {
        let id = entry.vaultID
        let workingOffline = registry.isWorkingOffline(id)
        var state = OfflineState(link: workingOffline ? .workingOffline : .connecting)
        // What is known without the storage.
        if let status = try? await vault.replicationStatus() { state.status = status }
        var next = ContinuousClock.now
        var told: Set<String> = []
        while isCurrent(entry, vault) {
            state.status.pending_changes = countChanges(id, state)
            changed(id, state)
            let toSend = state.link == .connected && state.status.pending_changes > 0
            if !workingOffline, sessions[id]?.wake == true || toSend || .now >= next {
                sessions[id]?.wake = false
                let more = await synchronize(entry, vault, &state, &told)
                next = more ? .now : .now + Self.interval
                guard isCurrent(entry, vault) else { return }
                state.status.pending_changes = countChanges(id, state)
                changed(id, state)
                if more { continue }
            }
            try? await Task.sleep(for: .seconds(2))
        }
    }

    /// Returns whether to go on at once: the content is not entirely copied.
    private func synchronize(_ entry: VaultEntry, _ vault: Vault, _ state: inout OfflineState, _ told: inout Set<String>) async -> Bool {
        do {
            let report: ReplicationReport
            do {
                report = try await vault.replicate()
            } catch let e as SealDriveError where e.isOffline {
                guard isCurrent(entry, vault), await remount(entry), isCurrent(entry, vault) else { throw e }
                report = try await vault.replicate()
            }
            guard isCurrent(entry, vault) else { return false }
            state.status = report.status
            // Only `connected` sends as soon as something waits: what can't be sent must not be tried every two seconds.
            state.link = report.blocked ? .paused : report.unrecoverable.isEmpty ? .connected : .failed("some changes can't be sent")
            if report.restored_items > 0 {
                self.report(entry, "\(report.restored_items) item(s) that you changed while offline had been deleted permanently on another device. They are in the recycle bin.")
            }
            if report.unlock_methods_lost, told.insert("keys").inserted {
                self.report(entry, "The storage has lost the unlock methods of this vault: only the copy on this Mac can still be opened. Don't delete this copy, and restore the “keys” folder of the vault from a backup.")
            }
            let lost = report.unrecoverable.filter { told.insert($0).inserted }
            if !lost.isEmpty {
                self.report(entry, "Some changes can't be sent, because their content is nowhere any more: \(lost.joined(separator: ", "))")
            }
            guard !report.blocked, report.status.missing_bytes > 0 else { return false }
            changed(entry.vaultID, state)
            let left = try await vault.downloadContent(budget: Self.step)
            let progressed = left < state.status.missing_bytes
            state.status.missing_bytes = left
            return progressed && left > 0
        } catch let e as SealDriveError where e.isOffline {
            state.link = .disconnected
        } catch {
            state.link = .failed(error.localizedDescription)
        }
        return false
    }

    /// Silently: the user may be somewhere else for days.
    private func remount(_ entry: VaultEntry) async -> Bool {
        guard case .folder(let folder) = entry.storage, let share = entry.offline?.remountURL, network.currentPath.status == .satisfied else { return false }
        // Not on the main thread: for a share that is still mounted, but whose server doesn't answer, this can take long.
        guard await !Task.detached(operation: { FileManager.default.fileExists(atPath: folder.path) }).value else { return false }
        if let last = sessions[entry.vaultID]?.lastMount, last.duration(to: .now) < Self.mountInterval { return false }
        sessions[entry.vaultID]?.lastMount = .now
        return await ShareMounter.mount(share, askingUser: false) == 0
    }
}
