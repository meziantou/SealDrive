import Foundation

/// When each unlocked vault was last used, to lock the ones that no longer are (FR-V-04).
public struct VaultActivity {
    public typealias Instant = ContinuousClock.Instant

    private var lastUse: [String: Instant] = [:]
    /// Imports, exports and other tasks in progress, by vault.
    private var tasks: [String: Int] = [:]

    public init() {}

    /// Whether a task is in progress, in any vault.
    public var isWorking: Bool { !tasks.isEmpty }

    /// The vaults that are unlocked now. One that just was is used.
    public mutating func setUnlocked(_ ids: some Sequence<String>, at now: Instant = .now) {
        lastUse = Dictionary(uniqueKeysWithValues: ids.map { ($0, lastUse[$0] ?? now) })
    }

    /// Does nothing if the vault is locked.
    public mutating func use(_ id: String, at now: Instant = .now) {
        if let last = lastUse[id], last < now { lastUse[id] = now }
    }

    public mutating func beginTask(_ id: String) { tasks[id, default: 0] += 1 }

    /// The idle time starts again: a long task must not be followed by a lock at once.
    public mutating func endTask(_ id: String, at now: Instant = .now) {
        tasks[id] = tasks[id].flatMap { $0 > 1 ? $0 - 1 : nil }
        use(id, at: now)
    }

    /// The unlocked vaults that were not used for `time`, and have no task in progress.
    public func idle(for time: Duration, at now: Instant = .now) -> [String] {
        lastUse.filter { tasks[$0.key] == nil && $0.value.duration(to: now) >= time }.map(\.key).sorted()
    }
}
