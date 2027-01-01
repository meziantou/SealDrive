import Foundation

/// A full copy of a vault on this Mac, used instead of its storage and synchronized with it (spec 12).
public struct OfflineCopy: Codable, Sendable, Hashable {
    /// How to connect again to the network share that holds the vault. Without a password: macOS has it in the Keychain.
    public var remountURL: URL?

    public init(remountURL: URL? = nil) {
        self.remountURL = remountURL
    }
}

public struct ReplicationStatus: Decodable, Sendable, Equatable {
    /// Changes that the storage doesn't have yet.
    public var pending_changes: Int
    public var last_sync_ms: UInt64
    public var total_bytes: UInt64
    /// What is still to copy before every file can be read without the storage.
    public var missing_bytes: UInt64

    public init(pending_changes: Int = 0, last_sync_ms: UInt64 = 0, total_bytes: UInt64 = 0, missing_bytes: UInt64 = 0) {
        self.pending_changes = pending_changes
        self.last_sync_ms = last_sync_ms
        self.total_bytes = total_bytes
        self.missing_bytes = missing_bytes
    }
}

public struct ReplicationReport: Decodable, Sendable {
    public let sync: SyncStatus
    public let sent: Int
    /// Nothing was sent or removed: the storage looks older than before, its master key changed, or a newer version of the app
    /// changed the vault.
    public let blocked: Bool
    /// Items deleted for good on another device but changed here: they are now in the recycle bin.
    public let restored_items: Int
    /// Files with a change that can't be sent, because its content is nowhere any more.
    public let unrecoverable: [String]
    /// The storage has no unlock method that can be used any more: only the copy, which keeps its own, can still be opened.
    public let unlock_methods_lost: Bool
    public let status: ReplicationStatus
}

extension SealDriveError {
    /// The storage can't be reached now: normal for a vault with a copy.
    public var isOffline: Bool { code == "Unavailable" }
}

extension Vault {
    /// Exchanges changes with the storage. Throws if it can't be reached (`isOffline`); the vault stays usable.
    @discardableResult
    public func replicate() async throws -> ReplicationReport { try await call("replicate") }
    public func replicationStatus() async throws -> ReplicationStatus { try await call("replication_status") }
    /// Copies about `budget` bytes of the files' content. Returns what remains.
    public func downloadContent(budget: UInt64) async throws -> UInt64 { try await call("download_content", [budget]) }

    /// Gets the changes of the other devices. For a vault with a copy, also those that only the storage has, if it answers:
    /// the app sends what this process can't.
    public func refresh() async throws {
        if isOfflineCopy { _ = try? await replicate() }
        try await sync()
    }

    /// Whether what failed for lack of storage can work now.
    public func canReachContent() async -> Bool {
        guard isOfflineCopy else { return (try? await sync()) != nil }
        if (try? await replicate()) != nil { return true }
        return (try? await replicationStatus())?.missing_bytes == 0
    }
}

/// What the app shows about the copy of an unlocked vault.
public struct OfflineState: Sendable, Equatable {
    public enum Link: Sendable, Equatable {
        case connecting, connected, disconnected
        /// The user asked not to use the storage.
        case workingOffline
        /// Nothing is exchanged until the user decides.
        case paused
        case failed(String)
    }

    public var link = Link.connecting
    public var status = ReplicationStatus()

    public init(link: Link = .connecting) { self.link = link }

    public var summary: String {
        let n = status.pending_changes
        let waiting = "\(n.formatted()) \(n == 1 ? "change" : "changes") waiting"
        switch link {
        case .connecting: return "Connecting…"
        case .disconnected: return n == 0 ? "Offline" : "Offline, \(waiting)"
        case .workingOffline: return n == 0 ? "Working offline" : "Working offline, \(waiting)"
        case .paused: return n == 0 ? "Synchronization paused" : "Synchronization paused, \(waiting)"
        case .failed(let message): return "Not synchronized: \(message)"
        case .connected:
            if n > 0 { return "Sending \(n.formatted()) \(n == 1 ? "change" : "changes")…" }
            guard status.missing_bytes > 0 else { return "Up to date" }
            let size = { (b: UInt64) in Int64(clamping: b).formatted(.byteCount(style: .file)) }
            return "Copying \(size(status.total_bytes - min(status.missing_bytes, status.total_bytes))) of \(size(status.total_bytes))"
        }
    }
}

/// Changes that are only on this Mac.
public enum UnsentChanges: Sendable, Equatable {
    case none
    case some(Int)
    /// They can't be counted: there may be some.
    case unknown(String)

    /// To say before they are deleted. Nil if there are none.
    public var warning: String? {
        switch self {
        case .none: nil
        case .some(let n): "The copy on this Mac has \(n.formatted()) \(n == 1 ? "change that is" : "changes that are") not in the vault's folder yet. They are deleted with the copy."
        case .unknown(let reason): "The copy on this Mac can't be checked: \(reason) It may have changes that are not in the vault's folder yet. They are deleted with the copy."
        }
    }
}

extension VaultRegistry {
    /// What the copy of a vault and the processes that use it need. The keys are not there.
    func offlineFolder(for vaultID: String) -> URL {
        root.appendingPathComponent("offline").appendingPathComponent(vaultID)
    }

    /// The changes in the copy that the storage doesn't have yet. Works for a locked vault, and never waits for the storage.
    /// Throws when they can't be counted: that must not pass for none.
    public func pendingOfflineChanges(for vaultID: String) throws -> Int {
        try names(in: offlineFolder(for: vaultID).appendingPathComponent("copy/pending")).filter { $0.hasPrefix("logs~") }.count
    }

    /// The names in a folder; none if it doesn't exist.
    func names(in folder: URL) throws -> [String] {
        do {
            return try FileManager.default.contentsOfDirectory(atPath: folder.path)
        } catch CocoaError.fileReadNoSuchFile, CocoaError.fileNoSuchFile {
            return []
        }
    }

    /// What would be lost with the copy of a vault: the changes that its storage doesn't have, and the drafts, which are with
    /// the copy. To be read once the vault is locked, and what was being saved is.
    public func changesOnlyInCopy(of entry: VaultEntry) -> UnsentChanges {
        guard entry.offline != nil else { return .none }
        do {
            let n = try pendingOfflineChanges(for: entry.vaultID) + pendingDrafts(for: entry)
            return n == 0 ? .none : .some(n)
        } catch {
            return .unknown(error.localizedDescription)
        }
    }

    private func offlineSwitch(for vaultID: String) -> URL {
        offlineFolder(for: vaultID).appendingPathComponent("copy/offline")
    }

    /// Whether the user asked not to use the storage, even if it can be reached. The core reads this file before each use of
    /// the storage: it is also true for the Finder extension, and after a restart.
    public func isWorkingOffline(_ vaultID: String) -> Bool {
        FileManager.default.fileExists(atPath: offlineSwitch(for: vaultID).path)
    }

    public func setWorkingOffline(_ on: Bool, for vaultID: String) throws {
        let file = offlineSwitch(for: vaultID)
        if on {
            try Data().write(to: file)
        } else if isWorkingOffline(vaultID) {
            try FileManager.default.removeItem(at: file)
        }
    }

    /// Deletes the copy, with the changes that the storage doesn't have.
    public func deleteOfflineCopy(of vaultID: String) throws {
        let folder = offlineFolder(for: vaultID)
        guard FileManager.default.fileExists(atPath: folder.path) else { return }
        // Renamed first: a half-deleted copy must not be used again.
        let old = root.appendingPathComponent("offline").appendingPathComponent(".deleted-\(UUID().uuidString)")
        try FileManager.default.moveItem(at: folder, to: old)
        try FileManager.default.removeItem(at: old)
    }

    /// The space that a copy can use on this Mac.
    public var freeSpace: UInt64? {
        try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let values = try? root.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey, .volumeAvailableCapacityKey])
        // The first one counts what macOS can free, but is 0 on some volumes.
        return [values?.volumeAvailableCapacityForImportantUsage, values?.volumeAvailableCapacity.map(Int64.init)].compactMap { $0 }.max().flatMap { UInt64(exactly: $0) }
    }
}
