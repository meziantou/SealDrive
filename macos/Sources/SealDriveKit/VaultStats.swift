/// What a vault contains, and the space it takes.
public struct VaultStats: Decodable, Sendable, Equatable {
    public let files: UInt64
    public let folders: UInt64
    public let logical_bytes: UInt64
    /// Items deleted together, a folder with its content for example, count as one.
    public let trash_items: UInt64
    public let trash_bytes: UInt64
    /// Also those of the items in the recycle bin.
    public let history_versions: UInt64
    public let history_bytes: UInt64
    public let stored_bytes: UInt64
    /// Part of `stored_bytes`: no longer used, and deleted after a delay.
    public let condemned_bytes: UInt64
    public let devices: UInt64

    /// The size of every version kept, before compression and deduplication.
    public var contentBytes: UInt64 { logical_bytes + trash_bytes + history_bytes }

    /// What compression and deduplication save, or nil if they save less than encryption adds.
    public var savedBytes: UInt64? {
        let used = stored_bytes - min(condemned_bytes, stored_bytes)
        return contentBytes > used ? contentBytes - used : nil
    }
}

extension Vault {
    public func stats() async throws -> VaultStats { try await call("stats") }
    /// The size of files, and of folders with all they contain. "" is the whole vault.
    public func totalSize(of nodes: [String]) async throws -> UInt64 { try await call("total_size", [nodes]) }
}
