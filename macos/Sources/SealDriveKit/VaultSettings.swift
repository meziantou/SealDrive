import Foundation

/// The settings kept in the vault, encrypted, which apply to all its devices (docs/storage-overview.md).
public struct VaultSettings: Sendable, Equatable {
    public var name = ""
    public var compression = true
    public var compressionLevel: UInt64 = 3
    public var deduplication = true
    /// Read new data back before a file is saved.
    public var verifyWrites = false
    /// 0: forever.
    public var trashDays: UInt64 = 30
    /// 0: no limit.
    public var versionsCount: UInt64 = 20
    /// 0: no limit.
    public var versionsDays: UInt64 = 90
    public var graceDays: UInt64 = 14
    public var packSize: UInt64 = 32 << 20
    public var minLiveRatio = 0.5

    // The limits of the core (`setting_limits`), which refuses other values.
    public static let compressionLevels: ClosedRange<UInt64> = 1...19
    public static let retentionDays: ClosedRange<UInt64> = 0...36_500
    public static let versionCounts: ClosedRange<UInt64> = 0...1_000_000
    public static let gracePeriods: ClosedRange<UInt64> = 7...3650

    public init() {}

    /// Each setting with its key.
    var values: [(key: String, value: SettingValue)] {
        [
            ("vault.display_name", .text(name)),
            ("compression.enabled", .bool(compression)),
            ("compression.level", .number(compressionLevel)),
            ("dedup.enabled", .bool(deduplication)),
            ("writes.verify", .bool(verifyWrites)),
            ("trash.retention_days", .number(trashDays)),
            ("versions.max_count", .number(versionsCount)),
            ("versions.max_age_days", .number(versionsDays)),
            ("gc.grace_days", .number(graceDays)),
            ("pack.target_size", .number(packSize)),
            ("compaction.min_live_ratio", .ratio(minLiveRatio)),
        ]
    }
}

enum SettingValue: Equatable {
    case bool(Bool), number(UInt64), ratio(Double), text(String)

    var json: Any {
        switch self {
        case .bool(let v): v
        case .number(let v): v
        case .ratio(let v): v
        case .text(let v): v
        }
    }
}

extension VaultSettings: Decodable {
    private struct Key: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init(_ s: String) { stringValue = s }
        init?(stringValue: String) { self.init(stringValue) }
        init?(intValue: Int) { nil }
    }

    /// As in the core, a value that another client saved with the wrong type counts as the default one.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Key.self)
        func read<T: Decodable>(_ key: String, _ field: inout T) {
            if let v = try? c.decode(T.self, forKey: Key(key)) { field = v }
        }
        read("vault.display_name", &name)
        read("compression.enabled", &compression)
        read("compression.level", &compressionLevel)
        read("dedup.enabled", &deduplication)
        read("writes.verify", &verifyWrites)
        read("trash.retention_days", &trashDays)
        read("versions.max_count", &versionsCount)
        read("versions.max_age_days", &versionsDays)
        read("gc.grace_days", &graceDays)
        read("pack.target_size", &packSize)
        read("compaction.min_live_ratio", &minLiveRatio)
    }
}

extension Vault {
    public func settings() async throws -> VaultSettings { try await call("settings") }

    /// Saves what differs from `old` only: another device may have changed the rest meanwhile.
    public func save(_ new: VaultSettings, replacing old: VaultSettings) async throws {
        for (n, o) in zip(new.values, old.values) where n.value != o.value {
            let _: Nothing = try await call("set_setting", [n.key, n.value.json])
        }
    }
}
