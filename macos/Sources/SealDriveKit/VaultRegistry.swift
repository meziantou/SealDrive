import Foundation
import Security

/// The vaults this Mac knows about, shared by the app and its File Provider extension through the
/// app group container. Holds no key: only where each vault is stored.
public struct VaultEntry: Codable, Sendable, Hashable, Identifiable {
    public var id: String { vaultID }
    public var vaultID: String
    public var name: String
    public var storage: Storage
    /// Nil if this Mac has no copy of the vault.
    public var offline: OfflineCopy?

    public init(vaultID: String, name: String, storage: Storage, offline: OfflineCopy? = nil) {
        self.vaultID = vaultID
        self.name = name
        self.storage = storage
        self.offline = offline
    }
}

public struct VaultRegistry: Sendable {
    public let root: URL

    /// `root` is the app group container (or Application Support when the app isn't in the group).
    public init(root: URL) {
        self.root = root
    }

    public static var `default`: VaultRegistry {
        // An app outside of the group (ad hoc signature, `swift run`) also gets a URL, but macOS denies access to it.
        let group = isInGroup ? FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupID) : nil
        let base = group ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("SealDrive")
        return VaultRegistry(root: base)
    }

    private static let groupID = "group.net.meziantou.sealdrive"

    private static var isInGroup: Bool {
        guard let task = SecTaskCreateFromSelf(nil) else { return false }
        let groups = SecTaskCopyValueForEntitlement(task, "com.apple.security.application-groups" as CFString, nil) as? [String]
        return groups?.contains(groupID) == true
    }

    var file: URL { root.appendingPathComponent("vaults.json") }

    /// The vaults in the list; none if there is no list yet. Throws if it can't be read (damaged, or saved by a newer
    /// version of the app): it must not be taken for an empty one, and replaced (`setAside`).
    public func load() throws -> [VaultEntry] {
        let data: Data
        do {
            data = try Data(contentsOf: file)
        } catch CocoaError.fileReadNoSuchFile {
            return []
        }
        return try JSONDecoder().decode([VaultEntry].self, from: data)
    }

    /// Renames a list that can't be read, so that a new one can be saved: it still says where the vaults are.
    public func setAside() throws -> URL {
        let kept = root.appendingPathComponent("vaults (unreadable \(UUID().uuidString.prefix(8))).json")
        try FileManager.default.moveItem(at: file, to: kept)
        return kept
    }

    public func save(_ entries: [VaultEntry]) throws {
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        // Written to a temporary file then renamed (atomic): never a half-written list.
        try JSONEncoder().encode(entries).write(to: file, options: .atomic)
    }

    /// Per-vault device state (device ID, journal), private to this Mac. Each process that writes to a vault
    /// needs its own (`role`): the app and the Finder extension are two devices of the vault, never one
    /// device identity shared by two writers.
    public func stateDirectory(for vaultID: String, role: String = "app") -> URL {
        root.appendingPathComponent("state").appendingPathComponent(vaultID).appendingPathComponent(role)
    }

    public func connection(for entry: VaultEntry, role: String = "app", deviceName: String = Host.current().localizedName ?? "Mac") -> Connection {
        guard entry.offline != nil else {
            return Connection(storage: entry.storage, stateDirectory: stateDirectory(for: entry.vaultID, role: role), deviceName: deviceName)
        }
        // The state goes with the copy: used without it, it would tell that changes were lost.
        let folder = offlineFolder(for: entry.vaultID)
        return Connection(storage: entry.storage, stateDirectory: folder.appendingPathComponent("state").appendingPathComponent(role), deviceName: deviceName,
                          offlineDirectory: folder.appendingPathComponent("copy"))
    }
}
