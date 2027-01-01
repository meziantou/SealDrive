import CSealDrive
import CryptoKit
import Foundation

/// Where a vault's encrypted objects live.
public enum Storage: Sendable, Hashable, Codable {
    case folder(URL)
}

/// What unlocks a vault.
public enum Credential: Sendable {
    case password(String)
    case recoveryKey(String)
    /// A key bundle exported from an unlocked vault (kept in the Keychain behind Touch ID).
    case keyBundle(SecretData)
    case passkey(credentialID: Data, prfOutput: SecretData)
}

public enum OnConflict: String, Sendable {
    case fail, newVersion = "new_version", keepBoth = "keep_both", skip
}

/// What a sync found that the user must know about.
public struct SyncStatus: Decodable, Sendable, Equatable {
    /// The storage shows an older state than this device has already seen: checkpoints and maintenance are blocked.
    public let rollback_suspected: Bool
    /// The master key was changed on another device: nothing can be written until the vault is unlocked again.
    public let needs_reunlock: Bool
    /// A newer version of SealDrive has changed this vault in a way that this one doesn't know: nothing can be written
    /// until this app is updated.
    public let needs_update: Bool
    /// The vault's `sealdrive.json` is missing or damaged, and could not be written again yet.
    public let marker_missing: Bool
    public let recovery_pending: Int
    public let recovery_error: String?
    public let pending_txns: Int
    public let unreadable_logs: Int
    public let unreadable_checkpoints: Int
    public let maintenance_deferred: Bool
    public let clock_skew_devices: [String]

    public init(rollback_suspected: Bool, needs_reunlock: Bool, needs_update: Bool = false, marker_missing: Bool = false,
                recovery_pending: Int = 0, recovery_error: String? = nil, pending_txns: Int = 0, unreadable_logs: Int = 0,
                unreadable_checkpoints: Int = 0, maintenance_deferred: Bool = false, clock_skew_devices: [String] = []) {
        self.rollback_suspected = rollback_suspected
        self.needs_reunlock = needs_reunlock
        self.needs_update = needs_update
        self.marker_missing = marker_missing
        self.recovery_pending = recovery_pending
        self.recovery_error = recovery_error
        self.pending_txns = pending_txns
        self.unreadable_logs = unreadable_logs
        self.unreadable_checkpoints = unreadable_checkpoints
        self.maintenance_deferred = maintenance_deferred
        self.clock_skew_devices = clock_skew_devices
    }
}

extension SyncStatus {
    public struct Warning: Sendable, Hashable {
        /// What the user can do about it from there.
        public enum Action: Sendable { case lock, acceptRollback, confirmDate }

        public let text: String
        public let action: Action?
    }

    /// What to show above the files, the most important first. They don't depend on each other.
    public var warnings: [Warning] {
        var found: [Warning] = []
        func warn(_ text: String, _ action: Warning.Action? = nil) { found.append(Warning(text: text, action: action)) }

        if needs_reunlock {
            warn("This vault's master key was changed on another device. Nothing can be saved here until you lock the vault and unlock it with its new password.", .lock)
        }
        if needs_update {
            warn("A newer version of SealDrive has changed this vault. You can open your files, but nothing can be saved here until this app is updated.")
        }
        if rollback_suspected {
            warn("This vault looks older than last time. Your sync service may not be up to date, or the storage was restored from a backup. Maintenance is paused until you check.", .acceptRollback)
        }
        if marker_missing {
            warn("The file sealdrive.json of this vault is missing or damaged. It will be written again in a few minutes. If this message stays, check that files can be created where the vault is.")
        }
        if recovery_pending > 0 || recovery_error != nil {
            let pending = recovery_pending > 0 ? "\(recovery_pending) interrupted save(s) pending on this Mac. " : ""
            let error = recovery_error.map { " \($0)" } ?? ""
            warn("\(pending)Keep your source files and local app data. Restore missing objects from backup; sync will retry.\(error)")
        }
        if pending_txns > 0 || unreadable_logs > 0 || unreadable_checkpoints > 0 {
            warn("Some changes haven't arrived or couldn't be read. Files may be missing from this view.")
        }
        if maintenance_deferred {
            warn("Automatic deletion is paused, because this vault was not used here for a while. If this Mac's date is right, it can resume now.", .confirmDate)
        } else if !clock_skew_devices.isEmpty {
            warn("Some changes are dated in the future. Check the clocks on your devices.")
        }
        return found
    }
}

public struct SealDriveError: Error, Sendable, Equatable, LocalizedError {
    public let code: String
    public let message: String
    /// The change failed, but is kept on this Mac and may still be applied at the next sync: made again, it could be there
    /// twice.
    public let outcomeUnknown: Bool
    public var errorDescription: String? { message }

    package init(code: String, message: String, outcomeUnknown: Bool = false) {
        (self.code, self.message, self.outcomeUnknown) = (code, message, outcomeUnknown)
    }

    package init(notFound name: String) { self.init(code: "NotFound", message: "\(name) was deleted") }

    /// For the opening of a vault that this Mac knows: its storage can't be reached now, and may be later. Its folder is
    /// "not found" while its drive is not connected.
    public var isMissingStorage: Bool { ["NotFound", "Unavailable", "Storage", "ContentPending"].contains(code) }
}

public struct NodeInfo: Codable, Sendable, Hashable, Identifiable {
    public let id: String
    public let parent: String
    public let kind: String
    public let name: String
    public let size: UInt64
    public let mtime: Int64?
    public let created_ms: UInt64
    public let modified_ms: UInt64
    public let version: String?
    /// Versions kept, with the current one. 0 for a folder.
    public let versions: UInt64
    public let flags: UInt32
    public let state: String
    public var isFolder: Bool { kind == "folder" }
    public var hasVersionConflict: Bool { flags & 8 != 0 }

    /// The file as it was in one of its versions: what reads or exports the result gets the content of that version.
    public func at(_ v: VersionInfo) -> NodeInfo {
        NodeInfo(id: id, parent: parent, kind: kind, name: name, size: v.size, mtime: nil, created_ms: created_ms, modified_ms: v.created_ms,
                 version: v.id, versions: versions, flags: flags, state: state)
    }
}

extension NodeInfo {
    /// Of the folder that has everything.
    static let rootID = String(repeating: "0", count: 32)

    /// Changes with the name, the folder or the date. For Finder, which refuses more than 128 bytes: a name can be longer.
    package var metadataVersion: Data { Data(SHA256.hash(data: Data("\(name)|\(parent)|\(modified_ms)".utf8))) }
}

/// A file changed on two devices at the same time, and its path.
public struct VersionConflict: Codable, Sendable, Hashable, Identifiable {
    public let node: NodeInfo
    public let path: String
    public var id: String { node.id }
}

/// An item found by a search, and its path.
public struct SearchResult: Codable, Sendable, Hashable, Identifiable {
    public let node: NodeInfo
    public let path: String
    public var id: String { node.id }

    /// The path of the folder it is in, without the first "/": empty for the root of the vault.
    public var folder: String { path.split(separator: "/").dropLast().joined(separator: "/") }

    /// Without the items in a folder that is also in `results`, however deep.
    public static func topmost(_ results: [SearchResult]) -> [SearchResult] {
        let folders = results.filter(\.node.isFolder).map { $0.path + "/" }
        return results.filter { r in !folders.contains { r.path.hasPrefix($0) } }
    }
}

public struct TrashItem: Codable, Sendable, Hashable, Identifiable {
    public let id: String
    public let kind: String
    public let name: String
    public let original_path: String
    public let trashed_ms: UInt64
    public let size_estimate: UInt64
}

public struct VersionInfo: Codable, Sendable, Hashable, Identifiable {
    public let id: String
    public let size: UInt64
    public let created_ms: UInt64
    public let device_name: String
    public let current: Bool
    public let conflict: Bool
}

public struct SlotInfo: Codable, Sendable, Hashable, Identifiable {
    public let id: String
    public let kind: String
    public let label: String?
}

public struct VaultInfo: Codable, Sendable {
    /// Nil when the vault has lost its `sealdrive.json`: only its password or its recovery key tells it (`identify`).
    public let vault_id: String?
    public let label: String?
    public let slots: [SlotInfo]
}

public struct VerifyReport: Codable, Sendable {
    public let ok: Bool
    public let full: Bool
    public let incomplete: Bool
    public let recovery_pending: Int
    public let recovery_error: String?
    public let rollback_suspected: Bool
    public let needs_reunlock: Bool
    /// What a newer version of SealDrive wrote was not checked.
    public let needs_update: Bool
    /// The vault's `sealdrive.json` is missing or damaged, and could not be written again.
    public let marker_missing: Bool
    public let unreadable_logs: Int
    public let unreadable_checkpoints: Int
    public let pending_transactions: Int
    public let packs_checked: Int
    public let blobs_checked: Int
    public let missing_packs: [String]
    public let size_mismatches: [String]
    public let damaged_blobs: [String]
    /// The paths of the files that can't be read any more, in whole or in part.
    public let damaged_files: [String]
    /// Objects that were damaged in this Mac's offline copy only, and that the storage has replaced.
    public let copy_repaired: Int
    /// Those that the storage could not replace.
    public let copy_damaged: Int
    /// What can no longer open the vault ("password", "recovery key"), because its file is damaged, or is gone.
    public let damaged_unlock_methods: [String]
    public let missing_unlock_methods: [String]
    /// Added by an older version, or by a device that has not finished: nothing says what their file must be.
    public let unchecked_unlock_methods: Int
}

extension VerifyReport {
    /// What to tell the user about the ways to open the vault. Nil if they are all fine.
    public var unlockMethodsMessage: String? {
        func sentence(_ kinds: [String], _ problem: String) -> String? {
            kinds.isEmpty ? nil : "These unlock methods \(problem) and no longer open the vault: \(kinds.joined(separator: ", "))."
        }
        let lost = [sentence(damaged_unlock_methods, "are damaged"), sentence(missing_unlock_methods, "are missing")].compactMap { $0 }
        if !lost.isEmpty { return (lost + ["Restore the “keys” folder of the vault from a backup, or add new ones with the Windows app or the command line."]).joined(separator: " ") }
        return unchecked_unlock_methods == 0 ? nil : "\(unchecked_unlock_methods) unlock method(s) could not be checked: they were added by an older version."
    }
}

/// How hard a new password is to guess.
public struct PasswordStrength: Decodable, Sendable, Equatable {
    /// Whether it is accepted.
    public let ok: Bool
    /// From 0 (refused) to 4 (strong).
    public let score: Int
    /// What the user can do, unless it is strong.
    public let hint: String?

    public init(of password: String) {
        let none = PasswordStrength(ok: false, score: 0, hint: nil)
        self = (try? withUTF8(password) { try take(sd_password_strength($0, $1)) }) ?? none
    }

    private init(ok: Bool, score: Int, hint: String?) { (self.ok, self.score, self.hint) = (ok, score, hint) }
}

/// Asks for some words of a recovery key that was just shown: whoever didn't write it down finds out now, and not on the day
/// when the password is lost.
public struct RecoveryKeyCheck: Sendable {
    private let words: [Substring]
    /// Three different ones, from 1.
    public let positions: [Int]

    public init(_ recoveryKey: String) {
        words = recoveryKey.split(separator: " ")
        positions = words.indices.shuffled().prefix(3).map { $0 + 1 }.sorted()
    }

    /// Whether these are the words at `positions`.
    public func accepts(_ typed: [String]) -> Bool {
        typed.count == positions.count && zip(typed, positions).allSatisfy {
            $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == words[$1 - 1]
        }
    }
}

/// What to do with an item whose name is taken where it goes.
public enum NameClashAnswer: Sendable, Equatable {
    /// Takes the place of this item. A file added over a file becomes its new version; else the item goes to the recycle bin.
    case replace(NodeInfo)
    /// Adds a number to the name of the new item.
    case keepBoth
    case skip
}

// MARK: - FFI plumbing

private struct Envelope<T: Decodable>: Decodable {
    let ok: T?
    let error: ErrorBody?
    struct ErrorBody: Decodable {
        let code: String
        let message: String
        let outcome_unknown: Bool?
    }
}

/// Decodes a JSON reply from the core and frees it.
func take<T: Decodable>(_ p: UnsafeMutablePointer<CChar>?, as: T.Type = T.self) throws -> T {
    guard let p else { throw SealDriveError(code: "Error", message: "no reply") }
    defer { sd_string_free(p) }
    let data = Data(bytes: p, count: strlen(p))
    let env = try JSONDecoder().decode(Envelope<T>.self, from: data)
    if let e = env.error { throw SealDriveError(code: e.code, message: e.message, outcomeUnknown: e.outcome_unknown == true) }
    if let v = env.ok { return v }
    // `{"ok": null}` for calls without a result.
    if let n = Nothing() as? T { return n }
    throw SealDriveError(code: "Error", message: "missing result")
}

/// The result type of calls that return nothing.
public struct Nothing: Decodable, Sendable {
    public init() {}
    public init(from decoder: Decoder) throws {}
}

func json(_ value: Any) -> String {
    let data = try! JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed])
    return String(decoding: data, as: UTF8.self)
}

/// Gives the UTF-8 bytes of a password to the core. A Swift string can't be erased, but this makes no copy of its own.
func withUTF8<T>(_ s: String, _ body: (UnsafePointer<UInt8>?, UInt64) throws -> T) rethrows -> T {
    var s = s
    return try s.withUTF8 { try body($0.baseAddress, UInt64($0.count)) }
}

extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}

private final class Transfer: @unchecked Sendable {
    let handle = sd_transfer_new()!
    deinit { sd_transfer_free(handle) }
}

/// A long call of the core on a file. It is cancelled with the task that waits for it, and moves `progress`.
private func transferring<T: Sendable>(_ progress: Progress?, _ f: @escaping @Sendable (OpaquePointer) throws -> T) async throws -> T {
    let transfer = Transfer()
    let following = progress.map { progress in
        Task {
            while !Task.isCancelled {
                progress.completedUnitCount = min(Int64(clamping: sd_transfer_done(transfer.handle)), progress.totalUnitCount)
                try? await Task.sleep(for: .milliseconds(200))
            }
        }
    }
    defer { following?.cancel() }
    return try await withTaskCancellationHandler {
        try await blocking { try f(transfer.handle) }
    } onCancel: {
        sd_transfer_cancel(transfer.handle)
    }
}

/// Runs blocking core calls off the caller's thread.
func blocking<T: Sendable>(_ f: @escaping @Sendable () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { cont in
        DispatchQueue.global(qos: .userInitiated).async {
            cont.resume(with: Result { try f() })
        }
    }
}

// MARK: - Connection

/// A vault's storage and this device's state (device identity, journal).
public struct Connection: Sendable {
    public var storage: Storage
    public var stateDirectory: URL
    public var deviceName: String
    /// The folder of a full copy of the vault, used instead of the storage.
    public var offlineDirectory: URL?

    public init(storage: Storage, stateDirectory: URL, deviceName: String = Host.current().localizedName ?? "Mac", offlineDirectory: URL? = nil) {
        self.storage = storage
        self.stateDirectory = stateDirectory
        self.deviceName = deviceName
        self.offlineDirectory = offlineDirectory
    }

    var configJSON: String {
        let s = switch storage {
        case .folder(let url): ["kind": "folder", "path": url.path]
        }
        return json(["storage": s, "state_dir": stateDirectory.path, "device_name": deviceName, "offline_dir": offlineDirectory?.path ?? ""])
    }

    /// Reads the vault's public information (no key needed).
    public func probe() async throws -> VaultInfo {
        let cfg = configJSON
        return try await blocking { try take(sd_vault_probe(cfg)) }
    }

    /// The ID of a vault that has lost its `sealdrive.json`, for which `probe` has none. Takes as long as `unlock`, and
    /// changes nothing.
    public func identify(_ credential: Credential) async throws -> String {
        let cfg = configJSON
        struct Identified: Decodable { let vault_id: String }
        return try await blocking {
            let found: Identified = try credential.withSecret { try take(sd_vault_identify(cfg, $0, $1, $2)) }
            return found.vault_id
        }
    }

    /// Creates a vault; returns it unlocked, and the recovery key when asked for.
    public func create(name: String, password: String, recoveryKey: Bool = true, publicLabel: String? = nil, dedup: Bool = true) async throws -> CreatedVault {
        let cfg = configJSON
        let opts = json(["name": name, "recovery_key": recoveryKey, "label": publicLabel ?? "", "dedup": dedup])
        struct Created: Decodable { let vault_id: String; let problem: String? }
        return try await blocking {
            var handle: OpaquePointer?
            var phrase: OpaquePointer?
            let r: Created = try withUTF8(password) { try take(sd_vault_create_secret(cfg, opts, $0, $1, &phrase, &handle)) }
            let recoveryKey = takeSecret(phrase) { String(decoding: $0, as: UTF8.self) }
            return CreatedVault(vault: Vault(handle: handle!), vaultID: r.vault_id, recoveryKey: recoveryKey, problem: r.problem)
        }
    }

    public func unlock(_ credential: Credential) async throws -> Vault {
        let cfg = configJSON
        let isOfflineCopy = offlineDirectory != nil
        struct Unlocked: Decodable { let vault_id: String }
        return try await blocking {
            var handle: OpaquePointer?
            let _: Unlocked = try credential.withSecret { try take(sd_vault_unlock_secret(cfg, $0, $1, $2, &handle)) }
            return Vault(handle: handle!, isOfflineCopy: isOfflineCopy)
        }
    }
}

private extension Credential {
    /// Gives the core what kind of credential this is, in JSON, and its secret.
    func withSecret<T>(_ body: (String, UnsafePointer<UInt8>?, UInt64) throws -> T) rethrows -> T {
        func give(_ secret: SecretData, _ kind: [String: String]) throws -> T {
            try secret.withUnsafeBytes { try body(json(kind), $0.bindMemory(to: UInt8.self).baseAddress, UInt64($0.count)) }
        }
        return switch self {
        case .password(let p): try withUTF8(p) { try body(json(["kind": "password"]), $0, $1) }
        case .recoveryKey(let r): try withUTF8(r) { try body(json(["kind": "recovery"]), $0, $1) }
        case .keyBundle(let b): try give(b, ["kind": "key_bundle"])
        case .passkey(let id, let prf): try give(prf, ["kind": "passkey", "credential_id": id.hex])
        }
    }
}

/// A vault that was just created.
public struct CreatedVault: Sendable {
    /// The vault, unlocked.
    public let vault: Vault
    public let vaultID: String
    /// To show the user once, whatever happens next: nothing else can open the vault without the password.
    public let recoveryKey: String?
    /// What could not be saved once the vault existed: its name, its settings or its label.
    public let problem: String?
}

// MARK: - Vault

/// An unlocked vault. Locking (`lockVault()` or deinit) erases its keys from memory.
///
/// Calls run concurrently on the native handle (the core is thread-safe). `lock` only guards the bookkeeping,
/// never a whole call, so locking returns at once even while a long import runs: the handle is freed when the
/// last call in flight returns.
public final class Vault: @unchecked Sendable {
    private let lock = NSLock()
    private let changeSession = UUID()
    private var handle: OpaquePointer?
    private var inFlight = 0
    private var pendingFree: OpaquePointer?

    /// Whether this session uses a copy on this Mac instead of the storage.
    public let isOfflineCopy: Bool

    init(handle: OpaquePointer, isOfflineCopy: Bool = false) {
        self.handle = handle
        self.isOfflineCopy = isOfflineCopy
    }

    deinit { lockVault() }

    /// Erases the keys. Later calls fail with code "Locked"; calls already running finish first.
    public func lockVault() {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { return }
        handle = nil
        if inFlight == 0 { sd_vault_free(h) } else { pendingFree = h }
    }

    public var isLocked: Bool {
        lock.lock()
        defer { lock.unlock() }
        return handle == nil
    }

    func withHandle<T>(_ f: (OpaquePointer) throws -> T) throws -> T {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            throw SealDriveError(code: "Locked", message: "the vault is locked")
        }
        inFlight += 1
        lock.unlock()
        defer {
            lock.lock()
            inFlight -= 1
            if inFlight == 0, let p = pendingFree {
                pendingFree = nil
                sd_vault_free(p)
            }
            lock.unlock()
        }
        return try f(h)
    }

    /// Calls a core method (see sealdrive-ffi `call`).
    public func call<T: Decodable & Sendable>(_ method: String, _ args: [Any] = [], as: T.Type = T.self) async throws -> T {
        let a = json(args)
        return try await blocking { [self] in try withHandle { h in try take(sd_vault_call(h, method, a)) } }
    }

    // Typed helpers.
    @discardableResult
    public func sync() async throws -> SyncStatus { try await call("sync") }
    /// Accepts the state the storage shows after a suspected rollback (a restored backup, for example).
    public func acceptRollback() async throws { let _: Nothing = try await call("accept_rollback") }
    /// The user says that this Mac's date is right: old data can be deleted without waiting for another grace period.
    public func confirmDate() async throws { let _: Nothing = try await call("confirm_date") }
    public func changeCounter() async throws -> UInt64 { try await call("change_counter") }
    /// The counter restarts with the engine. All Finder enumerators for this handle share the same namespace.
    package func changeAnchor() async throws -> Data {
        let counter = try await changeCounter()
        return Data("\(changeSession):\(counter)".utf8)
    }
    public func displayName() async throws -> String { try await call("display_name") }
    public func list(_ folder: String = "") async throws -> [NodeInfo] { try await call("list", [folder]) }
    /// The most results that a search gives: the core stops there.
    public static let searchLimit = 500
    /// The files and folders of the whole vault, except the recycle bin, whose name contains `text` or, if it has a `*` or
    /// a `?`, whose whole name it matches. Without regard to case and accents.
    public func search(_ text: String) async throws -> [SearchResult] { try await call("search", [text]) }
    /// The folders that contain `node`, outermost first.
    public func folders(above node: NodeInfo) async throws -> [NodeInfo] {
        var found: [NodeInfo] = []
        var next = node.parent
        // The ID of the root only has zeros.
        while next.contains(where: { $0 != "0" }) {
            let folder = try await stat(next)
            found.insert(folder, at: 0)
            next = folder.parent
        }
        return found
    }
    public func stat(_ node: String) async throws -> NodeInfo { try await call("stat", [node]) }
    public func resolvePath(_ path: String) async throws -> String { try await call("resolve_path", [path]) }
    public func createFolder(in parent: String, name: String) async throws -> String { try await call("create_folder", [parent, name]) }
    public func rename(_ node: String, to name: String) async throws { let _: Nothing = try await call("rename", [node, name]) }
    public func move(_ node: String, to parent: String, name: String? = nil) async throws {
        let _: Nothing = try await call("move", name.map { [node, parent, $0] } ?? [node, parent])
    }
    /// Copies a file, or a folder with all it contains, without their older versions. Their content is not written again. If the
    /// name is taken, adds a number to it. Returns the new item.
    @discardableResult
    public func copy(_ node: String, to parent: String) async throws -> String { try await call("copy", [node, parent]) }
    public func trash(_ nodes: [String]) async throws { let _: Nothing = try await call("trash", [nodes]) }
    public func listTrash() async throws -> [TrashItem] { try await call("list_trash") }
    public func restore(_ node: String) async throws { let _: Nothing = try await call("restore", [node]) }
    public func emptyTrash() async throws -> Int { try await call("empty_trash") }
    public func versions(_ node: String) async throws -> [VersionInfo] { try await call("versions", [node]) }
    /// Makes an old version the current one, as a new version: the others are kept.
    public func restoreVersion(_ version: String, of node: String) async throws { let _: Nothing = try await call("restore_version", [node, version]) }
    /// Deletes an old version for good.
    public func deleteVersion(_ version: String, of node: String) async throws { let _: Nothing = try await call("delete_version", [node, version]) }
    /// The files with a version conflict in the whole vault, except the recycle bin.
    public func versionConflicts() async throws -> [VersionConflict] { try await call("version_conflicts") }
    public func resolveConflict(_ node: String, keep version: String) async throws { let _: Nothing = try await call("resolve_conflict", [node, version]) }
    public func keySlots() async throws -> [SlotInfo] { try await call("key_slots") }
    public func verify(full: Bool) async throws -> VerifyReport { try await call("verify", [full]) }
    public func maintenance() async throws { let _: AnyDecodable = try await call("maintenance") }
    public func automaticMaintenance() async throws { let _: Nothing = try await call("automatic_maintenance") }

    /// The vault's keys, for the Keychain (Touch ID) unlock. Store it only behind biometry.
    public func exportKeyBundle() async throws -> SecretData {
        try await blocking { [self] in
            try withHandle { h in
                var bundle: OpaquePointer?
                let _: Nothing = try take(sd_vault_export_key_bundle(h, &bundle))
                return takeSecret(bundle) { SecretData(copying: $0) }!
            }
        }
    }

    /// Encrypts a local file into the vault. Returns the node ID ("" when skipped).
    @discardableResult
    public func importFile(_ source: URL, into parent: String, name: String? = nil, onConflict: OnConflict = .fail, progress: Progress? = nil) async throws -> String {
        let n = name ?? source.lastPathComponent
        return try await transferring(progress) { [self] transfer in
            try withHandle { h in try take(sd_vault_import_file(h, parent, n, source.path, onConflict.rawValue, transfer)) }
        }
    }

    /// Creates a folder. If the name is taken, adds a number to it.
    public func createFolderKeepingBoth(in parent: String, name: String) async throws -> String {
        var n = 0
        while true {
            do {
                return try await createFolder(in: parent, name: n == 0 ? name : "\(name) (\(n))")
            } catch let e as SealDriveError where e.code == "NameConflict" {
                n += 1
            }
        }
    }

    /// The items of the folder `parent` that have one of these names, by name. Names that differ only by their case, or by
    /// how their accents are encoded, are the same.
    public func items(named names: [String], in parent: String) async throws -> [String: NodeInfo] {
        let key = { (s: String) in s.precomposedStringWithCanonicalMapping.folding(options: .caseInsensitive, locale: nil) }
        let taken = Dictionary(try await list(parent).map { (key($0.name), $0) }, uniquingKeysWith: { a, _ in a })
        return Dictionary(names.compactMap { n in taken[key(n)].map { (n, $0) } }, uniquingKeysWith: { a, _ in a })
    }

    /// Puts `node` in the place of `old`, which goes to the recycle bin. Last: until then, nothing is lost if `node` can't
    /// be saved.
    func substitute(_ node: String, for old: NodeInfo, name: String) async throws {
        try await trash([old.id])
        try await rename(node, to: name)
    }

    /// Moves a file or folder to another folder, in the place of `old`, which goes to the recycle bin.
    public func move(_ node: String, to parent: String, replacing old: NodeInfo) async throws {
        let name = try await stat(node).name
        try await moveKeepingBoth(node, to: parent)
        try await substitute(node, for: old, name: name)
    }

    /// Copies a file or folder to another folder, in the place of `old`, which goes to the recycle bin.
    /// Returns the new item.
    @discardableResult
    public func copy(_ node: String, to parent: String, replacing old: NodeInfo) async throws -> String {
        let name = try await stat(node).name
        let new = try await copy(node, to: parent)
        try await substitute(new, for: old, name: name)
        return new
    }

    /// Moves a file or folder to another folder. If its name is taken there, adds a number to it. Does nothing if it is
    /// already there.
    public func moveKeepingBoth(_ node: String, to parent: String) async throws {
        let item = try await stat(node)
        // The root has several names ("" and its ID): compare with the content, not with the parent.
        if try await list(parent).contains(where: { $0.id == item.id }) { return }
        let ext = item.isFolder ? "" : (item.name as NSString).pathExtension
        let base = ext.isEmpty ? item.name : (item.name as NSString).deletingPathExtension
        var n = 0
        while true {
            do {
                return try await move(node, to: parent, name: n == 0 ? nil : "\(base) (\(n))" + (ext.isEmpty ? "" : ".\(ext)"))
            } catch let e as SealDriveError where e.code == "NameConflict" {
                n += 1
            }
        }
    }

    /// Encrypts a local file as a new version of the file `node`, wherever it now is.
    /// `baseVersion` is the version the content was edited from (nil: the current one): if another device added a
    /// version since, the two become a version conflict instead of one silently replacing the other.
    @discardableResult
    public func importVersion(_ source: URL, of node: String, baseVersion: String?, progress: Progress? = nil) async throws -> String {
        try await transferring(progress) { [self] transfer in
            try withHandle { h in try take(sd_vault_import_version(h, node, baseVersion ?? "", source.path, transfer)) }
        }
    }

    /// Saves the new content of a file that was edited elsewhere. If the file was deleted meanwhile, on another device or here,
    /// the content becomes a new file named `name` in `parent`, or in the root folder if that one is gone too: the user has just
    /// saved it, and it is nowhere else. Returns the ID of the file that has it.
    package func saveEdited(_ source: URL, of node: String, baseVersion: String?, name: String, in parent: String, progress: Progress? = nil) async throws -> String {
        func exists(_ id: String) async throws -> Bool {
            do {
                // An item in a deleted folder is still "active" itself.
                var n = try await stat(id)
                while n.state == "active" {
                    if n.parent.isEmpty || n.parent.allSatisfy({ $0 == "0" }) { return true }
                    n = try await stat(n.parent)
                }
                return false
            } catch let e as SealDriveError where e.code == "NotFound" {
                return false
            }
        }
        if try await exists(node) {
            do {
                return try await importVersion(source, of: node, baseVersion: baseVersion, progress: progress)
            } catch let e as SealDriveError where e.code == "NotFound" {}
        }
        let isRoot = parent.allSatisfy { $0 == "0" }
        let folder = if isRoot { "" } else { try await exists(parent) ? parent : "" }
        return try await importFile(source, into: folder, name: name, onConflict: .keepBoth, progress: progress)
    }

    /// As `importVersion`, for a content in memory: no decrypted copy is written to the disk. Returns the new version.
    @discardableResult
    public func writeVersion(_ content: Data, of node: String, baseVersion: String?) async throws -> String {
        struct Written: Decodable { let version: String }
        return try await blocking { [self] in
            try withHandle { h in
                let r: Written = try content.withUnsafeBytes {
                    try take(sd_vault_write_version(h, node, baseVersion ?? "", $0.bindMemory(to: UInt8.self).baseAddress, UInt64($0.count)))
                }
                return r.version
            }
        }
    }

    /// Decrypts the content described by `snapshot`, or only its first `limit` bytes, in memory.
    public func read(_ snapshot: NodeInfo, limit: Int) async throws -> Data {
        guard !snapshot.isFolder, let version = snapshot.version, !version.isEmpty else {
            throw SealDriveError(code: "NotFound", message: "the item has no file version")
        }
        return try await blocking { [self] in
            try withHandle { h in
                var reader: OpaquePointer?
                let size: UInt64 = try take(sd_vault_open_read(h, snapshot.id, version, &reader))
                guard let reader else { throw SealDriveError(code: "Error", message: "no reader") }
                defer { sd_reader_free(reader) }
                let wanted = Int(min(size, UInt64(limit)))
                var data = Data(count: wanted)
                let read: UInt64 = wanted == 0 ? 0 : try data.withUnsafeMutableBytes {
                    try take(sd_reader_read(reader, 0, $0.bindMemory(to: UInt8.self).baseAddress, UInt64(wanted)))
                }
                guard size == snapshot.size, read == UInt64(wanted) else {
                    throw SealDriveError(code: "Integrity", message: "\(snapshot.name): short read")
                }
                return data
            }
        }
    }

    /// Decrypts a file to `destination` (written to a temporary file, then renamed). Returns its size.
    @discardableResult
    public func exportFile(_ node: String, version: String? = nil, to destination: URL, progress: Progress? = nil) async throws -> UInt64 {
        try await transferring(progress) { [self] transfer in
            try withHandle { h in try take(sd_vault_export_file(h, node, version ?? "", destination.path, transfer)) }
        }
    }

    /// Export exactly the contents described by `snapshot`, even if a sync has changed the current version.
    @discardableResult
    package func exportFile(_ snapshot: NodeInfo, to destination: URL, progress: Progress? = nil) async throws -> UInt64 {
        guard let version = snapshot.version, !version.isEmpty else {
            throw SealDriveError(code: "NotFound", message: "the item has no file version")
        }
        let size = try await exportFile(snapshot.id, version: version, to: destination, progress: progress)
        // A decrypted copy shorter (or longer) than the version must never be given as the file's content.
        let written = (try? FileManager.default.attributesOfItem(atPath: destination.path)[.size] as? NSNumber)?.uint64Value
        guard size == snapshot.size, written == snapshot.size else {
            try? FileManager.default.removeItem(at: destination)
            throw SealDriveError(code: "Integrity", message: "\(snapshot.name): \(written ?? size) bytes were decrypted instead of \(snapshot.size)")
        }
        return size
    }

    /// Decrypts a file, or a folder with all it contains, to `destination`, which must not exist.
    /// Throws at the first item that fails, and leaves nothing: a folder with missing files must not look complete.
    public func exportItem(_ item: NodeInfo, to destination: URL) async throws {
        guard item.isFolder else {
            try await exportFile(item, to: destination)
            return
        }
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: false)
        do {
            for child in try await list(item.id) {
                // Names come from the vault, which other devices write: never outside of `destination`.
                guard !["", ".", ".."].contains(child.name), !child.name.contains("/") else {
                    throw SealDriveError(code: "InvalidArgument", message: "invalid name: \(child.name)")
                }
                try await exportItem(child, to: destination.appendingPathComponent(child.name))
            }
        } catch {
            try? FileManager.default.removeItem(at: destination)
            throw error
        }
    }

    /// Whether the local file `file` has exactly the content of the version described by `snapshot`. Reads both by parts.
    package func contentEquals(_ snapshot: NodeInfo, file: URL) async throws -> Bool {
        guard !snapshot.isFolder, let version = snapshot.version, !version.isEmpty else { return false }
        return try await blocking { [self] in
            try withHandle { h in
                let local = try FileHandle(forReadingFrom: file)
                defer { try? local.close() }
                guard try local.seekToEnd() == snapshot.size else { return false }
                try local.seek(toOffset: 0)
                var reader: OpaquePointer?
                let size: UInt64 = try take(sd_vault_open_read(h, snapshot.id, version, &reader))
                guard let reader else { throw SealDriveError(code: "Error", message: "no reader") }
                defer { sd_reader_free(reader) }
                guard size == snapshot.size else { return false }
                let chunk = 1 << 20
                var buffer = [UInt8](repeating: 0, count: chunk)
                var offset: UInt64 = 0
                while offset < size {
                    let want = Int(min(UInt64(chunk), size - offset))
                    let n: UInt64 = try buffer.withUnsafeMutableBufferPointer { try take(sd_reader_read(reader, offset, $0.baseAddress, UInt64(want))) }
                    guard n == UInt64(want) else { throw SealDriveError(code: "Integrity", message: "\(snapshot.name): short read") }
                    guard let theirs = try local.read(upToCount: want), theirs.count == want,
                          theirs.elementsEqual(buffer[0..<want]) else { return false }
                    offset += UInt64(want)
                }
                return true
            }
        }
    }
}

/// Opens a vault at the first use, for a process that nobody unlocks by hand (the Finder extension). A failure is not
/// kept: the next use tries again.
public actor VaultOpener {
    private let open: @Sendable () async throws -> Vault
    private var opening: Task<Vault, Error>?
    private var closed = false

    public init(_ open: @escaping @Sendable () async throws -> Vault) {
        self.open = open
    }

    public func vault() async throws -> Vault {
        if closed { throw SealDriveError(code: "Locked", message: "the vault is locked") }
        let task = opening ?? Task { [open] in try await open() }
        opening = task
        do {
            return try await task.value
        } catch {
            // Unless another caller is already trying again.
            if opening == task { opening = nil }
            throw error
        }
    }

    /// Locks the vault for good, even one that is being opened.
    public func close() async {
        closed = true
        await lock()
    }

    /// Locks the vault, even one that is being opened. The next use opens it again, if it can.
    public func lock() async {
        guard let task = opening else { return }
        opening = nil
        task.cancel()
        if let vault = try? await task.value { vault.lockVault() }
    }
}

/// Decodes any JSON value (for results the wrapper ignores).
public struct AnyDecodable: Decodable, Sendable {
    public init(from decoder: Decoder) throws {}
}
