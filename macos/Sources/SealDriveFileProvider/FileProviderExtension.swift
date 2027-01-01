import SealDriveKit
@preconcurrency import FileProvider
import Foundation
import UniformTypeIdentifiers

// The Finder integration (spec 12 §4): one NSFileProviderDomain per unlocked vault, whose identifier is the
// vault ID. Wrap this target in a File Provider app extension (see macos/README.md): the extension class is
// `SealDriveFileProviderExtension`.
//
// The extension never sees the password: when the app unlocks a vault it stores the key bundle in the shared
// Keychain access group; when it locks the vault it waits for pending uploads, then removes it and evicts decrypted copies.
// If the app ends without locking the vault, the extension finds that it no longer runs: it removes the keys, and serves nothing.
// The extension is a device of its own in the vault (state directory "finder"): the app and the extension
// both write, and the vault's multi-writer design merges their changes like any two devices.

public let keychainAccessGroup = "group.net.meziantou.sealdrive"

/// Maps vault node IDs to File Provider identifiers. The vault root is the domain's root container.
enum Ident {
    static func node(_ id: NSFileProviderItemIdentifier) -> String {
        id == .rootContainer ? "" : id.rawValue
    }
    static func item(_ node: String) -> NSFileProviderItemIdentifier {
        node.isEmpty || node == String(repeating: "0", count: 32) ? .rootContainer : NSFileProviderItemIdentifier(node)
    }
}

final class Item: NSObject, NSFileProviderItem {
    let node: NodeInfo?

    init(_ node: NodeInfo?) {
        self.node = node
    }

    var itemIdentifier: NSFileProviderItemIdentifier { node.map { Ident.item($0.id) } ?? .rootContainer }
    var parentItemIdentifier: NSFileProviderItemIdentifier { node.map { Ident.item($0.parent) } ?? .rootContainer }
    var filename: String { node?.name ?? "" }
    var contentType: UTType {
        guard let n = node else { return .folder }
        if n.isFolder {
            // Packages (an .rtfd document, an application) are folders with a type of their own.
            let type = UTType(filenameExtension: (n.name as NSString).pathExtension, conformingTo: .directory)
            return type.flatMap { $0.isDeclared ? $0 : nil } ?? .folder
        }
        return UTType(filenameExtension: (n.name as NSString).pathExtension) ?? .data
    }
    var documentSize: NSNumber? { node.map { NSNumber(value: $0.size) } }
    var creationDate: Date? { node.map { Date(timeIntervalSince1970: Double($0.created_ms) / 1000) } }
    var contentModificationDate: Date? { node.map { Date(timeIntervalSince1970: Double($0.mtime ?? Int64($0.modified_ms)) / 1000) } }
    var capabilities: NSFileProviderItemCapabilities {
        if node?.isFolder ?? true { return [.allowsReading, .allowsWriting, .allowsAddingSubItems, .allowsContentEnumerating, .allowsRenaming, .allowsReparenting, .allowsTrashing, .allowsDeleting] }
        return [.allowsReading, .allowsWriting, .allowsRenaming, .allowsReparenting, .allowsTrashing, .allowsDeleting]
    }
    var itemVersion: NSFileProviderItemVersion {
        let content = Data((node?.version ?? "").utf8)
        return NSFileProviderItemVersion(contentVersion: content, metadataVersion: node?.metadataVersion ?? Data("root".utf8))
    }
}

public final class SealDriveFileProviderExtension: NSObject, NSFileProviderReplicatedExtension {
    let domain: NSFileProviderDomain
    let registry = VaultRegistry.default
    private let opener: VaultOpener
    private let lock = NSLock()
    private var waiting: Task<Void, Never>?
    private var polling: Task<Void, Never>?
    private var invalidated = false
    let tracker = ChangeTracker()

    public required init(domain: NSFileProviderDomain) {
        self.domain = domain
        let vaultID = domain.identifier.rawValue
        let registry = self.registry
        opener = VaultOpener {
            guard let entry = try registry.load().first(where: { $0.vaultID == vaultID }) else {
                throw NSFileProviderError(.notAuthenticated)
            }
            let bundle = try KeychainUnlock.load(vaultID: vaultID, reason: "Unlock \(entry.name)", kind: .finderSession, accessGroup: keychainAccessGroup)
            return try await registry.connection(for: entry, role: "finder", deviceName: (Host.current().localizedName ?? "Mac") + " (Finder)").unlock(.keyBundle(bundle))
        }
        super.init()
    }

    public func invalidate() {
        lock.withLock {
            invalidated = true
            waiting?.cancel()
            polling?.cancel()
        }
        Task { [opener] in await opener.close() }
    }

    /// The app ended without locking the vault: it crashed, or was forced to quit.
    private func isAbandoned() async -> Bool {
        if registry.isAppRunning { return false }
        await opener.lock()
        // Not if it was started again meanwhile, and has shared new ones.
        if !registry.isAppRunning { try? KeychainUnlock.remove(vaultID: domain.identifier.rawValue, kind: .finderSession, accessGroup: keychainAccessGroup) }
        return true
    }

    /// A file is read or changed: the app must not lock the vault for being idle.
    func vaultInUse() async throws -> Vault {
        let v = try await vault()
        registry.noteFinderUse(of: domain.identifier.rawValue)
        return v
    }

    func vault() async throws -> Vault {
        if await isAbandoned() { throw NSFileProviderError(.notAuthenticated) }
        do {
            let v = try await opener.vault()
            startPolling()
            return v
        } catch let e as SealDriveError where e.isMissingStorage {
            throw NSFileProviderError(.serverUnreachable)
        } catch {
            throw NSFileProviderError(.notAuthenticated)
        }
    }

    /// The error to give to the system for `error`.
    func report(_ error: Error) -> Error {
        let mapped = mapError(error)
        if (mapped as? NSFileProviderError)?.code == .serverUnreachable { waitForStorage() }
        return mapped
    }

    /// After "server unreachable", the system waits until it is told that the problem is over: tries the storage until
    /// it answers.
    private func waitForStorage() {
        lock.withLock {
            guard waiting == nil, !invalidated else { return }
            waiting = Task { [weak self] in
                while true {
                    try? await Task.sleep(for: .seconds(15))
                    guard let self, !Task.isCancelled else { return }
                    guard let v = try? await self.vault(), await v.canReachContent() else { continue }
                    self.lock.withLock { self.waiting = nil }
                    try? await NSFileProviderManager(for: self.domain)?.signalErrorResolved(NSFileProviderError(.serverUnreachable))
                    return
                }
            }
        }
    }

    /// The extension has no sync loop of its own: while it runs, it syncs every 30 seconds and tells the system when other
    /// devices changed the vault (spec 12 §6.2). The app also signals the working set periodically, which starts it.
    private func startPolling() {
        lock.withLock {
            guard polling == nil, !invalidated else { return }
            polling = Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(30))
                    guard let self, !Task.isCancelled else { return }
                    guard await !self.isAbandoned(), let v = try? await self.opener.vault(), (try? await v.refresh()) != nil else { continue }
                    await self.signalIfChanged(v)
                }
            }
        }
    }

    /// Asks the system to enumerate the working set's changes if the vault changed since the last anchor given to it.
    func signalIfChanged(_ v: Vault) async {
        guard let anchor = try? await v.changeAnchor(), tracker.lastAnchor != nil, tracker.lastAnchor != anchor else { return }
        try? await NSFileProviderManager(for: domain)?.signalEnumerator(for: .workingSet)
    }

    /// Runs an async operation and reports it through a completion handler and a Progress.
    /// The operation gets the progress when it transfers a file: cancelled, it stops before the next part.
    func run<T>(size: Int64 = 1, _ completion: @escaping (T?, Error?) -> Void, _ op: @escaping (Progress) async throws -> T) -> Progress {
        let progress = Progress(totalUnitCount: max(size, 1))
        let task = Task {
            do {
                let r = try await op(progress)
                progress.completedUnitCount = progress.totalUnitCount
                completion(r, nil)
            } catch {
                completion(nil, report(error))
            }
        }
        progress.cancellationHandler = { task.cancel() }
        return progress
    }

    private static func size(of file: URL?) -> Int64 {
        Int64((try? file?.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
    }

    public func item(for identifier: NSFileProviderItemIdentifier, request: NSFileProviderRequest, completionHandler: @escaping (NSFileProviderItem?, Error?) -> Void) -> Progress {
        run(completionHandler) { [self] _ in
            if identifier == .rootContainer { return Item(nil) }
            if identifier == .trashContainer || identifier == .workingSet { throw NSFileProviderError(.noSuchItem) }
            return Item(tracker.seen(try await vault().stat(Ident.node(identifier))))
        }
    }

    public func fetchContents(for itemIdentifier: NSFileProviderItemIdentifier, version requestedVersion: NSFileProviderItemVersion?, request: NSFileProviderRequest, completionHandler: @escaping (URL?, NSFileProviderItem?, Error?) -> Void) -> Progress {
        // Its size is only known once the item is read.
        let progress = Progress(totalUnitCount: -1)
        let task = Task { [self] in
            do {
                let v = try await vaultInUse()
                let node = tracker.seen(try await v.stat(Ident.node(itemIdentifier)))
                progress.totalUnitCount = max(Int64(clamping: node.size), 1)
                let item = Item(node)
                if let requestedVersion, requestedVersion.contentVersion != item.itemVersion.contentVersion {
                    throw NSFileProviderError(.versionNoLongerAvailable)
                }
                guard let manager = NSFileProviderManager(for: domain) else { throw NSFileProviderError(.noSuchItem) }
                let tmp = try manager.temporaryDirectoryURL().appendingPathComponent(UUID().uuidString)
                do {
                    // Fails, and removes the file, if fewer bytes than the version's size could be decrypted.
                    try await v.exportFile(node, to: tmp, progress: progress)
                } catch let e as SealDriveError where e.code == "NotFound" {
                    throw NSFileProviderError(.versionNoLongerAvailable)
                }
                progress.completedUnitCount = progress.totalUnitCount
                completionHandler(tmp, item, nil)
            } catch {
                completionHandler(nil, nil, report(error))
            }
        }
        progress.cancellationHandler = { task.cancel() }
        return progress
    }

    public func createItem(basedOn itemTemplate: NSFileProviderItem, fields: NSFileProviderItemFields, contents url: URL?, options: NSFileProviderCreateItemOptions = [], request: NSFileProviderRequest, completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Progress {
        let parent = Ident.node(itemTemplate.parentItemIdentifier)
        let name = itemTemplate.filename
        // Also a package: an application, an .rtfd document, a photo library.
        let isFolder = itemTemplate.contentType?.conforms(to: .directory) ?? false
        let isLink = itemTemplate.contentType?.conforms(to: .symbolicLink) ?? false
        let mayAlreadyExist = options.contains(.mayAlreadyExist)
        return run(size: Self.size(of: url), { (item: Item??, error: Error?) in completionHandler(item ?? nil, [], false, error) }) { [self] progress in
            // A vault has no links: this one only stays on this Mac.
            if isLink { throw NSFileProviderError(.excludedFromSync) }
            let v = try await vaultInUse()
            if let existing = try await v.existingItem(in: parent, name: name, isFolder: isFolder, contents: url, mayAlreadyExist: mayAlreadyExist) {
                return Item(tracker.seen(existing))
            }
            if isFolder {
                return Item(tracker.seen(try await v.stat(try await v.createFolder(in: parent, name: name))))
            }
            guard let url else {
                // Not on this Mac: without an item in the answer, the system forgets it. The vault's own items are listed.
                if mayAlreadyExist { return nil }
                // `noSuchItem` would mean that the folder is gone: the system would create it again, and retry for ever.
                throw NSFileProviderError(.cannotSynchronize)
            }
            // A file created in Finder with a taken name keeps both (Finder shows the renamed copy).
            let id = try await v.importFile(url, into: parent, name: name, onConflict: .keepBoth, progress: progress)
            return Item(tracker.seen(try await v.stat(id)))
        }
    }

    public func modifyItem(_ item: NSFileProviderItem, baseVersion version: NSFileProviderItemVersion, changedFields: NSFileProviderItemFields, contents newContents: URL?, options: NSFileProviderModifyItemOptions = [], request: NSFileProviderRequest, completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Progress {
        let node = Ident.node(item.itemIdentifier)
        let parent = Ident.node(item.parentItemIdentifier)
        let name = item.filename
        // The version Finder's edit started from (`Item.itemVersion` stores the version ID as UTF-8).
        let base = version.fileVersion
        let toTrash = changedFields.contains(.parentItemIdentifier) && item.parentItemIdentifier == .trashContainer
        return run(size: Self.size(of: newContents), { (item: Item??, error: Error?) in completionHandler(item ?? nil, [], false, error) }) { [self] progress in
            let v = try await vaultInUse()
            let current: NodeInfo
            do {
                current = try await v.stat(node)
                if current.state != "active" { throw SealDriveError(notFound: name) }
            } catch let e as SealDriveError where e.code == "NotFound" {
                // Deleted on another device. Answered with this error, the system deletes the file with what was just saved in it.
                guard !toTrash, changedFields.contains(.contents), let url = newContents else { throw e }
                let id = try await v.saveEdited(url, of: node, baseVersion: nil, name: name, in: parent, progress: progress)
                tracker.forget(node)
                return Item(tracker.seen(try await v.stat(id)))
            }
            if toTrash {
                // "Move to Trash": handled last. The name can change with it, to be unique in the Trash.
            } else if changedFields.contains(.parentItemIdentifier) && current.parent != parent {
                try await v.move(node, to: parent, name: changedFields.contains(.filename) ? name : nil)
            } else if changedFields.contains(.filename) && current.name != name {
                try await v.rename(node, to: name)
            }
            if changedFields.contains(.contents), let url = newContents {
                // A new version of this node (by ID, not by name), based on the version Finder edited: an edit made
                // meanwhile on another device becomes a version conflict.
                let id = try await v.saveEdited(url, of: node, baseVersion: base, name: name, in: toTrash ? current.parent : parent, progress: progress)
                // Deleted meanwhile: the content is in a new file, which takes the place of this one.
                if id != node {
                    tracker.forget(node)
                    return Item(tracker.seen(try await v.stat(id)))
                }
            }
            // A change of the modification date alone (`.contentModificationDate`) is not saved: the core's C API has no
            // call to set attributes. A new content keeps its file's modification date.
            if toTrash {
                // Into the vault's recycle bin. Without an item in the answer, the system removes its own copy.
                try await v.trash([node])
                tracker.forget(node)
                return nil
            }
            return Item(tracker.seen(try await v.stat(node)))
        }
    }

    public func deleteItem(identifier: NSFileProviderItemIdentifier, baseVersion version: NSFileProviderItemVersion, options: NSFileProviderDeleteItemOptions = [], request: NSFileProviderRequest, completionHandler: @escaping (Error?) -> Void) -> Progress {
        run({ (_: Bool?, error: Error?) in completionHandler(error) }) { [self] _ in
            let node = Ident.node(identifier)
            try await vaultInUse().delete(node, baseVersion: version, recursive: options.contains(.recursive))
            tracker.forget(node)
            return true
        }
    }

    public func enumerator(for containerItemIdentifier: NSFileProviderItemIdentifier, request: NSFileProviderRequest) throws -> NSFileProviderEnumerator {
        // The recycle bin is shown by the app only.
        if containerItemIdentifier == .trashContainer { throw CocoaError(.featureUnsupported) }
        return Enumerator(container: containerItemIdentifier, ext: self)
    }
}

extension NSFileProviderItemVersion {
    /// The version of the file (`Item.itemVersion` stores its ID as UTF-8). Nil for a folder, or if the system doesn't know it.
    var fileVersion: String? {
        contentVersion.isEmpty || contentVersion == Self.beforeFirstSyncComponent ? nil : String(decoding: contentVersion, as: UTF8.self)
    }
}

extension Vault {
    /// The item named `name` in `parent` that is the one being created: a file with the same content, or a folder. The system
    /// asks again when it didn't get the answer, for example if the extension was ended meanwhile. It doesn't always tell
    /// (`mayAlreadyExist`): a folder must then be empty, as a new one is.
    func existingItem(in parent: String, name: String, isFolder: Bool, contents url: URL?, mayAlreadyExist: Bool) async throws -> NodeInfo? {
        let key = name.precomposedStringWithCanonicalMapping
        guard let same = try await list(parent).first(where: { $0.name.precomposedStringWithCanonicalMapping == key }),
              same.isFolder == isFolder else { return nil }
        if isFolder {
            if mayAlreadyExist { return same }
            return try await list(same.id).isEmpty ? same : nil
        }
        guard let url, try await contentEquals(same, file: url) else { return nil }
        return same
    }

    /// Moves an item deleted in Finder to the vault's recycle bin: it stays restorable from the app. If the system deleted
    /// something else than what the vault has, the error makes it create the item again.
    func delete(_ id: String, baseVersion: NSFileProviderItemVersion, recursive: Bool) async throws {
        do {
            let node = try await stat(id)
            guard node.state == "active" else { return }
            if let base = baseVersion.fileVersion, base != node.version { throw NSError.fileProviderErrorForRejectedDeletion(of: Item(node)) }
            if node.isFolder, !recursive, try await !list(id).isEmpty { throw NSFileProviderError(.directoryNotEmpty) }
            try await trash([id])
        } catch let e as SealDriveError where e.code == "NotFound" {
            // Already deleted, here or on another device.
        }
    }
}

final class Enumerator: NSObject, NSFileProviderEnumerator {
    let container: NSFileProviderItemIdentifier
    let ext: SealDriveFileProviderExtension

    init(container: NSFileProviderItemIdentifier, ext: SealDriveFileProviderExtension) {
        self.container = container
        self.ext = ext
    }

    func invalidate() {}

    func enumerateItems(for observer: NSFileProviderEnumerationObserver, startingAt page: NSFileProviderPage) {
        Task { [self] in
            do {
                let v = try await ext.vault()
                // The working set starts empty: only the items the system already knows (enumerated folders, items it
                // asked for) are followed, and reported in `enumerateChanges`. Pushing the whole vault would put every
                // decrypted name in the Spotlight index (spec 12 §6.2).
                if container == .workingSet {
                    observer.finishEnumerating(upTo: nil)
                    return
                }
                try await v.sync()
                let folder = Ident.node(container)
                let items = try await v.list(folder)
                ext.tracker.enumerated(folder, items)
                observer.didEnumerate(items.map(Item.init))
                observer.finishEnumerating(upTo: nil)
                await ext.signalIfChanged(v)
            } catch {
                observer.finishEnumeratingWithError(ext.report(error))
            }
        }
    }

    func enumerateChanges(for observer: NSFileProviderChangeObserver, from anchor: NSFileProviderSyncAnchor) {
        Task { [self] in
            do {
                let v = try await ext.vault()
                try await v.sync()
                // Read before the changes: what changes meanwhile is reported again next time.
                let current = try await v.changeAnchor()
                if current == anchor.rawValue {
                    ext.tracker.lastAnchor = current
                    observer.finishEnumeratingChanges(upTo: anchor, moreComing: false)
                    return
                }
                // Another engine handle (the extension restarted, or the vault was opened again): the items the system
                // knows were not followed by this one.
                guard ChangeTracker.sameSession(anchor.rawValue, current) else {
                    observer.finishEnumeratingWithError(NSFileProviderError(.syncAnchorExpired))
                    return
                }
                let (updated, deleted) = try await ext.tracker.changes(in: v)
                if !updated.isEmpty { observer.didUpdate(updated.map(Item.init)) }
                if !deleted.isEmpty { observer.didDeleteItems(withIdentifiers: deleted.map(Ident.item)) }
                ext.tracker.lastAnchor = current
                observer.finishEnumeratingChanges(upTo: NSFileProviderSyncAnchor(current), moreComing: false)
            } catch {
                observer.finishEnumeratingWithError(ext.report(error))
            }
        }
    }

    func currentSyncAnchor(completionHandler: @escaping (NSFileProviderSyncAnchor?) -> Void) {
        Task { [self] in
            do {
                let anchor = try await ext.vault().changeAnchor()
                if container == .workingSet { ext.tracker.lastAnchor = anchor }
                completionHandler(NSFileProviderSyncAnchor(anchor))
            } catch {
                _ = ext.report(error)
                completionHandler(nil)
            }
        }
    }
}

/// What the system was told about the vault, to report what changed since (spec 12 §6.2). The core keeps no change
/// journal that the C API exposes: the changes are found by comparing the items the system knows with the vault.
/// Only those are followed: an item the system never saw comes with the enumeration of its folder.
final class ChangeTracker: @unchecked Sendable {
    private let lock = NSLock()
    private var known: [String: NodeInfo] = [:]
    private var folders: Set<String> = []
    private var anchor: Data?

    /// The last anchor given to the system for the working set.
    var lastAnchor: Data? {
        get { lock.withLock { anchor } }
        set { lock.withLock { anchor = newValue } }
    }

    /// Whether two anchors (`Vault.changeAnchor`: "session:counter") come from the same engine handle.
    static func sameSession(_ a: Data, _ b: Data) -> Bool {
        func session(_ d: Data) -> Substring? { String(decoding: d, as: UTF8.self).split(separator: ":").first }
        return session(a) != nil && session(a) == session(b)
    }

    /// Records an item given to the system.
    @discardableResult
    func seen(_ node: NodeInfo) -> NodeInfo {
        lock.withLock { known[node.id] = node }
        return node
    }

    func forget(_ id: String) {
        lock.withLock {
            known[id] = nil
            folders.remove(id)
        }
    }

    /// Records the enumeration of a folder.
    func enumerated(_ folder: String, _ children: [NodeInfo]) {
        lock.withLock {
            folders.insert(folder)
            for c in children { known[c.id] = c }
        }
    }

    /// The items that changed or appeared in the followed folders, and those that were deleted, since the system saw them.
    func changes(in v: Vault) async throws -> (updated: [NodeInfo], deleted: [String]) {
        let (folders, known) = lock.withLock { (self.folders, self.known) }
        var current: [String: NodeInfo] = [:]
        var gone: [String] = []
        for f in folders {
            do {
                for n in try await v.list(f) { current[n.id] = n }
            } catch let e as SealDriveError where e.code == "NotFound" {
                gone.append(f)
            }
        }
        var updated = current.values.filter { known[$0.id] != $0 }
        var deleted: [String] = []
        for (id, old) in known where current[id] == nil {
            do {
                let n = try await v.stat(id)
                if n.state != "active" {
                    deleted.append(id)
                } else if n != old {
                    updated.append(n)
                }
            } catch let e as SealDriveError where e.code == "NotFound" {
                deleted.append(id)
            }
        }
        lock.withLock {
            for n in updated { self.known[n.id] = n }
            for id in deleted { self.known[id] = nil }
            for id in gone + deleted { self.folders.remove(id) }
        }
        return (updated, deleted)
    }
}

/// The File Provider error for an error of the core. The system retries transient errors by itself; permanent ones
/// (`cannotSynchronize`) wait until the item changes again.
func mapError(_ error: Error) -> Error {
    guard let e = error as? SealDriveError else { return error }
    let info = [NSLocalizedDescriptionKey: e.message]
    switch e.code {
    case "Cancelled": return CocoaError(.userCancelled)
    case "NotFound": return NSFileProviderError(.noSuchItem)
    case "NameConflict": return NSFileProviderError(.filenameCollision)
    case "Locked", "WrongCredentials", "UnknownKeyEpoch", "Keychain": return NSFileProviderError(.notAuthenticated)
    case "Unavailable", "ContentPending": return NSFileProviderError(.serverUnreachable)
    case "Io" where isOutOfSpace(e.message), "Storage" where isOutOfSpace(e.message):
        return NSFileProviderError(.insufficientQuota, userInfo: info)
    case "InvalidName", "InvalidArgument", "Integrity", "Format", "Unsupported", "UpdateRequired", "RollbackSuspected", "PermissionDenied":
        return NSFileProviderError(.cannotSynchronize, userInfo: info)
    default: return NSError(domain: NSCocoaErrorDomain, code: NSFileReadUnknownError, userInfo: info)
    }
}

private func isOutOfSpace(_ message: String) -> Bool {
    ["No space left on device", "os error 28", "Disk quota exceeded", "os error 69"].contains { message.contains($0) }
}
