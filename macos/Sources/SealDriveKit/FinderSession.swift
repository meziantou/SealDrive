import Foundation

// What the app and its Finder extension tell each other through the folder they share. The extension has the keys of a vault
// as long as the app shows it in Finder: it must know when the app has ended without locking it.

/// Held as long as the app runs. The system releases it when the process ends, whatever ends it.
public final class RunningApp: Sendable {
    private let file: Int32

    /// Nil if another process of the app is running, or if the folder can't be written.
    public init?(_ registry: VaultRegistry) {
        try? FileManager.default.createDirectory(at: registry.root, withIntermediateDirectories: true)
        file = open(registry.appLock.path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard file >= 0 else { return nil }
        // The extension holds it for an instant when it looks.
        for _ in 0..<20 {
            if flock(file, LOCK_EX | LOCK_NB) == 0 { return }
            usleep(5000)
        }
        // `deinit` runs and closes the file. Closed here too, its number could already be the one of another file.
        return nil
    }

    deinit { close(file) }
}

extension VaultRegistry {
    fileprivate var appLock: URL { root.appendingPathComponent("app.lock") }
    private func finderUse(of vaultID: String) -> URL { root.appendingPathComponent("finder-use").appendingPathComponent(vaultID) }

    /// Whether the app runs. False when it can't be known: the vaults are then not served in Finder.
    public var isAppRunning: Bool {
        let file = open(appLock.path, O_RDONLY | O_CLOEXEC)
        guard file >= 0 else { return false }
        defer { close(file) }
        if flock(file, LOCK_SH | LOCK_NB) == 0 { return false }
        return errno == EWOULDBLOCK
    }

    /// A file of the vault was read or changed through Finder: the app doesn't get the input of other apps.
    public func noteFinderUse(of vaultID: String) {
        let file = finderUse(of: vaultID)
        try? FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        // Its date is what matters.
        try? Data().write(to: file)
    }

    /// How long ago that was. Nil if it never was, or if the date is in the future.
    public func timeSinceFinderUse(of vaultID: String) -> Duration? {
        guard let date = try? FileManager.default.attributesOfItem(atPath: finderUse(of: vaultID).path)[.modificationDate] as? Date else { return nil }
        let seconds = -date.timeIntervalSinceNow
        return seconds >= 0 ? .seconds(seconds) : nil
    }
}

/// What became of the files that Finder could not give to a vault before it was locked.
public struct KeptFinderFiles: Sendable, Equatable {
    /// The names of those that are now drafts: encrypted, and saved at the next unlock.
    public internal(set) var encrypted: [String] = []
    /// The paths of those that are still in the folder, not encrypted.
    public internal(set) var left: [String] = []
}

extension Vault {
    /// A longer file can't be a draft (the core's limit, less what is saved with the content).
    private static let longestDraft = (64 << 20) - (64 << 10)

    /// Turns the files that Finder left in `folder` into drafts, and deletes the ones that are safe there. Never waits for the
    /// storage of the vault. A path that the vault has is a new version of its file; else it is a new file in the closest folder.
    public func encryptFinderFiles(in folder: URL) async -> KeptFinderFiles {
        await encryptFinderFiles(in: folder, limit: Self.longestDraft)
    }

    func encryptFinderFiles(in folder: URL, limit: Int) async -> KeptFinderFiles {
        var result = KeptFinderFiles()
        var folders = [folder], drafts: [(file: URL, id: String)] = []
        let root = folder.resolvingSymlinksInPath().pathComponents
        func path(_ file: URL) -> [String] {
            Array((file.deletingLastPathComponent().resolvingSymlinksInPath().pathComponents + [file.lastPathComponent]).dropFirst(root.count))
        }
        func leave(_ file: URL) { result.left.append(path(file).joined(separator: "/")) }
        // First: files are deleted later. A folder that can't be read is left.
        var pending = [folder], files: [URL] = []
        while let next = pending.popLast() {
            guard let items = try? FileManager.default.contentsOfDirectory(at: next, includingPropertiesForKeys: nil) else {
                leave(next)
                continue
            }
            for item in items {
                if (try? FileManager.default.attributesOfItem(atPath: item.path))?[.type] as? FileAttributeType == .typeDirectory {
                    pending.append(item)
                    folders.append(item)
                } else {
                    files.append(item)
                }
            }
        }
        for file in files where file.lastPathComponent != ".DS_Store" {
            do {
                let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
                guard attributes[.type] as? FileAttributeType == .typeRegular, let size = attributes[.size] as? Int, size <= limit else {
                    throw CocoaError(.fileReadTooLarge)
                }
                drafts.append((file, try keepDraft(try Data(contentsOf: file), named: file.lastPathComponent, in: await place(of: path(file)))))
            } catch {
                leave(file)
            }
        }
        // Read again before the only other copy is deleted.
        let readable = Set((try? await self.drafts())?.filter { $0.name != nil }.map(\.id) ?? [])
        for (file, id) in drafts {
            if readable.contains(id), (try? FileManager.default.removeItem(at: file)) != nil {
                result.encrypted.append(file.lastPathComponent)
            } else {
                // Kept once: it would come back at the next unlock, next to the file.
                try? deleteDraft(id)
                leave(file)
            }
        }
        // The deepest first. `rmdir` never deletes a folder with something in it.
        for f in folders.reversed() {
            if let rest = try? FileManager.default.contentsOfDirectory(atPath: f.path), rest == [".DS_Store"] {
                try? FileManager.default.removeItem(at: f.appendingPathComponent(".DS_Store"))
            }
            rmdir(f.path)
        }
        return result
    }

    /// The ID of the file at a path, or else of the closest folder.
    private func place(of path: [String]) async -> String {
        for count in stride(from: path.count, to: 0, by: -1) {
            guard let id = try? await resolvePath(path.prefix(count).joined(separator: "/")), let node = try? await stat(id) else { continue }
            // A file where the path has a folder, or the reverse.
            if node.isFolder == (count < path.count) { return id }
        }
        return NodeInfo.rootID
    }
}
