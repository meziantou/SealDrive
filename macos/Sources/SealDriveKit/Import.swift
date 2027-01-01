import Foundation

/// A file or folder that an import didn't add to the vault.
public struct LeftOutItem: Sendable, Equatable {
    public let source: URL
    /// Under what was imported: "Photos/2026/a.jpg".
    public let path: String
    /// Why. Nil if it was not tried.
    public internal(set) var message: String?
    /// It can be added later. False for a link.
    public internal(set) var canRetry = true

    /// The folder of the vault where it goes.
    let parent: String
    var answer = NameClashAnswer.keepBoth
    /// It may be in the vault all the same: a save was interrupted.
    var maybeSaved = false
    /// It is in the vault with this ID, but not yet in the place of the item that it replaces.
    var added: String?
    /// The folder that the import made for it in the vault. It may not have all its content.
    var folder: String?
    /// It could not be saved with others.
    var alone = false
    /// Of a file, once its turn has come.
    var size: UInt64?
}

/// Small files to save in one transaction: each one takes several writes to the disk, whatever its size.
private struct ImportGroup {
    // As `NewFile` of the core advises.
    static let maxFiles = 256, maxSize: UInt64 = 4 << 20, maxFileSize: UInt64 = 1 << 20

    var items: [LeftOutItem] = []
    var size: UInt64 = 0

    func hasRoom(for size: UInt64) -> Bool { items.count < Self.maxFiles && self.size + size <= Self.maxSize }
}

/// The folders made in advance, by "parent ID/name".
private typealias FolderTree = [String: String]

/// What an import did. The import may have stopped before its end: `left` has everything that is not in the vault.
public struct ImportReport: Sendable, Equatable {
    /// The files added. Folders are not counted.
    public internal(set) var saved = 0
    public internal(set) var left: [LeftOutItem] = []
    /// Why it stopped before its end.
    public internal(set) var stopped: String?

    /// When it started, in Unix milliseconds.
    let since = UInt64(Date.now.timeIntervalSince1970 * 1000)
    /// What it added.
    var known: Set<String> = []

    public var canRetry: Bool { left.contains(where: \.canRetry) }

    /// `folder` is the name of the one that got the files.
    public func title(for folder: String) -> String { "\(left.count.formatted()) \(left.count == 1 ? "item is" : "items are") missing from “\(folder)”" }

    /// For someone who may be about to delete the originals.
    public var details: String {
        let done = "\(saved == 0 ? "No" : saved.formatted()) \(saved == 1 ? "file was" : "files were") added."
        return [stopped, done, "Don’t delete your original files yet."].compactMap { $0 }.joined(separator: " ")
    }
}

/// A folder must not take the place of another one before it has all its content.
private struct IncompleteReplacement: Error {}

private struct NotAFile: LocalizedError {
    var errorDescription: String? { "Only files and folders can be added." }
}

private struct ALink: LocalizedError {
    var errorDescription: String? { "Links can't be added." }
}

/// Of the item itself: a link is neither a file nor a folder. The date as the core reads it: in whole milliseconds, towards zero.
func attributes(of file: URL) throws -> (isFolder: Bool, isFile: Bool, isLink: Bool, size: UInt64, mtime: Int64) {
    var s = stat()
    // With a slash at its end, as a folder that is dropped, the system follows the link.
    let path = file.path.count > 1 && file.path.hasSuffix("/") ? String(file.path.dropLast()) : file.path
    guard lstat(path, &s) == 0 else { throw CocoaError(.fileReadNoSuchFile, userInfo: [NSURLErrorKey: file]) }
    let nanoseconds = Int64(s.st_mtimespec.tv_sec) * 1_000_000_000 + Int64(s.st_mtimespec.tv_nsec)
    return (s.st_mode & S_IFMT == S_IFDIR, s.st_mode & S_IFMT == S_IFREG, s.st_mode & S_IFMT == S_IFLNK, UInt64(s.st_size), nanoseconds / 1_000_000)
}

extension Vault {
    /// Encrypts several local files, and folders with all they contain, into the folder `parent`. `answers` says what to do
    /// with those whose name is taken there; without an answer, both are kept. Never fails: one that can't be added doesn't
    /// stop the others, unless they would all fail. The report has what is missing, for `importRest`. Links are not followed:
    /// they are in the report. If the task is cancelled, the report has the rest.
    public func importFiles(_ sources: [URL], into parent: String, answers: [URL: NameClashAnswer] = [:], progress: ImportProgress = .init()) async -> ImportReport {
        // Two sources can have the same name: the second one must not replace the first.
        var replaced = Set<String>()
        let items = sources.compactMap { s -> LeftOutItem? in
            var item = LeftOutItem(source: s, path: s.lastPathComponent, parent: parent)
            switch answers[s] {
            case .skip: return nil
            case .replace(let old) where replaced.insert(old.id).inserted: item.answer = .replace(old)
            default: break
            }
            return item
        }
        return await add(items, to: ImportReport(), progress)
    }

    /// Adds what an import left out, and nothing that it added. Also with another session than the one of the import.
    public func importRest(of report: ImportReport, progress: ImportProgress = .init()) async -> ImportReport {
        var next = report
        next.left = report.left.filter { !$0.canRetry }
        next.stopped = nil
        return await add(report.left.filter(\.canRetry), to: next, progress)
    }

    private func add(_ items: [LeftOutItem], to report: ImportReport, _ progress: ImportProgress) async -> ImportReport {
        progress.count(items)
        defer { progress.end() }
        var report = report
        // The next one is the last.
        var pending = Array(items.reversed())
        var group = ImportGroup()
        var tree = FolderTree()
        while !pending.isEmpty || !group.items.isEmpty {
            if Task.isCancelled {
                report.stopped = Self.cancelledMessage
                report.left += group.items + pending.reversed()
                break
            }
            guard var item = pending.popLast() else {
                await save(&group, &report, &pending, progress)
                if report.stopped != nil { break }
                continue
            }
            let small = smallSize(of: item)
            if let small, group.hasRoom(for: small) {
                item.size = small
                group.items.append(item)
                group.size += small
                continue
            }
            // A folder doesn't end the group, unless it takes the place of another one: it must be complete.
            if !group.items.isEmpty, small != nil || item.added != nil || (try? attributes(of: item.source).isFolder) != true {
                pending.append(item)
                await save(&group, &report, &pending, progress)
                if report.stopped != nil { break }
                continue
            }
            do {
                pending += try await add(&item, &report, &tree, progress, pending).reversed()
            } catch {
                item.maybeSaved = item.maybeSaved || (error as? SealDriveError)?.outcomeUnknown == true
                let stops = await stopsEveryImport(error)
                if !stops, item.maybeSaved, (error as? SealDriveError)?.code != Self.savePending {
                    // The storage answers again: it may have it.
                    do {
                        if try await findSaved(item, report) != nil {
                            pending.append(item)
                            continue
                        }
                        item.maybeSaved = false
                    } catch {}
                }
                item.message = item.maybeSaved
                    ? Self.maybeSavedMessage
                    : error is IncompleteReplacement ? "Some of its content could not be added: it was added under another name, and the folder that it replaces is still there."
                    : item.added != nil ? "It was added under another name, because the item that it replaces could not be moved to the recycle bin: \(error.localizedDescription)"
                    // The report says it for all of them.
                    : ["Locked", "Cancelled"].contains((error as? SealDriveError)?.code) ? nil
                    : Self.reason(error, for: item.source)
                report.left.append(item)
                if item.added == nil, let size = item.size { progress.leftOut(size) }
                if stops {
                    report.stopped = Self.stopReason(error)
                    report.left += group.items + pending.reversed()
                    break
                }
            }
        }
        return report
    }

    private static let cancelledMessage = "You stopped it before the end."

    private static func stopReason(_ error: Error) -> String {
        switch (error as? SealDriveError)?.code {
        case "Locked": "The vault was locked before the end."
        case "Cancelled": cancelledMessage
        default: "The import stopped: \(error.localizedDescription)."
        }
    }

    /// The size of a new file that can be saved with others.
    private func smallSize(of item: LeftOutItem) -> UInt64? {
        guard case .keepBoth = item.answer, item.added == nil, !item.maybeSaved, !item.alone else { return nil }
        guard let a = try? attributes(of: item.source), a.isFile, a.size <= ImportGroup.maxFileSize else { return nil }
        return a.size
    }

    /// Saves the files of a group together. Those that could not be are added to `pending`, to be saved on their own: this
    /// gives the error of each one. If the import must stop, they are in the report, with the ones of `pending`.
    private func save(_ group: inout ImportGroup, _ report: inout ImportReport, _ pending: inout [LeftOutItem], _ progress: ImportProgress) async {
        var items = group.items
        group = ImportGroup()
        progress.begin(items, pending: pending)
        do {
            let files = items.map { [$0.parent, $0.source.lastPathComponent, $0.source.path] }
            let ids: [String?] = try await call("import_files", [files, OnConflict.keepBoth.rawValue])
            for (var item, id) in zip(items, ids).reversed() {
                if let id {
                    report.known.insert(id)
                    report.saved += 1
                    progress.saved(item.size ?? 0)
                } else {
                    item.alone = true
                    pending.append(item)
                }
            }
        } catch {
            let unknown = (error as? SealDriveError)?.outcomeUnknown == true
            for i in items.indices { items[i].maybeSaved = unknown }
            if await stopsEveryImport(error) {
                if unknown {
                    for i in items.indices { items[i].message = Self.maybeSavedMessage }
                } else if (error as? SealDriveError)?.code != "Locked", !items.isEmpty {
                    // The report says it for all of them.
                    items[0].message = Self.reason(error)
                }
                report.stopped = Self.stopReason(error)
                report.left += items + pending.reversed()
            } else {
                for i in items.indices { items[i].alone = true }
                pending += items.reversed()
            }
        }
    }

    private static let maybeSavedMessage = "The connection was lost while it was being saved. It may still be saved: “Try Again” looks for it first."

    /// Why a file could not be added. The core gives the message of the system for a file that it can't read: "No such file or directory (os error 2)".
    package static func reason(_ error: Error, for source: URL? = nil) -> String {
        if let source, isNotFound(error), (try? attributes(of: source)) != nil {
            // macOS composes the accents of the names that it sends to an SMB server. If the server has the name with separate
            // accents, and compares bytes, the item is listed but no path opens it.
            let name = source.lastPathComponent
            return Array(name.precomposedStringWithCanonicalMapping.utf8) == Array(name.decomposedStringWithCanonicalMapping.utf8)
                ? "macOS shows the original, but can’t open it. If it is on a network share, connect to the share again."
                : "macOS shows the original, but can’t open it. On a network share, this happens when the server stores the accents of the name in a form that macOS can’t ask for. Rename it on the server or from a computer that doesn’t run macOS, then try again."
        }
        guard let e = error as? SealDriveError, e.code == "Io" else { return error.localizedDescription }
        if e.message.hasSuffix("(os error \(ENOENT))") {
            return "The original file could not be opened: macOS can’t find it. It may have been moved, renamed or deleted, or its disk may be disconnected."
        }
        if e.message.hasSuffix("(os error \(EACCES))") || e.message.hasSuffix("(os error \(EPERM))") {
            return "The original file could not be opened: SealDrive is not allowed to read it. Check its permissions in Finder."
        }
        return "The original file could not be read: \(e.message)"
    }

    /// From the core for a file, from Foundation for a folder.
    private static func isNotFound(_ error: Error) -> Bool {
        if let e = error as? SealDriveError { return e.code == "Io" && e.message.hasSuffix("(os error \(ENOENT))") }
        return [.fileNoSuchFile, .fileReadNoSuchFile].contains((error as? CocoaError)?.code)
    }

    /// Makes the folders below `source` in the vault's folder `folder`: one by one, they take longer than small files.
    private func addFolders(below source: URL, to folder: String, _ tree: inout FolderTree) async throws {
        var paths: [[String]] = []
        // Two names that are the same for the vault: the second one gets another name when its turn comes.
        var taken = Set<String>(), skipped = Set<String>()
        let entries = FileManager.default.enumerator(atPath: source.path)
        while let path = entries?.nextObject() as? String {
            guard entries?.fileAttributes?[.type] as? FileAttributeType == .typeDirectory else { continue }
            let names = path.split(separator: "/").map(String.init)
            let isBelowSkipped = skipped.contains(names.dropLast().joined(separator: "/"))
            if isBelowSkipped || !taken.insert(path.precomposedStringWithCanonicalMapping.folding(options: .caseInsensitive, locale: nil)).inserted {
                skipped.insert(path)
            } else {
                paths.append(names)
            }
        }
        var ids: [[String]: String] = [[]: folder]
        for start in stride(from: 0, to: paths.count, by: 1000) {
            let part = paths[start..<min(start + 1000, paths.count)]
            let made: [String?]
            do {
                made = try await call("create_folders", [folder, Array(part)])
            } catch let e as SealDriveError where !e.outcomeUnknown {
                // Each one is made when its turn comes, and gives its error.
                return
            }
            for (path, id) in zip(part, made) {
                guard let id, let parent = ids[path.dropLast()] else { continue }
                ids[path] = id
                tree["\(parent)/\(path.last!)"] = id
            }
        }
    }

    /// Adds one item. Returns what to add next: what a folder contains, then its replacement of another one. Last: until
    /// then, nothing is lost if the new one can't be saved.
    private func add(_ item: inout LeftOutItem, _ report: inout ImportReport, _ tree: inout FolderTree, _ progress: ImportProgress, _ pending: [LeftOutItem]) async throws -> [LeftOutItem] {
        let name = item.source.lastPathComponent
        progress.begin([item], pending: pending)
        item.message = nil
        if let added = item.added {
            // The one that it replaces has what is missing.
            let place = item.source.resolvingSymlinksInPath().path + "/"
            if report.left.contains(where: { $0.canRetry && $0.source.resolvingSymlinksInPath().path.hasPrefix(place) }) { throw IncompleteReplacement() }
            if case .replace(let old) = item.answer { try await substitute(added, for: old, name: name) }
            return []
        }
        var saved: String?
        if item.maybeSaved {
            saved = try await findSaved(item, report)
            item.maybeSaved = false
        }
        var next: [LeftOutItem] = []
        if try attributes(of: item.source).isFolder {
            // First: nothing is created for a folder that can't be read.
            let children = try FileManager.default.contentsOfDirectory(at: item.source, includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                .filter { $0.lastPathComponent != ".DS_Store" }
                .sorted { $0.lastPathComponent < $1.lastPathComponent }
            let folder: String
            if let made = item.folder ?? saved { folder = made } else { folder = try await createFolderKeepingBoth(in: item.parent, name: name) }
            report.known.insert(folder)
            item.folder = folder
            let isFolder = { (c: URL) in (try? FileManager.default.attributesOfItem(atPath: c.path))?[.type] as? FileAttributeType == .typeDirectory }
            if children.contains(where: { isFolder($0) && tree["\(folder)/\($0.lastPathComponent)"] == nil }) {
                try await addFolders(below: item.source, to: folder, &tree)
            }
            item.added = folder
            for c in children {
                var child = LeftOutItem(source: c, path: "\(item.path)/\(c.lastPathComponent)", parent: folder)
                child.folder = tree["\(folder)/\(c.lastPathComponent)"]
                if (try? c.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true {
                    (child.message, child.canRetry) = (ALink().localizedDescription, false)
                    report.left.append(child)
                } else {
                    next.append(child)
                }
            }
        } else {
            // A pipe or a device: reading it may never end.
            let source = try attributes(of: item.source)
            guard source.isFile else {
                item.canRetry = false
                throw source.isLink ? ALink() : NotAFile()
            }
            item.size = source.size
            let transfer = Progress(totalUnitCount: Int64(clamping: source.size))
            progress.begin([item], transfer: transfer, pending: pending)
            if case .replace(let old) = item.answer, !old.isFolder {
                if saved == nil { try await importVersion(item.source, of: old.id, baseVersion: nil, progress: transfer) }
                report.saved += 1
                progress.saved(source.size)
                return []
            }
            let file: String
            if let saved { file = saved } else { file = try await importFile(item.source, into: item.parent, onConflict: .keepBoth, progress: transfer) }
            report.known.insert(file)
            report.saved += 1
            progress.saved(source.size)
            item.added = file
        }
        if case .replace = item.answer {
            // If it stops before that.
            item.message = "It was added under another name. The item that it replaces is still there."
            next.append(item)
        }
        return next
    }

    private static let savePending = "SavePending"

    /// The item of the vault that an interrupted save made for `item`. Nil if there is none, and none will come.
    private func findSaved(_ item: LeftOutItem, _ report: ImportReport) async throws -> String? {
        // A sync finishes the interrupted saves.
        let waiting = try await sync().recovery_pending > 0
        let (isFolder, _, _, size, mtime) = try attributes(of: item.source)
        let isSame = { (n: NodeInfo) in
            isFolder ? n.isFolder && n.created_ms >= report.since : !n.isFolder && n.size == size && n.mtime == mtime && n.modified_ms >= report.since
        }
        if case .replace(let old) = item.answer, !old.isFolder, !isFolder {
            if let n = try? await stat(old.id), isSame(n) { return n.id }
        } else {
            let name = item.source.lastPathComponent.precomposedStringWithCanonicalMapping
            // "a (1).txt": the name was taken.
            let found = try await list(item.parent).first {
                isSame($0) && !report.known.contains($0.id)
                    && ($0.name == name || $0.name.replacingOccurrences(of: #" \(\d+\)(\.[^.]*)?$"#, with: "$1", options: .regularExpression) == name)
            }
            if let found { return found.id }
        }
        if waiting {
            throw SealDriveError(code: Self.savePending, message: "An interrupted save is still waiting, and may be this file.", outcomeUnknown: true)
        }
        return nil
    }

    /// Whether nothing can be saved in the vault, or its storage can't be reached any more.
    private func stopsEveryImport(_ error: Error) async -> Bool {
        guard let e = error as? SealDriveError else { return false }
        switch e.code {
        case "Locked", "Cancelled", "PermissionDenied", "UnknownKeyEpoch", "UpdateRequired": return true
        case "Unavailable", "Storage":
            do { _ = try await sync() } catch { return true }
            return false
        default: return false
        }
    }
}
