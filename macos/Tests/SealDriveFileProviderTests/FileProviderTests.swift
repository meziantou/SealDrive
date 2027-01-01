@testable import SealDriveFileProvider
import FileProvider
import Foundation
import SealDriveKit
import Testing
import UniformTypeIdentifiers

/// What the Finder extension answers to the system, without the system: it only runs an extension of a signed app.
@Suite("Finder extension") struct FileProviderTests {
    private func tempDir(_ name: String) throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("\(name)-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    private func file(_ text: String) throws -> URL {
        let file = try tempDir("src").appendingPathComponent("file")
        try Data(text.utf8).write(to: file)
        return file
    }

    private func device(_ storage: URL, _ name: String) throws -> Connection {
        setenv("SEALDRIVE_INSECURE_TEST_KDF", "1", 1)
        return Connection(storage: .folder(storage), stateDirectory: try tempDir("state"), deviceName: name)
    }

    /// A vault, and another device that uses it.
    private func devices() async throws -> (finder: Vault, other: Vault) {
        let storage = try tempDir("vault")
        let finder = try await device(storage, "Finder").create(name: "V", password: "password-1", recoveryKey: false).vault
        return (finder, try await device(storage, "Other").unlock(.password("password-1")))
    }

    private func code(_ f: () async throws -> Void) async -> NSFileProviderError.Code? {
        do {
            try await f()
            return nil
        } catch { return (error as? NSFileProviderError)?.code }
    }

    /// The link itself stays on the disk of the Mac. With another error, the system would try again for ever.
    @Test func aSymbolicLinkIsNotSynchronized() async {
        final class Link: NSObject, NSFileProviderItem {
            let itemIdentifier = NSFileProviderItemIdentifier("new"), parentItemIdentifier = NSFileProviderItemIdentifier.rootContainer
            let filename = "Current", contentType = UTType.symbolicLink
        }
        let finder = SealDriveFileProviderExtension(domain: NSFileProviderDomain(identifier: .init("no vault"), displayName: ""))
        for options in [[], [.mayAlreadyExist]] as [NSFileProviderCreateItemOptions] {
            let answer = await code {
                try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
                    _ = finder.createItem(basedOn: Link(), fields: [], contents: nil, options: options, request: NSFileProviderRequest()) { _, _, _, error in
                        done.resume(with: error.map { .failure($0) } ?? .success(()))
                    }
                }
            }
            #expect(answer == .excludedFromSync)
        }
    }

    @Test func aFileChangedElsewhereIsNotDeleted() async throws {
        let (finder, other) = try await devices()
        let id = try await finder.importFile(try file("old"), into: "", name: "a.txt")
        let seen = Item(try await finder.stat(id)).itemVersion
        try await other.sync()
        try await other.importVersion(try file("new"), of: id, baseVersion: nil)
        try await finder.sync()
        #expect(await code { try await finder.delete(id, baseVersion: seen, recursive: false) } == .deletionRejected)
        #expect(try await finder.stat(id).state == "active")

        // The system then has the new version.
        let current = Item(try await finder.stat(id)).itemVersion
        try await finder.delete(id, baseVersion: current, recursive: false)
        #expect(try await finder.listTrash().map(\.id) == [id])
        // Asked again, or for an item that never was in the vault.
        try await finder.delete(id, baseVersion: current, recursive: false)
        try await finder.delete(String(repeating: "7", count: 32), baseVersion: current, recursive: false)
    }

    @Test func aDeletionWithoutAKnownVersionIsDone() async throws {
        let (finder, _) = try await devices()
        for version in [Data(), NSFileProviderItemVersion.beforeFirstSyncComponent] {
            let id = try await finder.importFile(try file("a"), into: "", name: "a.txt")
            try await finder.delete(id, baseVersion: NSFileProviderItemVersion(contentVersion: version, metadataVersion: version), recursive: false)
            #expect(try await finder.list().isEmpty)
        }
    }

    @Test func aFolderIsOnlyDeletedWithItsContentIfAsked() async throws {
        let (finder, _) = try await devices()
        let folder = try await finder.createFolder(in: "", name: "Docs")
        try await finder.importFile(try file("a"), into: folder, name: "a.txt")
        let version = Item(try await finder.stat(folder)).itemVersion
        #expect(await code { try await finder.delete(folder, baseVersion: version, recursive: false) } == .directoryNotEmpty)
        #expect(try await finder.list().count == 1)
        try await finder.delete(folder, baseVersion: version, recursive: true)
        #expect(try await finder.list().isEmpty)
    }

    /// The extension was ended after the save, and before its answer.
    @Test func anItemCreatedAgainIsTheSame() async throws {
        let (finder, _) = try await devices()
        // As Finder gives it, and as the vault may have it.
        let name = "re\u{301}sume\u{301}.txt"
        let id = try await finder.importFile(try file("a"), into: "", name: name.precomposedStringWithCanonicalMapping)
        func existing(_ name: String, _ contents: URL?, _ mayAlreadyExist: Bool = false) async throws -> String? {
            try await finder.existingItem(in: "", name: name, isFolder: contents == nil, contents: contents, mayAlreadyExist: mayAlreadyExist)?.id
        }
        #expect(try await existing(name, try file("a")) == id)
        #expect(try await existing(name, try file("b")) == nil)
        #expect(try await existing("other.txt", try file("a")) == nil)
        #expect(try await existing(name, nil) == nil, "a folder is not a file")

        let folder = try await finder.createFolder(in: "", name: "Docs")
        #expect(try await existing("Docs", nil) == folder)
        try await finder.importFile(try file("a"), into: folder, name: "a.txt")
        #expect(try await existing("Docs", nil) == nil, "it is another folder")
        #expect(try await existing("Docs", nil, true) == folder)
    }

    @Test func onlyWhatTheSystemKnowsIsFollowed() async throws {
        let (finder, other) = try await devices()
        let (docs, hidden) = (try await finder.createFolder(in: "", name: "Docs"), try await finder.createFolder(in: "", name: "Hidden"))
        var ids: [String: String] = [:]
        for name in ["changed", "deleted", "moved", "same"] { ids[name] = try await finder.importFile(try file(name), into: docs, name: name) }
        let tracker = ChangeTracker()
        tracker.enumerated("", try await finder.list())
        tracker.enumerated(docs, try await finder.list(docs))
        #expect(try await tracker.changes(in: finder) == ([], []))

        try await other.sync()
        try await other.importVersion(try file("new"), of: ids["changed"]!, baseVersion: nil)
        try await other.trash([ids["deleted"]!])
        try await other.move(ids["moved"]!, to: hidden)
        try await other.importFile(try file("a"), into: docs, name: "added")
        try await other.importFile(try file("a"), into: hidden, name: "not enumerated")
        try await finder.sync()
        let (updated, deleted) = try await tracker.changes(in: finder)
        #expect(updated.map(\.name).sorted() == ["added", "changed", "moved"] && deleted == [ids["deleted"]!])
        #expect(updated.first { $0.name == "moved" }?.parent == hidden)
        #expect(try await tracker.changes(in: finder) == ([], []), "said once")

        try await other.trash([docs])
        try await finder.sync()
        #expect(try await tracker.changes(in: finder).deleted.contains(docs))
    }

    @Test func errorsSayWhetherToTryAgain() async throws {
        let (finder, _) = try await devices()
        let folder = try await finder.createFolder(in: "", name: "Docs")
        func mapped(_ f: () async throws -> Void) async -> NSFileProviderError.Code? { await code { do { try await f() } catch { throw mapError(error) } } }
        #expect(await mapped { _ = try await finder.stat(String(repeating: "7", count: 32)) } == .noSuchItem)
        #expect(await mapped { _ = try await finder.createFolder(in: "", name: "Docs") } == .filenameCollision)
        #expect(await mapped { throw NSFileProviderError(.directoryNotEmpty) } == .directoryNotEmpty)
        finder.lockVault()
        #expect(await mapped { _ = try await finder.list(folder) } == .notAuthenticated)
    }

}
