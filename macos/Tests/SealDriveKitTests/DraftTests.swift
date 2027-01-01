@testable import SealDriveKit
import Foundation
import Testing

private let old = Data("original".utf8)
private let new = Data("changed before the lid was closed".utf8)

/// What the app does with the texts being edited when their vault is locked, and when it is unlocked again.
@MainActor @Suite("Drafts") struct DraftTests {
    /// As the app's editor, without its window.
    private final class Text: EditedText {
        let file: NodeInfo
        var vault: Vault
        var draft: String?
        var saves = 0
        var name: String { file.name }

        init(_ file: NodeInfo, in vault: Vault) { (self.file, self.vault) = (file, vault) }

        func keepDraft() throws { draft = try vault.keepDraft(new, of: file, baseVersion: file.version) }
        func saveForGood() async throws {
            try await vault.writeVersion(new, of: file.id, baseVersion: file.version)
            saves += 1
            if let draft { try vault.deleteDraft(draft) }
        }
        func use(_ vault: Vault) { self.vault = vault }
    }

    /// A vault with one file, that a Mac edits. Its storage and the Mac's disk can fail.
    @MainActor private final class Mac {
        let storage = tempDir("vault")
        let registry = VaultRegistry(root: tempDir("app"))
        let texts = UnsavedTexts()
        let entry: VaultEntry
        let id: String
        var vault: Vault
        var messages: [String] = []

        init() async throws {
            let created = try await device(storage, "Mac").create(name: "D", password: "password-1", recoveryKey: false)
            entry = VaultEntry(vaultID: created.vaultID, name: "D", storage: .folder(storage))
            vault = try await registry.connection(for: entry).unlock(.password("password-1"))
            id = try await vault.importFile(file(old), into: "", name: "notes.txt")
        }

        var state: URL { registry.connection(for: entry).stateDirectory }
        var drafts: Int { (try? registry.pendingDrafts(for: entry)) ?? -1 }

        func lock(_ edited: [Text]) { texts.save(edited, of: entry.vaultID, thenLock: vault) { self.messages.append($0) } }
        func unlock() async throws -> DraftsReport {
            vault = try await registry.connection(for: entry).unlock(.password("password-1"))
            return try await texts.saveDrafts(of: entry.vaultID, in: vault)
        }
        func edited() async throws -> Text { Text(try await vault.stat(id), in: vault) }
        func content() async throws -> Data { try await vault.read(vault.stat(id), limit: 100) }

        /// Nothing can be created nor deleted in the folders. What is there can be read.
        func setReadOnly(_ readOnly: Bool, _ root: URL) throws {
            let inside = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isDirectoryKey])?.allObjects as? [URL] ?? []
            for folder in [root] + inside where folder.hasDirectoryPath {
                try FileManager.default.setAttributes([.posixPermissions: readOnly ? 0o500 : 0o700], ofItemAtPath: folder.path)
            }
        }
    }

    @Test func aTextIsSavedWhenItsVaultIsLocked() async throws {
        let mac = try await Mac()
        let text = try await mac.edited()
        mac.lock([text])
        #expect(mac.texts.isSaving && !mac.vault.isLocked && mac.drafts == 1, "on the disk before anything is waited for")
        await mac.texts.waitForSaves()
        #expect(text.saves == 1 && mac.vault.isLocked && mac.texts.isEmpty && mac.drafts == 0 && mac.messages.isEmpty)
        #expect(mac.texts.quitQuestion == nil)
        let report = try await mac.unlock()
        #expect(report.savedMessage == nil && report.waitingMessage == nil)
        #expect(try await mac.content() == new)
        #expect(try await mac.vault.versions(mac.id).count == 2)
    }

    @Test func aTextThatCannotBeSavedIsKeptUntilTheNextUnlock() async throws {
        let mac = try await Mac()
        let text = try await mac.edited()
        let away = tempDir("away").appendingPathComponent("vault")
        try FileManager.default.moveItem(at: mac.storage, to: away)
        mac.lock([text])
        await mac.texts.waitForSaves()
        #expect(mac.vault.isLocked && mac.drafts == 1)
        #expect(mac.messages.count == 1 && mac.messages[0].hasPrefix("The changes made to notes.txt could not be saved before its vault was locked: "))
        #expect(mac.messages[0].hasSuffix("They are kept on this Mac, encrypted, and will be saved when you unlock the vault."))
        let question = try #require(mac.texts.quitQuestion)
        #expect(!question.losesChanges && question.title == "The changes made to notes.txt are not in the vault yet.")
        for file in try FileManager.default.contentsOfDirectory(at: mac.state, includingPropertiesForKeys: nil) {
            let content = try Data(contentsOf: file)
            #expect(content.range(of: new) == nil && content.range(of: Data("notes.txt".utf8)) == nil, "\(file.lastPathComponent) can be read")
        }

        // The drive is connected again.
        try FileManager.default.moveItem(at: away, to: mac.storage)
        let report = try await mac.unlock()
        #expect(report.savedMessage == "The changes made to notes.txt were not saved before the vault was locked, or before SealDrive ended. They are saved now.")
        #expect(report.waitingMessage == nil && mac.texts.isEmpty && mac.drafts == 0)
        #expect(try await mac.content() == new)
        #expect(try await mac.vault.versions(mac.id).count == 2)
        #expect(try await mac.vault.versionConflicts().isEmpty)
    }

    @Test func aTextThatTheDiskCannotTakeEitherStaysInMemory() async throws {
        let mac = try await Mac()
        let text = try await mac.edited()
        for folder in [mac.storage, mac.state] { try mac.setReadOnly(true, folder) }
        defer { for folder in [mac.storage, mac.state] { try? mac.setReadOnly(false, folder) } }
        mac.lock([text])
        await mac.texts.waitForSaves()
        #expect(mac.vault.isLocked && mac.drafts == 0 && !mac.texts.isEmpty)
        #expect(mac.messages.count == 1 && mac.messages[0].contains("Don't quit SealDrive, which still has them."))
        let question = try #require(mac.texts.quitQuestion)
        #expect(question.losesChanges && question.title == "Quit and lose the changes made to notes.txt?")

        // Only the disk of the Mac has space again.
        try mac.setReadOnly(false, mac.state)
        var report = try await mac.unlock()
        #expect(report.saved.isEmpty && report.waiting.map(\.name) == ["notes.txt"] && mac.drafts == 1)
        #expect(try #require(report.waitingMessage).contains("They stay on this Mac, encrypted."))
        // On the disk now: quitting loses nothing.
        #expect(mac.texts.isEmpty)

        try mac.setReadOnly(false, mac.storage)
        mac.vault.lockVault()
        report = try await mac.unlock()
        #expect(report.saved == ["notes.txt"] && report.waiting.isEmpty && mac.drafts == 0)
        #expect(try await mac.content() == new)
    }

    @Test func aTextOnlyInMemoryIsSavedWithoutTheDisk() async throws {
        let mac = try await Mac()
        // Its vault can't be used any more, and there is no draft: only the text is left.
        let text = try await mac.edited()
        let closed = try await mac.registry.connection(for: mac.entry).unlock(.password("password-1"))
        closed.lockVault()
        text.use(closed)
        mac.lock([text])
        await mac.texts.waitForSaves()
        #expect(mac.texts.quitQuestion?.losesChanges == true)
        let report = try await mac.unlock()
        #expect(report.saved == ["notes.txt"] && mac.texts.isEmpty && mac.drafts == 0)
        #expect(try await mac.content() == new)
    }

    @Test func oneTextThatFailsDoesNotKeepTheOthers() async throws {
        let mac = try await Mac()
        let good = try await mac.edited()
        let missing = NodeInfo(id: String(repeating: "7", count: 32), parent: "", kind: "file", name: "gone.txt", size: 0, mtime: nil, created_ms: 0,
                               modified_ms: 0, version: nil, versions: 0, flags: 0, state: "")
        mac.lock([Text(missing, in: mac.vault), good])
        await mac.texts.waitForSaves()
        #expect(good.saves == 1 && mac.drafts == 1 && mac.messages.count == 1 && mac.messages[0].contains("gone.txt"))
        // Its file isn't in the vault: it is saved as a new one.
        let report = try await mac.unlock()
        #expect(report.saved == ["gone.txt"] && report.newFiles == ["gone.txt"])
        #expect(try #require(report.savedMessage).hasSuffix("In a new file, as the vault doesn't have the original: gone.txt."))
        #expect(try await mac.vault.list().map(\.name).sorted() == ["gone.txt", "notes.txt"])
    }

    @Test func theUserCanGiveUpWhatCannotBeSaved() async throws {
        let mac = try await Mac()
        try mac.setReadOnly(true, mac.storage)
        defer { try? mac.setReadOnly(false, mac.storage) }
        mac.lock([try await mac.edited()])
        await mac.texts.waitForSaves()
        let report = try await mac.unlock()
        #expect(report.waiting.count == 1 && mac.drafts == 1)
        await mac.texts.discard(report, of: mac.entry.vaultID, in: mac.vault)
        #expect(mac.drafts == 0 && mac.texts.isEmpty)
        #expect(try await mac.content() == old)
    }

    @Test func aVaultLockedAgainKeepsItsDrafts() async throws {
        let mac = try await Mac()
        _ = try mac.vault.keepDraft(new, of: try await mac.vault.stat(mac.id), baseVersion: nil)
        mac.vault.lockVault()
        await #expect(throws: SealDriveError.self) { try await mac.texts.saveDrafts(of: mac.entry.vaultID, in: mac.vault) }
        #expect(throws: SealDriveError.self) { try mac.vault.keepDraft(new, of: NodeInfo.example, baseVersion: nil) }
        #expect(mac.drafts == 1)
        #expect(try await mac.unlock().saved == ["notes.txt"])
    }

    /// Kept while it is typed: nothing locks the vault when the app crashes.
    @Test func aTextIsKeptBeforeACrash() async throws {
        let mac = try await Mac()
        let node = try await mac.vault.stat(mac.id)
        var draft: String?
        for text in ["cha", "changed"] { draft = try mac.vault.keepDraft(Data(text.utf8), of: node, baseVersion: node.version, replacing: draft) }
        #expect(mac.drafts == 1)
        // The next session, without the end of this one.
        let report = try await mac.unlock()
        #expect(report.saved == ["notes.txt"] && report.newFiles.isEmpty && mac.drafts == 0)
        #expect(try await mac.content() == Data("changed".utf8))
        #expect(try await mac.vault.versions(mac.id).count == 2)
    }

    @Test func theDraftOfATextBeingEditedIsNotSavedForIt() async throws {
        let mac = try await Mac()
        let node = try await mac.vault.stat(mac.id)
        let edited = try mac.vault.keepDraft(new, of: node, baseVersion: node.version)
        _ = try mac.vault.keepDraft(new, of: .example, baseVersion: nil)
        let report = try await mac.texts.saveDrafts(of: mac.entry.vaultID, in: mac.vault, except: { [edited] })
        #expect(report.saved == ["a"] && mac.drafts == 1)
        #expect(try await mac.content() == old)
    }

    @Test(.timeLimit(.minutes(1))) func changesAreKeptAfterAPauseAndWhileTyping() async throws {
        var kept = 0
        let schedule = DraftSchedule(pause: .milliseconds(200), most: .milliseconds(1000)) { kept += 1 }
        schedule.changed()
        while kept == 0 { try await Task.sleep(for: .milliseconds(5)) }
        // No pause, but not later than the longest time. A busy machine can stop this test for a while, which is a pause
        // too: a long one here, so only the longest time can end it.
        let typing = DraftSchedule(pause: .seconds(120), most: .milliseconds(1000)) { kept += 1 }
        let start = ContinuousClock.now
        while kept == 1 {
            typing.changed()
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(start.duration(to: .now) >= .milliseconds(990))
        // Saved in the vault meanwhile.
        typing.cancel()
        schedule.changed()
        schedule.cancel()
        try await Task.sleep(for: .milliseconds(400))
        #expect(kept == 2)
    }

    /// The vault stays open for the drafts of the files that Finder still has, and a new session waits for them.
    @Test func filesThatFinderCouldNotSaveAreEncrypted() async throws {
        let mac = try await Mac()
        let docs = try await mac.vault.createFolder(in: "", name: "Docs")
        let folder = tempDir("finder")
        let new = ["notes.txt": "edited", "Docs/new.txt": "new", "Docs/Missing/deep.txt": "deep", ".DS_Store": "", "Docs/.DS_Store": ""]
        for (path, text) in new {
            let file = folder.appendingPathComponent(path)
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data(text.utf8).write(to: file)
        }
        // Without its storage.
        let away = tempDir("away").appendingPathComponent("vault")
        try FileManager.default.moveItem(at: mac.storage, to: away)
        let vault = mac.vault
        var kept = KeptFinderFiles()
        let finder = Task {
            try? await Task.sleep(for: .milliseconds(100))
            kept = await vault.encryptFinderFiles(in: folder)
        }
        mac.texts.save([], of: mac.entry.vaultID, after: finder, thenLock: vault) { mac.messages.append($0) }
        #expect(!vault.isLocked)
        await mac.texts.waitForSaves(of: mac.entry.vaultID)
        #expect(vault.isLocked && mac.drafts == 3 && mac.messages.isEmpty)
        #expect(kept.encrypted.sorted() == ["deep.txt", "new.txt", "notes.txt"] && kept.left == [])
        #expect(!FileManager.default.fileExists(atPath: folder.path))

        try FileManager.default.moveItem(at: away, to: mac.storage)
        let report = try await mac.unlock()
        #expect(report.saved.sorted() == ["deep.txt", "new.txt", "notes.txt"] && report.newFiles.sorted() == ["deep.txt", "new.txt"])
        #expect(try await mac.content() == Data("edited".utf8))
        #expect(try await mac.vault.list(docs).map(\.name).sorted() == ["deep.txt", "new.txt"])
    }

    @Test func aFileThatCannotBeADraftIsLeft() async throws {
        let mac = try await Mac()
        let folder = tempDir("finder")
        try Data("too long".utf8).write(to: folder.appendingPathComponent("long.txt"))
        try Data("ok".utf8).write(to: folder.appendingPathComponent("ok.txt"))
        try FileManager.default.createSymbolicLink(at: folder.appendingPathComponent("link"), withDestinationURL: folder.appendingPathComponent("ok.txt"))
        let closed = folder.appendingPathComponent("closed")
        try FileManager.default.createDirectory(at: closed, withIntermediateDirectories: true)
        try Data("x".utf8).write(to: closed.appendingPathComponent("x.txt"))
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: closed.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: closed.path) }
        let kept = await mac.vault.encryptFinderFiles(in: folder, limit: 4)
        #expect(kept.encrypted == ["ok.txt"] && kept.left.sorted() == ["closed", "link", "long.txt"])
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted() == ["closed", "link", "long.txt"])
        // Its vault is locked: nothing is deleted.
        mac.vault.lockVault()
        #expect(await mac.vault.encryptFinderFiles(in: folder).encrypted == [])
        #expect(FileManager.default.fileExists(atPath: folder.appendingPathComponent("long.txt").path))
    }
}

private extension NodeInfo {
    static let example = NodeInfo(id: String(repeating: "7", count: 32), parent: "", kind: "file", name: "a", size: 0, mtime: nil, created_ms: 0, modified_ms: 0,
                                  version: nil, versions: 0, flags: 0, state: "")
}
