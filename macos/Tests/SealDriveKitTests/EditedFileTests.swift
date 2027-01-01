import SealDriveKit
import Foundation
import Testing

@Suite("Finder saves, transfers and secrets") struct EditedFileTests {
    /// What Finder gives after a file was deleted on another device.
    @Test func anEditedFileThatWasDeletedMeanwhileIsKept() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        func content(_ id: String) async throws -> String {
            String(decoding: try await vault.read(try await vault.stat(id), limit: 1000), as: UTF8.self)
        }
        let folder = try await vault.createFolder(in: "", name: "Docs")
        func edited() -> URL { file(Data("edited".utf8)) }
        // There: a new version of the same file.
        let kept = try await vault.importFile(file(Data("old".utf8)), into: folder, name: "a.txt")
        #expect(try await vault.saveEdited(edited(), of: kept, baseVersion: nil, name: "a.txt", in: folder) == kept)
        #expect(try await vault.versions(kept).count == 2)
        // In the recycle bin, then deleted for good.
        try await vault.trash([kept])
        let second = try await vault.saveEdited(edited(), of: kept, baseVersion: nil, name: "a.txt", in: folder)
        let added = try await vault.stat(second)
        #expect(added.name == "a.txt" && added.parent == folder && second != kept)
        #expect(try await content(second) == "edited")
        try await vault.trash([second])
        _ = try await vault.emptyTrash()
        let third = try await vault.saveEdited(edited(), of: second, baseVersion: nil, name: "a.txt", in: folder)
        #expect(try await vault.list(folder).map(\.id) == [third])
        // With its folder: in the root folder, next to the one that has its name.
        try await vault.importFile(file(Data("other".utf8)), into: "", name: "a.txt")
        try await vault.trash([folder])
        let last = try await vault.saveEdited(edited(), of: third, baseVersion: nil, name: "a.txt", in: folder)
        #expect(try await content(last) == "edited")
        #expect(try await vault.list().map(\.name) == ["a (1).txt", "a.txt"])
    }

    @Test func aTransferCanBeFollowedAndCancelled() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let size = 400_000_000
        let source = tempDir("src").appendingPathComponent("large.bin")
        try Data().write(to: source)
        #expect(truncate(source.path, off_t(size)) == 0)
        let progress = Progress(totalUnitCount: Int64(size))
        let task = Task { try await vault.importFile(source, into: "", progress: progress) }
        while progress.completedUnitCount == 0, progress.fractionCompleted < 1 { try await Task.sleep(for: .milliseconds(1)) }
        task.cancel()
        do {
            _ = try await task.value
            Issue.record("the import was not cancelled")
        } catch let e as SealDriveError {
            #expect(e.code == "Cancelled")
        }
        #expect(progress.completedUnitCount < size)
        #expect(try await vault.list().isEmpty)
    }

    @Test func aLongNameGivesAShortVersion() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let node = try await vault.stat(try await vault.createFolder(in: "", name: String(repeating: "a", count: 200)))
        #expect(node.metadataVersion.count <= 128)
        try await vault.rename(node.id, to: "b")
        #expect(try await vault.stat(node.id).metadataVersion != node.metadataVersion)
    }

    @Test func newSecretsAreChecked() throws {
        #expect(!PasswordStrength(of: "").ok && !PasswordStrength(of: "password1234").ok)
        #expect(PasswordStrength(of: "password1234").hint != nil)
        #expect(PasswordStrength(of: "correct horse battery staple").score >= 3)

        let words = (1...24).map { "word\($0)" }
        for _ in 0..<20 {
            let check = RecoveryKeyCheck(words.joined(separator: " "))
            #expect(Set(check.positions).count == 3)
            #expect(check.accepts(check.positions.map { " Word\($0) " }))
            #expect(!check.accepts(["", "", ""]) && !check.accepts([]) && !check.accepts(check.positions.reversed().map { "word\($0)" }))
        }
    }

    @Test func lostUnlockMethodsAreReported() async throws {
        let root = tempDir("vault")
        let vault = try await device(root, "Mac").create(name: "V", password: "password-1", recoveryKey: true).vault
        #expect(try await vault.verify(full: false).unlockMethodsMessage == nil)
        let recovery = try #require(try await vault.keySlots().first { $0.kind == "recovery" })
        try FileManager.default.removeItem(at: root.appendingPathComponent("keys/\(recovery.id).key"))
        let report = try await vault.verify(full: false)
        #expect(!report.ok && report.missing_unlock_methods == ["recovery key (\(recovery.id))"] && report.unlockMethodsMessage?.contains("recovery key") == true)
        try await vault.confirmDate()
    }
}
