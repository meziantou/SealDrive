import SealDriveKit
import Foundation
import Testing

@Suite("Copy on this Mac") struct OfflineCopyTests {
    @Test func aVaultIsUsedWithoutItsFolder() async throws {
        let parent = tempDir("nas")
        let (folder, away) = (parent.appendingPathComponent("vault"), parent.appendingPathComponent("away"))
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let office = try await device(folder, "Office").create(name: "V", password: "password-1", recoveryKey: false)
        let content = randomData(200_000)
        let id = try await office.vault.importFile(file(content), into: "", name: "a")

        let registry = VaultRegistry(root: tempDir("registry"))
        let entry = VaultEntry(vaultID: office.vaultID, name: "V", storage: .folder(folder), offline: OfflineCopy())
        let app = try await registry.connection(for: entry).unlock(.password("password-1"))
        #expect(app.isOfflineCopy)
        let report = try await app.replicate()
        #expect(report.status.missing_bytes > 0)
        #expect(try await app.downloadContent(budget: 1 << 30) == 0)

        try FileManager.default.moveItem(at: folder, to: away)
        // The app and the Finder extension share the copy.
        let finder = try await registry.connection(for: entry, role: "finder").unlock(.password("password-1"))
        let new = try await finder.createFolder(in: "", name: "offline")
        try await app.sync()
        #expect(try await app.list().map(\.name).sorted() == ["a", "offline"])
        let out = tempDir("out").appendingPathComponent("a")
        _ = try await app.exportFile(id, to: out)
        #expect(try Data(contentsOf: out) == content)
        #expect(try registry.pendingOfflineChanges(for: entry.vaultID) == 1)
        #expect(await finder.canReachContent())
        try await finder.refresh()
        do {
            try await app.replicate()
            Issue.record("synchronized without the storage")
        } catch let e as SealDriveError {
            #expect(e.isOffline)
        }

        try FileManager.default.moveItem(at: away, to: folder)
        #expect(try await app.replicate().sent == 1)
        #expect(try registry.pendingOfflineChanges(for: entry.vaultID) == 0)
        try await office.vault.sync()
        #expect(try await office.vault.stat(new).name == "offline")

        app.lockVault()
        finder.lockVault()
        try registry.deleteOfflineCopy(of: entry.vaultID)
        #expect(try FileManager.default.contentsOfDirectory(atPath: registry.root.appendingPathComponent("offline").path) == [])
    }

    @Test func theCopyKeepsTheUnlockMethodsThatTheStorageLoses() async throws {
        let folder = tempDir("nas")
        let office = try await device(folder, "Office").create(name: "V", password: "password-1", recoveryKey: false)
        _ = try await office.vault.createFolder(in: "", name: "docs")
        let registry = VaultRegistry(root: tempDir("registry"))
        let entry = VaultEntry(vaultID: office.vaultID, name: "V", storage: .folder(folder), offline: OfflineCopy())
        let app = try await registry.connection(for: entry).unlock(.password("password-1"))
        #expect(try await !app.replicate().unlock_methods_lost)
        try FileManager.default.removeItem(at: folder.appendingPathComponent("keys"))
        #expect(try await app.replicate().unlock_methods_lost)
        app.lockVault()
        let again = try await registry.connection(for: entry).unlock(.password("password-1"))
        #expect(try await again.list().map(\.name) == ["docs"])
    }

    @Test func workingOfflineIsForEveryProcess() async throws {
        let folder = tempDir("nas")
        let office = try await device(folder, "Office").create(name: "V", password: "password-1", recoveryKey: false)
        let registry = VaultRegistry(root: tempDir("registry"))
        let entry = VaultEntry(vaultID: office.vaultID, name: "V", storage: .folder(folder), offline: OfflineCopy())
        let app = try await registry.connection(for: entry).unlock(.password("password-1"))
        try await app.replicate()
        #expect(!registry.isWorkingOffline(entry.vaultID))
        try registry.setWorkingOffline(true, for: entry.vaultID)
        #expect(registry.isWorkingOffline(entry.vaultID))

        let finder = try await registry.connection(for: entry, role: "finder").unlock(.password("password-1"))
        let new = try await finder.createFolder(in: "", name: "offline")
        try await finder.refresh()
        for vault in [app, finder] {
            let error = await #expect(throws: SealDriveError.self) { try await vault.replicate() }
            #expect(error?.isOffline == true)
        }
        #expect(try registry.pendingOfflineChanges(for: entry.vaultID) == 1)

        try registry.setWorkingOffline(false, for: entry.vaultID)
        try registry.setWorkingOffline(false, for: entry.vaultID)
        #expect(try await app.replicate().sent == 1)
        try await office.vault.sync()
        #expect(try await office.vault.stat(new).name == "offline")
    }

    /// What "Forget" asks about, once the vault is locked.
    @Test func whatIsOnlyInTheCopyIsCounted() async throws {
        let folder = tempDir("nas")
        let office = try await device(folder, "Office").create(name: "V", password: "password-1", recoveryKey: false)
        let registry = VaultRegistry(root: tempDir("registry"))
        var entry = VaultEntry(vaultID: office.vaultID, name: "V", storage: .folder(folder), offline: OfflineCopy())
        #expect(registry.changesOnlyInCopy(of: entry) == .none, "no copy yet")
        let app = try await registry.connection(for: entry).unlock(.password("password-1"))
        try await app.replicate()
        #expect(registry.changesOnlyInCopy(of: entry) == .none)
        let file = try await app.importFile(folder.appendingPathComponent("sealdrive.json"), into: "", name: "a.txt")
        #expect(registry.changesOnlyInCopy(of: entry) == .some(1))
        let node = try await app.stat(file)
        _ = try app.keepDraft(Data("typed".utf8), of: node, baseVersion: node.version)
        app.lockVault()
        #expect(registry.changesOnlyInCopy(of: entry) == .some(2))
        #expect(registry.changesOnlyInCopy(of: entry).warning?.contains("2 changes") == true)

        // A folder that can't be read is not an empty one.
        let pending = registry.root.appendingPathComponent("offline/\(entry.vaultID)/copy/pending")
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: pending.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: pending.path) }
        #expect(throws: (any Error).self) { try registry.pendingOfflineChanges(for: entry.vaultID) }
        guard case .unknown = registry.changesOnlyInCopy(of: entry) else {
            Issue.record("changes that can't be counted pass for none")
            return
        }
        // Without a copy, nothing is deleted.
        entry.offline = nil
        #expect(registry.changesOnlyInCopy(of: entry) == .none)
    }

    @Test func listsSavedBeforeOfflineCopiesStillLoad() throws {
        let registry = VaultRegistry(root: tempDir("registry"))
        let old = #"[{"vaultID":"01","name":"Old","storage":{"folder":{"_0":"file:///tmp/v"}}}]"#
        try Data(old.utf8).write(to: registry.root.appendingPathComponent("vaults.json"))
        #expect(try registry.load() == [VaultEntry(vaultID: "01", name: "Old", storage: .folder(URL(string: "file:///tmp/v")!))])
        let entry = VaultEntry(vaultID: "02", name: "New", storage: .folder(URL(string: "file:///tmp/v")!), offline: OfflineCopy(remountURL: URL(string: "smb://nas/share")))
        try registry.save([entry])
        #expect(try registry.load() == [entry])
    }

    @Test func theStateSaysWhatIsMissing() {
        var s = OfflineState()
        #expect(s.summary == "Connecting…")
        s.link = .disconnected
        #expect(s.summary == "Offline")
        s.status.pending_changes = 1
        #expect(s.summary == "Offline, 1 change waiting")
        s.link = .workingOffline
        #expect(s.summary == "Working offline, 1 change waiting")
        s.link = .connected
        #expect(s.summary == "Sending 1 change…")
        s.status = ReplicationStatus(total_bytes: 40_000_000_000, missing_bytes: 28_000_000_000)
        #expect(s.summary == "Copying \(Int64(12_000_000_000).formatted(.byteCount(style: .file))) of \(Int64(40_000_000_000).formatted(.byteCount(style: .file)))")
        s.status.missing_bytes = 0
        #expect(s.summary == "Up to date")
    }
}
