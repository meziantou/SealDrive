import SealDriveKit
import Foundation
import Testing

/// Fast, insecure KDF parameters: tests only (the core refuses weak parameters otherwise).
let testKDF: Void = { setenv("SEALDRIVE_INSECURE_TEST_KDF", "1", 1) }()

func tempDir(_ name: String = "cs") -> URL {
    let u = FileManager.default.temporaryDirectory.appendingPathComponent("\(name)-\(UUID().uuidString)")
    try! FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
    return u
}

func device(_ vault: URL, _ name: String) -> Connection {
    _ = testKDF
    return Connection(storage: .folder(vault), stateDirectory: tempDir("state"), deviceName: name)
}

func file(_ bytes: Data) -> URL {
    let u = tempDir("src").appendingPathComponent("f.bin")
    try! bytes.write(to: u)
    return u
}

func randomData(_ n: Int) -> Data {
    var d = Data(count: n)
    d.withUnsafeMutableBytes { arc4random_buf($0.baseAddress!, n) }
    return d
}

@Suite("SealDriveKit") struct SealDriveKitTests {
    @Test func createImportExportAndUnlock() async throws {
        let root = tempDir("vault")
        let created = try await device(root, "Mac A").create(name: "Docs", password: "password-1", recoveryKey: true, publicLabel: "Docs label")
        let (vault, phrase) = (created.vault, created.recoveryKey)
        #expect(created.problem == nil)
        #expect(try await vault.call("vault_id", as: String.self) == created.vaultID)
        #expect(phrase?.split(separator: " ").count == 24)
        #expect(try await vault.displayName() == "Docs")
        let content = randomData(3_000_000)
        let folder = try await vault.createFolder(in: "", name: "Reports")
        let id = try await vault.importFile(file(content), into: folder, name: "big.bin")
        let out = tempDir("out").appendingPathComponent("big.bin")
        #expect(try await vault.exportFile(id, to: out) == 3_000_000)
        #expect(try Data(contentsOf: out) == content)
        #expect(try await vault.resolvePath("/Reports/big.bin") == id)

        // Locked: the handle refuses every call.
        vault.lockVault()
        await #expect(throws: SealDriveError.self) { try await vault.list() }

        // Public info without a key, wrong password, recovery key.
        let other = device(root, "Mac B")
        let info = try await other.probe()
        #expect(info.label == "Docs label")
        do {
            _ = try await other.unlock(.password("wrong"))
            Issue.record("a wrong password unlocked the vault")
        } catch let e as SealDriveError {
            #expect(e.code == "WrongCredentials")
        }
        let v2 = try await other.unlock(.recoveryKey(phrase!))
        #expect(try await v2.list(folder).map(\.name) == ["big.bin"])
    }

    @Test func aFileThatFailsDoesNotStopAnImport() async throws {
        let root = tempDir("vault")
        let vault = try await device(root, "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let dir = tempDir("src")
        let files = ["a.txt", "gone.txt", "z.txt"].map { dir.appendingPathComponent($0) }
        try Data("a".utf8).write(to: files[0])
        try Data("z".utf8).write(to: files[2])
        let report = await vault.importFiles(files, into: "")
        #expect(report.left.map(\.path) == ["gone.txt"] && report.saved == 2 && report.stopped == nil)
        #expect(try await vault.list().map(\.name) == ["a.txt", "z.txt"])
        let check = try await vault.verify(full: true)
        #expect(check.full)
        #expect(check.damaged_files == [])
        #expect(check.recovery_pending == 0)
        #expect(try await !vault.verify(full: false).full)

        // The storage is gone: stops at once.
        let away = root.deletingLastPathComponent().appendingPathComponent("away-\(UUID().uuidString)")
        try FileManager.default.moveItem(at: root, to: away)
        let stopped = await vault.importFiles([files[0], files[2]], into: "")
        #expect(stopped.stopped != nil && stopped.saved == 0 && stopped.left.map(\.path) == ["a.txt", "z.txt"] && stopped.left.map { $0.message == nil } == [false, true])
        #expect(!FileManager.default.fileExists(atPath: root.path))
    }

    @Test func aFolderIsImportedWithItsContent() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let photos = tempDir("src").appendingPathComponent("Photos")
        try FileManager.default.createDirectory(at: photos.appendingPathComponent("2026/empty"), withIntermediateDirectories: true)
        try Data("a".utf8).write(to: photos.appendingPathComponent("a.txt"))
        try Data("b".utf8).write(to: photos.appendingPathComponent("2026/b.txt"))
        try Data().write(to: photos.appendingPathComponent(".DS_Store"))
        // Followed, it would never end.
        try FileManager.default.createSymbolicLink(at: photos.appendingPathComponent("loop"), withDestinationURL: photos)

        for _ in 0..<2 {
            let report = await vault.importFiles([photos], into: "")
            #expect(report.left.map(\.path) == ["Photos/loop"] && !report.canRetry && report.saved == 2)
        }
        let root = try await vault.list()
        #expect(Set(root.map(\.name)) == ["Photos", "Photos (1)"])
        for folder in root {
            let items = try await vault.list(folder.id)
            #expect(Set(items.map(\.name)) == ["a.txt", "2026"])
            let year = try #require(items.first { $0.isFolder })
            #expect(try await Set(vault.list(year.id).map(\.name)) == ["b.txt", "empty"])
        }
    }

    @Test func movedItemsKeepTheOnesThatHaveTheirName() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let top = try await vault.createFolder(in: "", name: "Top")
        let sub = try await vault.createFolder(in: top, name: "Sub")
        let first = try await vault.importFile(file(Data("1".utf8)), into: top, name: "a.txt")
        let second = try await vault.importFile(file(Data("2".utf8)), into: "", name: "a.txt")
        try await vault.moveKeepingBoth(second, to: top)
        #expect(try await vault.list().map(\.name) == ["Top"])
        #expect(try await vault.list(top).map(\.name) == ["Sub", "a (1).txt", "a.txt"])
        // Already there.
        try await vault.moveKeepingBoth(first, to: top)
        #expect(try await vault.stat(first).name == "a.txt")
        try await vault.moveKeepingBoth(first, to: "")
        try await vault.moveKeepingBoth(first, to: "")
        #expect(try await vault.list().map(\.name) == ["Top", "a.txt"])
        // A folder can't go into itself.
        await #expect(throws: SealDriveError.self) { try await vault.moveKeepingBoth(top, to: sub) }
        #expect(try await vault.list().map(\.name) == ["Top", "a.txt"])
    }

    @Test func copiedItemsKeepOrReplaceTheOnesThatHaveTheirName() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        func text(_ id: String) async throws -> String { String(decoding: try await vault.read(vault.stat(id), limit: 100), as: UTF8.self) }
        let top = try await vault.createFolder(in: "", name: "Top")
        let sub = try await vault.createFolder(in: top, name: "Sub")
        let a = try await vault.importFile(file(Data("1".utf8)), into: top, name: "a.txt")
        // Where it is.
        let same = try await vault.copy(a, to: top)
        #expect(try await vault.stat(same).name == "a (1).txt")
        // A folder, with what it contains.
        let other = try await vault.copy(top, to: "")
        #expect(try await vault.list().map(\.name) == ["Top", "Top (1)"])
        #expect(try await vault.list(other).map(\.name) == ["Sub", "a (1).txt", "a.txt"])
        await #expect(throws: SealDriveError.self) { try await vault.copy(top, to: sub) }

        let old = try await vault.importFile(file(Data("old".utf8)), into: sub, name: "a.txt")
        try await vault.copy(a, to: sub, replacing: vault.stat(old))
        let new = try #require(try await vault.list(sub).first)
        #expect(try await vault.list(sub).map(\.name) == ["a.txt"])
        #expect(try await text(new.id) == "1")
        #expect(try await text(a) == "1")
        #expect(try await vault.listTrash().map(\.id) == [old])
    }

    @Test func changesAreUndoneAndRedone() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let top = try await vault.createFolder(in: "", name: "Top")
        let a = try await vault.importFile(file(Data("1".utf8)), into: "", name: "a.txt")
        let b = try await vault.importFile(file(Data("2".utf8)), into: "", name: "b.txt")
        let old = try await vault.importFile(file(Data("old".utf8)), into: top, name: "a.txt")
        /// The items at the root, in the folder, and in the recycle bin.
        func state() async throws -> [[String]] {
            [try await vault.list().map { "\($0.name)=\($0.id)" }, ((try? await vault.list(top)) ?? []).map { "\($0.name)=\($0.id)" }, try await vault.listTrash().map(\.id).sorted()]
        }
        func check(creating: Bool = false, _ f: (inout FileChange) async throws -> Void) async throws {
            let before = try await state()
            var change = FileChange()
            try await f(&change)
            let after = try await state()
            #expect(before != after && !change.isEmpty)
            for _ in 0..<2 {
                #expect(await vault.make(change.reversed) == [])
                // What was created goes to the recycle bin.
                #expect(try await state().prefix(creating ? 2 : 3) == before.prefix(creating ? 2 : 3))
                #expect(await vault.make(change) == [])
                #expect(try await state() == after)
            }
            #expect(await vault.make(change.reversed) == [])
        }
        try await check { c in try await vault.recording([a], in: &c) { try await vault.rename(a, to: "c.txt") } }
        try await check { c in try await vault.recording([b], in: &c) { try await vault.moveKeepingBoth(b, to: top) } }
        // With a number, as its name is taken.
        try await check { c in try await vault.recording([a], in: &c) { try await vault.moveKeepingBoth(a, to: top) } }
        try await check { c in try await vault.recording([a, top], in: &c) { try await vault.trash([a, top]) } }
        try await check { c in try await vault.recording([old, a], in: &c) { try await vault.move(a, to: top, replacing: vault.stat(old)) } }
        try await check(creating: true) { c in
            let new = try await vault.recording([old], in: &c) { try await vault.copy(a, to: top, replacing: vault.stat(old)) }
            await vault.recordCreation(of: new, in: &c)
        }

        // What was done before a failure.
        var change = FileChange()
        await #expect(throws: SealDriveError.self) {
            try await vault.recording([a, b], in: &change) {
                try await vault.rename(a, to: "c.txt")
                try await vault.rename(b, to: "c.txt")
            }
        }
        #expect(await vault.make(change.reversed) == [])
        #expect(try await vault.stat(a).name == "a.txt")
        // Nothing changed.
        change = FileChange()
        try await vault.recording([a], in: &change) { try await vault.rename(a, to: "a.txt") }
        #expect(change.isEmpty)
    }

    @Test func undoLeavesWhatWasChangedSince() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let (a, b) = (try await vault.createFolder(in: "", name: "a"), try await vault.createFolder(in: "", name: "b"))
        var change = FileChange()
        try await vault.recording([a, b], in: &change) {
            try await vault.rename(a, to: "a2")
            try await vault.rename(b, to: "b2")
        }
        try await vault.rename(a, to: "other")
        #expect(await vault.make(change.reversed).count == 1)
        #expect(try await vault.list().map(\.name) == ["b", "other"])

        // Its old name is taken: nothing is replaced.
        change = FileChange()
        try await vault.recording([a], in: &change) { try await vault.rename(a, to: "a3") }
        try await vault.rename(b, to: "other")
        #expect(await vault.make(change.reversed).count == 1)
        #expect(try await vault.list().map(\.name) == ["a3", "other"])

        // Already restored, then deleted for good.
        change = FileChange()
        try await vault.recording([a], in: &change) { try await vault.trash([a]) }
        try await vault.restore(a)
        #expect(await vault.make(change.reversed) == [])
        try await vault.trash([a])
        _ = try await vault.emptyTrash()
        #expect(await vault.make(change.reversed).count == 1)
        #expect(try await vault.list().map(\.name) == ["other"])
    }

    @Test func aTakenNameIsReplacedKeptOrSkipped() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let (dir, dir2) = (tempDir("src"), tempDir("src"))
        func source(_ name: String, _ content: String, in d: URL) throws -> URL {
            let u = d.appendingPathComponent(name)
            try Data(content.utf8).write(to: u)
            return u
        }
        func text(_ name: String, in parent: String = "") async throws -> String {
            let n = try #require(try await vault.list(parent).first { $0.name == name })
            return String(decoding: try await vault.read(n, limit: 100), as: UTF8.self)
        }
        func names(_ parent: String = "") async throws -> [String] { try await vault.list(parent).map(\.name).sorted() }
        let old = try await vault.importFile(file(Data("old".utf8)), into: "", name: "É.txt")

        // Same name with another case and encoding of the accent.
        let a = try source("e\u{301}.txt", "new", in: dir)
        let taken = try await vault.items(named: [a.lastPathComponent, "other"], in: "")
        #expect(taken.count == 1)
        let there = try #require(taken[a.lastPathComponent])
        #expect(there.id == old)
        #expect(await vault.importFiles([a], into: "", answers: [a: .skip]).left == [])
        #expect(try await text("É.txt") == "old")
        #expect(try await vault.versions(old).count == 1)

        // A replaced file keeps its previous versions. The second source of that name doesn't replace the first.
        let b = try source("É.txt", "second", in: dir2)
        #expect(await vault.importFiles([a, b], into: "", answers: [a: .replace(there), b: .replace(there)]).left == [])
        #expect(try await names() == ["É (1).txt", "É.txt"])
        #expect(try await text("É.txt") == "new")
        #expect(try await text("É (1).txt") == "second")
        #expect(try await vault.versions(old).count == 2)

        // A folder takes the place of a folder, which goes to the recycle bin with its content.
        let folder = try await vault.createFolder(in: "", name: "F")
        _ = try await vault.importFile(file(Data("x".utf8)), into: folder, name: "x")
        let f = dir.appendingPathComponent("F")
        try FileManager.default.createDirectory(at: f, withIntermediateDirectories: true)
        _ = try source("y", "y", in: f)
        #expect(try await vault.importFiles([f], into: "", answers: [f: .replace(vault.stat(folder))]).left == [])
        let new = try #require(try await vault.list().first { $0.name == "F" })
        #expect(new.id != folder)
        #expect(try await names(new.id) == ["y"])
        #expect(try await vault.listTrash().map(\.id) == [folder])

        // One that can't be read replaces nothing.
        let gone = dir.appendingPathComponent("F2/F")
        #expect(await vault.importFiles([gone], into: "", answers: [gone: .replace(new)]).left.count == 1)
        #expect(try await names(new.id) == ["y"])

        // A moved item too.
        let y = try #require(try await vault.list(new.id).first)
        let rootY = try await vault.importFile(file(Data("root".utf8)), into: "", name: "y")
        try await vault.move(rootY, to: new.id, replacing: y)
        #expect(try await names(new.id) == ["y"])
        #expect(try await text("y", in: new.id) == "root")
        #expect(try await Set(vault.listTrash().map(\.id)) == [folder, y.id])
    }

    @Test func aFileIsEditedInMemory() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let id = try await vault.importFile(file(Data("first".utf8)), into: "", name: "a.txt")
        let first = try await vault.stat(id)
        #expect(try await vault.read(first, limit: 100) == Data("first".utf8))
        #expect(try await vault.read(first, limit: 2) == Data("fi".utf8))
        let version = try await vault.writeVersion(Data("second".utf8), of: id, baseVersion: first.version)
        let second = try await vault.stat(id)
        #expect(second.version == version && !second.hasVersionConflict)
        #expect(try await vault.read(second, limit: 100) == Data("second".utf8))
        // The previous version is kept.
        #expect(try await vault.versions(id).count == 2)
        #expect(try await vault.read(first, limit: 100) == Data("first".utf8))
        try await vault.writeVersion(Data(), of: id, baseVersion: version)
        #expect(try await vault.read(try await vault.stat(id), limit: 100).isEmpty)
    }

    @Test func anyFileIsShownAsTextWithoutLosingAByte() {
        let every = Data((0...255).map { UInt8($0) })
        let contents: [(Data, TextContent.Format, Bool)] = [
            (Data(), .utf8, false),
            (Data("h\u{e9}llo \u{1F600}\r\nx\ny\r".utf8), .utf8, false),
            (Data([0xEF, 0xBB, 0xBF]) + Data("a".utf8), .utf8WithBOM, false),
            (Data([0xFF, 0xFE, 0x61, 0, 0x0A, 0]), .utf16LittleEndian, false),
            (Data([0xFE, 0xFF, 0, 0x61]), .utf16BigEndian, false),
            // Invalid UTF-16: an odd length, half of a pair.
            (Data([0xFF, 0xFE, 0x61]), .latin1, false),
            (Data([0xFF, 0xFE, 0x00, 0xD8]), .latin1, true),
            (Data([0x63, 0x61, 0x66, 0xE9]), .latin1, false),
            (every, .latin1, true),
            (randomData(100_000), .latin1, true),
        ]
        for (data, format, binary) in contents {
            let c = TextContent(data)
            #expect(c.format == format && c.isBinary == binary)
            #expect(c.encode(c.text) == data)
        }
        // New lines follow those of the file; a mix is left alone.
        #expect(TextContent(Data("a\r\nb\r\n".utf8)).encode("a\r\nnew\nb\r\n") == Data("a\r\nnew\r\nb\r\n".utf8))
        #expect(TextContent(Data("a\r\nb\n".utf8)).encode("a\r\nnew\nb\n") == Data("a\r\nnew\nb\n".utf8))
        // Never replaced by "?".
        let latin = TextContent(Data([0x63, 0x61, 0x66, 0xE9]))
        #expect(latin.encode("caf\u{e9} \u{20AC}") == nil)
        #expect(latin.encode("caf\u{e9} \u{20AC}", as: .utf8) == Data("caf\u{e9} \u{20AC}".utf8))
    }

    @Test func aFolderIsExportedWithItsContent() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let top = try await vault.createFolder(in: "", name: "Top")
        let sub = try await vault.createFolder(in: top, name: "Sub")
        _ = try await vault.createFolder(in: top, name: "Empty")
        let data = randomData(100_000)
        try await vault.importFile(file(data), into: sub, name: "b.bin")
        let item = try await vault.stat(top)
        let out = tempDir("out").appendingPathComponent("Top")
        try await vault.exportItem(item, to: out)
        #expect(try Data(contentsOf: out.appendingPathComponent("Sub/b.bin")) == data)
        #expect(try Set(FileManager.default.subpathsOfDirectory(atPath: out.path)) == ["Sub", "Sub/b.bin", "Empty"])

        // It fails: nothing is left.
        vault.lockVault()
        let other = tempDir("out").appendingPathComponent("Top")
        await #expect(throws: SealDriveError.self) { try await vault.exportItem(item, to: other) }
        #expect(!FileManager.default.fileExists(atPath: other.path))
    }

    /// macOS gives the URL of the app group container to any process, then denies access to it. The tests are not in the group.
    @Test func anAppOutsideOfTheGroupDoesNotUseItsContainer() {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        #expect(VaultRegistry.default.root.path == support.appendingPathComponent("SealDrive").path)
    }

    /// The tests have no Keychain entitlement, like an ad hoc signed app.
    @Test func theKeychainIsUnavailableWithoutItsEntitlement() throws {
        #expect(!KeychainUnlock.isAvailable)
        #expect(throws: SealDriveError.self) { try KeychainUnlock.store(SecretData(copying: Data([1])), vaultID: "test-\(UUID().uuidString)") }
    }

    @Test func aListOfVaultsThatCannotBeReadIsNotTakenForAnEmptyOne() throws {
        let registry = VaultRegistry(root: tempDir("registry"))
        #expect(try registry.load() == [])
        let entries = [
            VaultEntry(vaultID: "a", name: "A", storage: .folder(URL(fileURLWithPath: "/tmp/a"))),
            VaultEntry(vaultID: "b", name: "B", storage: .folder(URL(fileURLWithPath: "/tmp/b"))),
        ]
        try registry.save(entries)
        #expect(try registry.load() == entries)

        // Saved by another version, with a kind of storage this one doesn't know.
        let file = registry.root.appendingPathComponent("vaults.json")
        let newer = Data(try String(contentsOf: file, encoding: .utf8).replacingOccurrences(of: "\"folder\"", with: "\"s3\"").utf8)
        try newer.write(to: file)
        #expect(throws: DecodingError.self) { try registry.load() }
        let kept = try registry.setAside()
        #expect(try Data(contentsOf: kept) == newer)
        #expect(try registry.load() == [])
        try registry.save([entries[0]])
        #expect(try Data(contentsOf: kept) == newer)
    }

    @Test func aVaultThatCouldNotBeOpenedIsTriedAgain() async throws {
        let root = tempDir("vault")
        let connection = device(root, "Mac")
        try await connection.create(name: "V", password: "password-1", recoveryKey: false).vault.lockVault()
        let away = root.deletingLastPathComponent().appendingPathComponent("away-\(UUID().uuidString)")
        try FileManager.default.moveItem(at: root, to: away)

        let opener = VaultOpener { try await connection.unlock(.password("password-1")) }
        for _ in 0..<2 {
            do {
                _ = try await opener.vault()
                Issue.record("opened without its storage")
            } catch let e as SealDriveError {
                #expect(e.isMissingStorage, "\(e)")
            }
        }
        try FileManager.default.moveItem(at: away, to: root)
        async let first = opener.vault()
        async let second = opener.vault()
        let (a, b) = try await (first, second)
        #expect(a === b)
        #expect(try await a.list() == [])

        await opener.close()
        #expect(a.isLocked)
        await #expect(throws: SealDriveError.self) { try await opener.vault() }
    }

    @Test func keyBundleUnlockForTouchID() async throws {
        let root = tempDir("vault")
        let vault = try await device(root, "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let bundle = try await vault.exportKeyBundle()
        vault.lockVault()
        let again = try await device(root, "Mac").unlock(.keyBundle(bundle))
        #expect(try await again.displayName() == "V")
        await #expect(throws: SealDriveError.self) { try await device(root, "Mac").unlock(.keyBundle(SecretData(copying: Data(repeating: 7, count: bundle.count)))) }
    }

    @Test func exportNeverLeavesAPartialFile() async throws {
        let root = tempDir("vault")
        let vault = try await device(root, "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let dest = tempDir("out").appendingPathComponent("keep.txt")
        try Data("previous".utf8).write(to: dest)
        await #expect(throws: SealDriveError.self) { try await vault.exportFile(String(repeating: "ab", count: 16), to: dest) }
        #expect(try String(contentsOf: dest, encoding: .utf8) == "previous")
        #expect(try FileManager.default.contentsOfDirectory(atPath: dest.deletingLastPathComponent().path) == ["keep.txt"])
    }

    @Test func twoDevicesWritingAtTheSameTimeConverge() async throws {
        let root = tempDir("vault")
        let a = try await device(root, "Mac A").create(name: "Shared", password: "password-1", recoveryKey: false).vault
        let b = try await device(root, "Mac B").unlock(.password("password-1"))
        let c = try await device(root, "Mac C").unlock(.password("password-1"))
        // Three devices, 15 files each, all at once, plus a folder created by two devices with the same name.
        try await withThrowingTaskGroup(of: Void.self) { g in
            for (i, v) in [a, b, c].enumerated() {
                g.addTask {
                    for j in 0..<15 {
                        try await v.importFile(file(randomData(10_000 + j)), into: "", name: "d\(i)-\(j).bin")
                    }
                    _ = try await v.createFolder(in: "", name: "Common")
                }
            }
            try await g.waitForAll()
        }
        var listings: [[String]] = []
        for v in [a, b, c] {
            try await v.sync()
            listings.append(try await v.list().map(\.name).sorted())
        }
        #expect(listings[0] == listings[1] && listings[1] == listings[2])
        #expect(listings[0].filter { $0.hasSuffix(".bin") }.count == 45)
        // Folders created concurrently with the same name are all kept; at most one keeps the plain name.
        #expect(listings[0].filter { $0.hasPrefix("Common") }.count == 3)
        #expect(listings[0].filter { $0 == "Common" }.count == 1)
        #expect(try await a.verify(full: true).ok)
    }

    @Test func concurrentEditsBecomeAResolvableConflict() async throws {
        let root = tempDir("vault")
        let a = try await device(root, "Mac A").create(name: "C", password: "password-1", recoveryKey: false).vault
        let b = try await device(root, "Mac B").unlock(.password("password-1"))
        try await a.importFile(file(Data("v1".utf8)), into: "", name: "notes.txt")
        try await b.sync()
        // Both edit without seeing each other's change.
        try await a.importFile(file(Data("from A".utf8)), into: "", name: "notes.txt", onConflict: .newVersion)
        try await b.importFile(file(Data("from B".utf8)), into: "", name: "notes.txt", onConflict: .newVersion)
        try await a.sync()
        try await b.sync()
        let node = try await a.resolvePath("/notes.txt")
        #expect(try await a.stat(node).hasVersionConflict)
        #expect(try await b.stat(node).hasVersionConflict)
        let versions = try await a.versions(node)
        #expect(versions.count == 3)
        let keep = versions.first { $0.conflict }!
        try await a.resolveConflict(node, keep: keep.id)
        try await b.sync()
        #expect(try await !b.stat(node).hasVersionConflict)
        let out = tempDir("out").appendingPathComponent("n.txt")
        try await b.exportFile(node, to: out)
        let text = try String(contentsOf: out, encoding: .utf8)
        #expect(text == "from A" || text == "from B")
    }

    @Test func finderAnchorsExpireWhenTheEngineReopens() async throws {
        let root = tempDir("vault")
        let writer = try await device(root, "Mac").create(name: "F", password: "password-1", recoveryKey: false).vault
        let finder = device(root, "Finder")
        let first = try await finder.unlock(.password("password-1"))
        let anchor = try await first.changeAnchor()
        #expect(try await first.changeAnchor() == anchor)
        first.lockVault()
        _ = try await writer.createFolder(in: "", name: "Added")
        let reopened = try await finder.unlock(.password("password-1"))
        let next = try await reopened.changeAnchor()
        #expect(next != anchor)
        _ = try await writer.createFolder(in: "", name: "Another")
        try await reopened.sync()
        #expect(try await reopened.changeAnchor() != next)
    }

    @Test func finderExportMatchesTheMetadataEvenAfterSync() async throws {
        let root = tempDir("vault")
        let writer = try await device(root, "Mac").create(name: "F", password: "password-1", recoveryKey: false).vault
        let id = try await writer.importFile(file(Data("v1".utf8)), into: "", name: "report.txt")
        let reader = try await device(root, "Finder").unlock(.password("password-1"))
        let snapshot = try await reader.stat(id)
        try await writer.importVersion(file(Data("new contents".utf8)), of: id, baseVersion: snapshot.version)
        try await reader.sync()
        let output = tempDir("out").appendingPathComponent("report.txt")
        #expect(try await reader.exportFile(snapshot, to: output) == snapshot.size)
        #expect(try String(contentsOf: output, encoding: .utf8) == "v1")
    }

    @Test func finderRecognizesAFileItAlreadyHas() async throws {
        // `createItem` with `.mayAlreadyExist` returns the existing file only if its content is the same.
        let root = tempDir("vault")
        let vault = try await device(root, "Finder").create(name: "F", password: "password-1", recoveryKey: false).vault
        let content = randomData(2_500_000)
        let node = try await vault.stat(try await vault.importFile(file(content), into: "", name: "a.bin"))
        #expect(try await vault.contentEquals(node, file: file(content)))
        var changed = content
        changed[2_400_000] ^= 1
        #expect(try await !vault.contentEquals(node, file: file(changed)))
        #expect(try await !vault.contentEquals(node, file: file(content.prefix(1000))))
    }

    @Test func finderSaveFromAStaleVersionBecomesAConflict() async throws {
        // What the File Provider does: Finder edited version v1 while another device added v2 and the change synced.
        let root = tempDir("vault")
        let a = try await device(root, "Finder").create(name: "F", password: "password-1", recoveryKey: false).vault
        let b = try await device(root, "Other Mac").unlock(.password("password-1"))
        let node = try await a.importFile(file(Data("v1".utf8)), into: "", name: "report.txt")
        let v1 = try #require(try await a.stat(node).version)
        try await b.sync()
        try await b.importFile(file(Data("from B".utf8)), into: "", name: "report.txt", onConflict: .newVersion)
        // B also renames the file and creates a new one under the old name: the save must still reach `node`.
        try await b.rename(node, to: "renamed.txt")
        let other = try await b.importFile(file(Data("unrelated".utf8)), into: "", name: "report.txt")
        try await a.sync()
        try await a.importVersion(file(Data("from Finder".utf8)), of: node, baseVersion: v1)
        try await b.sync()
        #expect(try await b.stat(node).hasVersionConflict)
        #expect(try await b.versions(other).count == 1)
    }

    @Test func lockingDoesNotWaitForARunningImport() async throws {
        let root = tempDir("vault")
        let v = try await device(root, "Mac").create(name: "L", password: "password-1", recoveryKey: false).vault
        let big = file(randomData(64 * 1024 * 1024))
        let packs = try objects(root, "packs").count
        let importTask = Task { try await v.importFile(big, into: "", name: "big.bin") }
        // It is running once its first pack is stored: that takes longer when the other tests keep the Mac busy.
        let limit = ContinuousClock.now + .seconds(60)
        while try objects(root, "packs").count == packs, ContinuousClock.now < limit { try await Task.sleep(for: .milliseconds(1)) }
        let start = ContinuousClock.now
        v.lockVault()
        #expect(ContinuousClock.now - start < .milliseconds(50))
        #expect(v.isLocked)
        // The running import finishes on its handle (freed only afterwards); new calls are refused.
        let imported = try await importTask.value
        #expect(!imported.isEmpty)
        await #expect(throws: SealDriveError.self) { try await v.list() }
    }

    @Test func vaultSettingsAreSharedAndOnlyChangesAreSaved() async throws {
        let root = tempDir("vault")
        let v = try await device(root, "Mac").create(name: "S", password: "password-1", recoveryKey: false).vault
        let old = try await v.settings()
        // The defaults of this type are those of the core.
        var defaults = VaultSettings()
        defaults.name = "S"
        #expect(old == defaults)

        // Another device changes a setting while this one edits others.
        let other = try await device(root, "Other").unlock(.password("password-1"))
        let _: Nothing = try await other.call("set_setting", ["gc.grace_days", 30])
        var new = old
        (new.name, new.compression, new.compressionLevel, new.deduplication) = ("Renamed", false, 19, false)
        new.verifyWrites = true
        (new.trashDays, new.versionsCount, new.versionsDays) = (0, 5, 36_500)
        (new.packSize, new.minLiveRatio) = (64 << 20, 0.8)
        try await v.save(new, replacing: old)
        new.graceDays = 30
        _ = try await v.sync()
        _ = try await other.sync()
        #expect(try await v.settings() == new)
        #expect(try await other.settings() == new)

        // The ends of each range are accepted, and nothing beyond.
        for (low, high) in [(true, false), (false, true)] {
            var s = new
            s.compressionLevel = low ? VaultSettings.compressionLevels.lowerBound : VaultSettings.compressionLevels.upperBound
            s.trashDays = low ? VaultSettings.retentionDays.lowerBound : VaultSettings.retentionDays.upperBound
            s.versionsCount = low ? VaultSettings.versionCounts.lowerBound : VaultSettings.versionCounts.upperBound
            s.graceDays = low ? VaultSettings.gracePeriods.lowerBound : VaultSettings.gracePeriods.upperBound
            s.minLiveRatio = high ? 0.8 : 0
            try await v.save(s, replacing: v.settings())
            #expect(try await v.settings() == s)
        }
        let now = try await v.settings()
        var bad = now
        bad.graceDays = VaultSettings.gracePeriods.lowerBound - 1
        await #expect(throws: SealDriveError.self) { try await v.save(bad, replacing: now) }
        #expect(try await v.settings() == now)
    }

    @Test func onlyTheVaultsThatAreNotUsedAreIdle() {
        let start = ContinuousClock.now
        func at(_ minutes: Int) -> ContinuousClock.Instant { start + .seconds(minutes * 60) }
        let limit = Duration.seconds(15 * 60)
        var a = VaultActivity()
        a.setUnlocked(["a", "b"], at: at(0))
        #expect(a.idle(for: limit, at: at(14)).isEmpty)
        a.use("a", at: at(10))
        #expect(a.idle(for: limit, at: at(15)) == ["b"])
        // An older use, or another vault that is unlocked, changes nothing.
        a.use("a", at: at(5))
        a.setUnlocked(["a", "b", "c"], at: at(20))
        #expect(a.idle(for: limit, at: at(25)) == ["a", "b"])

        // Never during a task, and the time starts again after the last one.
        a.beginTask("a")
        a.beginTask("a")
        a.endTask("a", at: at(30))
        #expect(a.isWorking)
        #expect(a.idle(for: limit, at: at(60)) == ["b", "c"])
        a.endTask("a", at: at(60))
        #expect(!a.isWorking)
        #expect(a.idle(for: limit, at: at(74)) == ["b", "c"])
        #expect(a.idle(for: limit, at: at(75)) == ["a", "b", "c"])

        // A locked vault is forgotten: unlocked again, it is new.
        a.setUnlocked(["c"], at: at(80))
        a.use("a", at: at(80))
        a.setUnlocked(["a", "c"], at: at(90))
        #expect(a.idle(for: limit, at: at(100)) == ["c"])
    }

    @Test func statisticsCountWhatIsKeptAndSaved() async throws {
        let v = try await device(tempDir("vault"), "Mac").create(name: "T", password: "password-1", recoveryKey: false).vault
        let f = try await v.createFolder(in: "", name: "Folder")
        let x = try await v.importFile(file(Data(count: 1_000_000)), into: f, name: "x")
        let y = try await v.importFile(file(Data(count: 500)), into: "", name: "y")
        #expect(try await v.totalSize(of: [""]) == 1_000_500)
        #expect(try await v.totalSize(of: [f, x]) == 1_000_000)
        try await v.writeVersion(Data(count: 2000), of: x, baseVersion: nil)
        try await v.trash([y])

        let s = try await v.stats()
        #expect(s.files == 1 && s.folders == 1 && s.logical_bytes == 2000)
        #expect(s.trash_items == 1 && s.trash_bytes == 500)
        #expect(s.history_versions == 1 && s.history_bytes == 1_000_000)
        #expect(s.condemned_bytes == 0 && s.devices == 1)
        // Zeros take almost nothing once compressed.
        #expect(try #require(s.savedBytes) == s.contentBytes - s.stored_bytes)
    }

    @Test func oldVersionsAreReadRestoredAndDeleted() async throws {
        let v = try await device(tempDir("vault"), "Mac").create(name: "T", password: "password-1", recoveryKey: false).vault
        let x = try await v.importFile(file(Data("first".utf8)), into: "", name: "x.txt")
        try await v.writeVersion(Data("second one".utf8), of: x, baseVersion: nil)
        let node = try #require(try await v.list().first)
        let all = try await v.versions(x)
        #expect(all.map(\.current) == [true, false])
        #expect(node.versions == 2)
        let old = node.at(all[1])
        #expect(try await v.read(old, limit: 100) == Data("first".utf8))
        let copy = tempDir("out").appendingPathComponent("x.txt")
        try await v.exportItem(old, to: copy)
        #expect(try Data(contentsOf: copy) == Data("first".utf8))

        try await v.restoreVersion(all[1].id, of: x)
        #expect(try await v.read(try #require(try await v.list().first), limit: 100) == Data("first".utf8))
        #expect(try await v.versions(x).count == 3)
        try await v.deleteVersion(all[0].id, of: x)
        #expect(try await v.versions(x).map(\.id).contains(all[0].id) == false)
        let current = try #require(try await v.versions(x).first { $0.current })
        await #expect(throws: SealDriveError.self) { try await v.deleteVersion(current.id, of: x) }
    }

    @Test func versionConflictsAreListedUntilResolved() async throws {
        let root = tempDir("vault")
        let a = try await device(root, "A").create(name: "T", password: "password-1", recoveryKey: false).vault
        let folder = try await a.createFolder(in: "", name: "Folder")
        let x = try await a.importFile(file(Data("x".utf8)), into: folder, name: "x.txt")
        let b = try await device(root, "B").unlock(.password("password-1"))
        #expect(try await a.versionConflicts().isEmpty)
        let base = try await a.stat(x).version
        _ = try await a.writeVersion(Data("from a".utf8), of: x, baseVersion: base)
        _ = try await b.writeVersion(Data("from b".utf8), of: x, baseVersion: base)
        try await a.sync()
        let conflicts = try await a.versionConflicts()
        #expect(conflicts.map(\.path) == ["/Folder/x.txt"])
        #expect(conflicts.first?.node.id == x && conflicts.first?.node.hasVersionConflict == true)
        // Nothing to do for a file in the recycle bin.
        try await a.trash([x])
        #expect(try await a.versionConflicts().isEmpty)
        try await a.restore(x)
        let other = try #require(try await a.versions(x).first(where: \.conflict))
        try await a.resolveConflict(x, keep: other.id)
        #expect(try await a.versionConflicts().isEmpty)
        try await b.sync()
        #expect(try await b.versionConflicts().isEmpty)
    }

    @Test func searchFindsNamesInTheWholeVault() async throws {
        let v = try await device(tempDir("vault"), "Mac").create(name: "T", password: "password-1", recoveryKey: false).vault
        let reports = try await v.createFolder(in: "", name: "Reports")
        let year = try await v.createFolder(in: reports, name: "2024")
        let old = try await v.importFile(file(Data("x".utf8)), into: year, name: "Old report.txt")
        let top = try await v.importFile(file(Data("x".utf8)), into: "", name: "Résumé.txt")
        let similar = try await v.createFolder(in: "", name: "Reports 2")
        #expect(try await v.search("REPORT").map(\.path) == ["/Reports", "/Reports 2", "/Reports/2024/Old report.txt"])
        #expect(try await v.search("*.txt").map(\.id) == [old, top])
        #expect(try await v.search("resume").map(\.folder) == [""])
        #expect(try await v.search("old*").map(\.folder) == ["Reports/2024"])
        #expect(try await v.search("nothing").isEmpty)

        // To show a result in its folder.
        #expect(try await v.folders(above: v.stat(old)).map(\.id) == [reports, year])
        #expect(try await v.folders(above: v.stat(top)).isEmpty)

        // A file in a selected folder goes with it, also when the folder between them was not found.
        let found = try await v.search("report")
        #expect(Set(SearchResult.topmost(found).map(\.id)) == [reports, similar])
        #expect(SearchResult.topmost(found.filter { $0.id == old }).map(\.id) == [old])

        try await v.trash([old])
        #expect(try await v.search("*.txt").map(\.id) == [top])
    }

    @Test func recycleBinRestoreAndEmpty() async throws {
        let root = tempDir("vault")
        let v = try await device(root, "Mac").create(name: "T", password: "password-1", recoveryKey: false).vault
        let f = try await v.createFolder(in: "", name: "Folder")
        let x = try await v.importFile(file(Data("x".utf8)), into: f, name: "x.txt")
        try await v.trash([f])
        #expect(try await v.list().isEmpty)
        #expect(try await v.listTrash().map(\.name) == ["Folder"])
        try await v.restore(f)
        #expect(try await v.list(f).map(\.id) == [x])
        try await v.trash([x])
        #expect(try await v.emptyTrash() == 1)
        #expect(try await v.listTrash().isEmpty)
        #expect(try await v.list(f).isEmpty)
    }

    @Test func rolledBackStorageIsReportedUntilAccepted() async throws {
        let root = tempDir("vault")
        let v = try await device(root, "Mac").create(name: "R", password: "password-1", recoveryKey: false).vault
        let backup = tempDir("backup").appendingPathComponent("copy")
        try FileManager.default.copyItem(at: root, to: backup)
        _ = try await v.createFolder(in: "", name: "After")
        let _: Nothing = try await v.call("checkpoint")
        #expect(try await v.sync() == SyncStatus(rollback_suspected: false, needs_reunlock: false))

        try FileManager.default.removeItem(at: root)
        try FileManager.default.copyItem(at: backup, to: root)
        #expect(try await v.sync() == SyncStatus(rollback_suspected: true, needs_reunlock: false))
        await #expect(throws: SealDriveError.self) { try await v.maintenance() }
        await #expect(throws: SealDriveError.self) { try await v.automaticMaintenance() }

        try await v.acceptRollback()
        #expect(try await v.sync() == SyncStatus(rollback_suspected: false, needs_reunlock: false))
        try await v.automaticMaintenance()
        try await v.maintenance()
    }

    /// Each one alone: the user must see it even when nothing else is wrong.
    @Test func everyProblemFoundByASyncIsShown() async throws {
        func status(_ rollback: Bool = false, reunlock: Bool = false, update: Bool = false, marker: Bool = false, pending: Int = 0, error: String? = nil,
                    txns: Int = 0, logs: Int = 0, checkpoints: Int = 0, deferred: Bool = false, skew: [String] = []) -> SyncStatus {
            SyncStatus(rollback_suspected: rollback, needs_reunlock: reunlock, needs_update: update, marker_missing: marker, recovery_pending: pending,
                       recovery_error: error, pending_txns: txns, unreadable_logs: logs, unreadable_checkpoints: checkpoints,
                       maintenance_deferred: deferred, clock_skew_devices: skew)
        }
        #expect(status().warnings.isEmpty)
        let one: [(SyncStatus, String, SyncStatus.Warning.Action?)] = [
            (status(reunlock: true), "Nothing can be saved here", .lock),
            (status(update: true), "until this app is updated", nil),
            (status(true), "looks older than last time", .acceptRollback),
            (status(marker: true), "sealdrive.json of this vault is missing", nil),
            (status(pending: 2), "2 interrupted save(s) pending on this Mac. Keep your source files", nil),
            (status(error: "damaged journal"), "sync will retry. damaged journal", nil),
            (status(txns: 1), "Files may be missing", nil),
            (status(logs: 1), "Files may be missing", nil),
            (status(checkpoints: 1), "Files may be missing", nil),
            (status(deferred: true), "Automatic deletion is paused", .confirmDate),
            (status(skew: ["PC"]), "dated in the future", nil),
        ]
        for (status, text, action) in one {
            #expect(status.warnings.count == 1 && status.warnings[0].text.contains(text) && status.warnings[0].action == action, "\(status.warnings)")
        }
        let all = status(true, reunlock: true, update: true, marker: true, pending: 1, txns: 1, deferred: true, skew: ["PC"]).warnings
        #expect(all.count == 7 && Set(all).count == 7 && all[0].action == .lock && all[2].action == .acceptRollback)
    }

    @Test func anUnreadableChangeIsShownWithoutARollback() async throws {
        let root = tempDir("vault")
        let v = try await device(root, "Mac A").create(name: "W", password: "password-1", recoveryKey: false).vault
        let other = try await device(root, "Mac B").unlock(.password("password-1"))
        let before = try Set(objects(root, "logs"))
        _ = try await other.createFolder(in: "", name: "From B")
        let log = try #require(try objects(root, "logs").first { !before.contains($0) })
        var content = try Data(contentsOf: log)
        content[60] ^= 1
        try content.write(to: log)
        let status = try await v.sync()
        #expect(!status.rollback_suspected && status.warnings.map(\.text) == ["Some changes haven't arrived or couldn't be read. Files may be missing from this view."])
    }

    @Test func aVaultChangedByANewerVersionIsReadOnly() async throws {
        let root = tempDir("vault")
        let v = try await device(root, "Mac A").create(name: "N", password: "password-1", recoveryKey: false).vault
        let id = try await v.importFile(file(Data("kept".utf8)), into: "", name: "a.txt")
        let other = try await device(root, "Mac B").unlock(.password("password-1"))
        let before = try Set(objects(root, "logs"))
        _ = try await other.createFolder(in: "", name: "From a newer version")
        let log = try #require(try objects(root, "logs").first { !before.contains($0) })
        var content = try Data(contentsOf: log)
        content[4] = 2 // the version of the format
        try content.write(to: log)

        let status = try await v.sync()
        #expect(status.needs_update && status.warnings.map(\.text).filter { $0.contains("until this app is updated") }.count == 1, "\(status.warnings)")
        #expect(try await v.verify(full: false).needs_update)
        for change in [{ _ = try await v.createFolder(in: "", name: "x") }, { try await v.automaticMaintenance() }] as [() async throws -> Void] {
            do {
                try await change()
                Issue.record("a vault that this version doesn't fully know was changed")
            } catch let e as SealDriveError {
                #expect(e.code == "UpdateRequired" && e.message.contains("newer version"))
            }
        }
        // Not one error per file: none can be added.
        let report = await v.importFiles([file(Data("1".utf8)), file(Data("2".utf8))], into: "")
        #expect(report.stopped != nil && report.left.count == 2 && report.left[1].message == nil)
        #expect(try await v.read(v.stat(id), limit: 100) == Data("kept".utf8))
        #expect(FileManager.default.fileExists(atPath: log.path))
    }

    @Test func aVaultThatLostItsMarkerIsIdentifiedByItsPassword() async throws {
        let root = tempDir("vault")
        let created = try await device(root, "Mac A").create(name: "M", password: "password-1", recoveryKey: true, publicLabel: "Paperwork")
        let marker = root.appendingPathComponent("sealdrive.json")
        let other = device(root, "Mac B")
        #expect(try await other.probe().vault_id == created.vaultID)

        try FileManager.default.removeItem(at: marker)
        let info = try await other.probe()
        #expect(info.vault_id == nil && info.label == "Paperwork" && info.slots.count == 2)
        await #expect(throws: SealDriveError.self) { try await other.identify(.password("wrong")) }
        #expect(try await other.identify(.password("password-1")) == created.vaultID)
        #expect(try await other.identify(.recoveryKey(#require(created.recoveryKey))) == created.vaultID)
        #expect(!FileManager.default.fileExists(atPath: marker.path))

        let v = try await other.unlock(.password("password-1"))
        #expect(try await !v.sync().marker_missing)
        #expect(try await other.probe().vault_id == created.vaultID)

        // It can be written again only where files can be created.
        try FileManager.default.removeItem(at: marker)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: root.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root.path) }
        let report = try await v.verify(full: false)
        #expect(report.marker_missing && !report.ok)
        #expect(try await v.sync().warnings.contains { $0.text.contains("sealdrive.json") })
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root.path)
        #expect(try await v.verify(full: false).ok)
        #expect(FileManager.default.fileExists(atPath: marker.path))
    }
}

private func objects(_ root: URL, _ kind: String) throws -> [URL] {
    let files = FileManager.default.enumerator(at: root.appendingPathComponent(kind), includingPropertiesForKeys: [.isRegularFileKey])
    return try (files?.allObjects as? [URL] ?? []).filter { try $0.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true }
}
