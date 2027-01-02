import SealDriveKit
import Foundation
import Testing

/// Imports that stop before their end: what is missing is known, and can be added without duplicates.
@Suite("Interrupted imports") struct ImportTests {
    /// Small files are saved in groups of 256, the others one by one.
    enum Photos: CaseIterable {
        case small, large

        var count: Int { self == .small ? 1000 : 30 }
        var paths: [String] { (0..<count).map { "Photos/\($0 % 10)/\($0).jpg" }.sorted() }

        /// "Photos", with files in 10 folders.
        func make() throws -> URL {
            let root = tempDir("src")
            for (i, path) in paths.enumerated() {
                let file = root.appendingPathComponent(path)
                try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
                try Data("photo \(i)".utf8 + [UInt8](repeating: 0, count: self == .small ? 0 : 1 << 20)).write(to: file)
            }
            return root.appendingPathComponent("Photos")
        }
    }

    /// The paths of the files.
    private func files(_ vault: Vault, _ folder: String = "", _ path: String = "") async throws -> [String] {
        var out: [String] = []
        for n in try await vault.list(folder) {
            if n.isFolder { out += try await files(vault, n.id, "\(path)\(n.name)/") } else { out.append(path + n.name) }
        }
        return out.sorted()
    }

    /// What an import reported, for the message of a test that fails.
    private func describe(_ report: ImportReport) -> Comment {
        let left = report.left.map { "\($0.path) (retry: \($0.canRetry)): \($0.message ?? "not tried")" }
        return "saved \(report.saved), stopped: \(report.stopped ?? "no"), left: \(left)"
    }

    private func waitForFiles(_ n: Int, in vault: Vault) async throws {
        while try await vault.stats().files < n { try await Task.sleep(for: .milliseconds(2)) }
    }

    @Test(arguments: Photos.allCases) func aVaultLockedDuringAnImportGetsTheRestLater(_ photos: Photos) async throws {
        let mac = device(tempDir("vault"), "Mac")
        let vault = try await mac.create(name: "V", password: "password-1", recoveryKey: false).vault
        let source = try photos.make()
        async let importing = vault.importFiles([source], into: "")
        try await waitForFiles(5, in: vault)
        vault.lockVault()
        let report = await importing
        #expect(report.stopped == "The vault was locked before the end.")
        #expect(report.saved >= 5 && report.saved < photos.count && report.canRetry)

        let again = try await mac.unlock(.password("password-1"))
        // The files that are missing are the ones of the report, one by one or by folder.
        let there = try await files(again)
        #expect(there.count == report.saved)
        for f in photos.paths { #expect(there.contains(f) != report.left.contains { f == $0.path || f.hasPrefix($0.path + "/") }, "\(f)") }
        let rest = await again.importRest(of: report)
        #expect(rest.left == [] && rest.stopped == nil && rest.saved == photos.count)
        #expect(try await files(again) == photos.paths)
    }

    @Test(arguments: Photos.allCases, [0.1, 0.6]) func aStorageThatGoesAwayDuringAnImportGetsTheRestLater(_ photos: Photos, _ part: Double) async throws {
        let source = try photos.make()
        for _ in 0..<10 {
            let root = tempDir("vault")
            let away = root.deletingLastPathComponent().appendingPathComponent("away-\(UUID().uuidString)")
            let vault = try await device(root, "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
            async let importing = vault.importFiles([source], into: "")
            // Not always at the same step of a save.
            try await waitForFiles(Int(part * Double(photos.count)), in: vault)
            try FileManager.default.moveItem(at: root, to: away)
            let report = await importing
            try? FileManager.default.removeItem(at: root)
            try FileManager.default.moveItem(at: away, to: root)
            if report.stopped == nil {
                // A busy machine can stop this test until the import is complete: then nothing was interrupted.
                try #require(report.left == [] && report.saved == photos.count, "\(describe(report))")
                try #require(try await files(vault) == photos.paths)
                continue
            }
            #expect(report.saved < photos.count)
            let rest = await vault.importRest(of: report)
            #expect(rest.left == [] && rest.stopped == nil && rest.saved == photos.count, "first: \(describe(report))\nrest: \(describe(rest))")
            #expect(try await files(vault) == photos.paths)
            return
        }
        Issue.record("the storage never went away before the end of the import")
    }

    /// Its content is stored, and the change is kept on this Mac: a sync finishes the save.
    @Test(arguments: [false, true]) func aSaveInterruptedAtItsLastStepIsNotMadeAgain(_ isFolder: Bool) async throws {
        let photos = Photos.small
        let root = tempDir("vault")
        let vault = try await device(root, "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let source = isFolder ? try photos.make() : try photos.make().appendingPathComponent("1/1.jpg")
        // The name is taken: the one that was saved has another.
        _ = await vault.importFiles([source], into: "")
        let before = try await vault.stats()
        let (logs, away) = (root.appendingPathComponent("logs"), root.appendingPathComponent("logs-away"))
        try FileManager.default.moveItem(at: logs, to: away)
        try Data().write(to: logs)
        let report = await vault.importFiles([source], into: "")
        #expect(report.stopped != nil && report.saved == 0)
        #expect(report.left.map(\.path) == [source.lastPathComponent] && report.left[0].message?.contains("may still be saved") == true, "\(report.left)")

        try FileManager.default.removeItem(at: logs)
        try FileManager.default.moveItem(at: away, to: logs)
        let rest = await vault.importRest(of: report)
        #expect(rest.left == [] && rest.saved == (isFolder ? photos.count : 1))
        #expect(try await vault.list().count == 2)
        let after = try await vault.stats()
        #expect(after.files == 2 * before.files && after.folders == 2 * before.folders)
    }

    @Test(arguments: Photos.allCases) func aReplacedFolderStaysUntilTheNewOneIsComplete(_ photos: Photos) async throws {
        let mac = device(tempDir("vault"), "Mac")
        let vault = try await mac.create(name: "V", password: "password-1", recoveryKey: false).vault
        let source = try photos.make()
        let old = try await vault.createFolder(in: "", name: "Photos")
        _ = try await vault.importFile(source.appendingPathComponent("1/1.jpg"), into: old, name: "old.jpg")
        let replaced = try await vault.stat(old)
        async let importing = vault.importFiles([source], into: "", answers: [source: .replace(replaced)])
        try await waitForFiles(8, in: vault)
        vault.lockVault()
        let report = await importing
        let again = try await mac.unlock(.password("password-1"))
        #expect(try await again.stat(old).name == "Photos")
        let rest = await again.importRest(of: report)
        #expect(rest.left == [])
        #expect(try await again.listTrash().map(\.id) == [old])
        #expect(try await files(again) == photos.paths)
    }

    @Test func manySmallFilesAreSavedInFewTransactions() async throws {
        let root = tempDir("vault")
        let vault = try await device(root, "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let source = try Photos.small.make()
        let deep = source.appendingPathComponent("a/b/c")
        try FileManager.default.createDirectory(at: deep, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: source.appendingPathComponent("empty"), withIntermediateDirectories: true)
        try Data("é".utf8).write(to: deep.appendingPathComponent("é.txt"))
        // Neither is in a group: one is too large, the other can't be read.
        try Data(count: 2 << 20).write(to: deep.appendingPathComponent("large.bin"))
        let secret = deep.appendingPathComponent("unreadable")
        try Data("x".utf8).write(to: secret)
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: secret.path)
        let logs = { try FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("logs").path).count }
        let before = try logs()

        let report = await vault.importFiles([source], into: "")
        #expect(report.left.map(\.path) == ["Photos/a/b/c/unreadable"] && report.left[0].message?.contains("not allowed to read it") == true && report.stopped == nil)
        #expect(report.saved == 1002)
        // The folder, those below it, and the files.
        #expect(try logs() - before < 12)
        #expect(try await files(vault) == (Photos.small.paths + ["Photos/a/b/c/large.bin", "Photos/a/b/c/é.txt"]).sorted())
        #expect(try await vault.stats().folders == 15)
        #expect(try await vault.verify(full: true).ok)
    }

    /// They come from several folders.
    @Test func filesOfTheSameNameAreAllKept() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let sources = try (0..<3).map { i in
            let file = tempDir("src\(i)").appendingPathComponent("a.txt")
            try Data("\(i)".utf8).write(to: file)
            return file
        }
        let report = await vault.importFiles(sources, into: "")
        #expect(report.saved == 3 && report.left == [])
        #expect(try await files(vault) == ["a (1).txt", "a (2).txt", "a.txt"])
    }

    /// The old folder has what is missing from the new one.
    @Test func aFolderIsOnlyReplacedOnceTheNewOneIsComplete() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let old = try await vault.stat(try await vault.createFolder(in: "", name: "Docs"))
        try await vault.importFile(file(Data("old".utf8)), into: old.id, name: "b.txt")
        let source = tempDir("src").appendingPathComponent("Docs")
        try FileManager.default.createDirectory(at: source, withIntermediateDirectories: true)
        let (a, b) = (source.appendingPathComponent("a.txt"), source.appendingPathComponent("b.txt"))
        try Data("a".utf8).write(to: a)
        try Data("new".utf8).write(to: b)
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: b.path)

        let report = await vault.importFiles([source], into: "", answers: [source: .replace(old)])
        #expect(report.left.map(\.path) == ["Docs/b.txt", "Docs"] && report.saved == 1)
        #expect(try await Set(vault.list().map(\.name)) == ["Docs", "Docs (1)"])
        #expect(try await vault.listTrash().isEmpty)

        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: b.path)
        let rest = await vault.importRest(of: report)
        #expect(rest.left == [] && rest.saved == 2)
        #expect(try await vault.list().map(\.name) == ["Docs"])
        #expect(try await files(vault) == ["Docs/a.txt", "Docs/b.txt"])
        #expect(try await vault.listTrash().map(\.id) == [old.id])
    }

    @Test func theReasonIsNotAnErrorCode() {
        let reason = { (code: String, message: String) in Vault.reason(SealDriveError(code: code, message: message)) }
        #expect(reason("Io", "No such file or directory (os error 2)").contains("macOS can’t find it"))
        #expect(reason("Io", "Operation not permitted (os error 1)").contains("not allowed to read it"))
        #expect(reason("Io", "Input/output error (os error 5)") == "The original file could not be read: Input/output error (os error 5)")
        // Not about the original.
        #expect(reason("Storage", "logs: No such file or directory (os error 2)") == "logs: No such file or directory (os error 2)")
    }

    /// As on an SMB share whose server has names with separate accents: the file is listed, and can't be opened.
    @Test func aFileThatIsListedButCanNotBeOpenedIsExplained() throws {
        let folder = tempDir("src")
        let errors: [Error] = [SealDriveError(code: "Io", message: "No such file or directory (os error 2)"), CocoaError(.fileReadNoSuchFile)]
        for error in errors {
            for name in ["Relev\u{e9}.pdf", "Releve\u{301}.pdf"] {
                let file = folder.appendingPathComponent(name)
                try Data("a".utf8).write(to: file)
                #expect(Vault.reason(error, for: file).contains("Rename it on the server"))
            }
            let plain = folder.appendingPathComponent("plain.pdf")
            try Data("a".utf8).write(to: plain)
            #expect(Vault.reason(error, for: plain).contains("connect to the share again"))
            #expect(!Vault.reason(error, for: folder.appendingPathComponent("gon\u{e9}.pdf")).contains("macOS shows the original"))
        }
        // Another error of a file that exists.
        let denied = SealDriveError(code: "Io", message: "Permission denied (os error 13)")
        #expect(Vault.reason(denied, for: folder.appendingPathComponent("plain.pdf")).contains("not allowed to read it"))
    }

    /// The target can be anywhere on the Mac, and is not what was chosen.
    @Test func linksAreNotFollowed() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let source = tempDir("src")
        let target = source.appendingPathComponent("target")
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        try Data("a".utf8).write(to: target.appendingPathComponent("a.txt"))
        let links = ["file", "folder", "nothing"].map { source.appendingPathComponent($0) }
        for (link, path) in zip(links, ["target/a.txt", "target", "gone"]) {
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: source.appendingPathComponent(path))
        }
        // As a folder that is dropped.
        let report = await vault.importFiles(links + [links[1].appendingPathComponent("", isDirectory: true)], into: "")
        #expect(report.saved == 0 && !report.canRetry && report.left.count == 4)
        #expect(report.left.allSatisfy { $0.message == "Links can't be added." }, "\(report.left)")
        #expect(try await vault.list().isEmpty)
    }

    /// Two names on some disks, one in a vault.
    @Test func namesThatDifferOnlyByTheirNormalisationAreAllKept() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let names = ["\u{e9}.txt", "e\u{301}.txt"]
        let sources = try names.map { name in
            let file = tempDir("src").appendingPathComponent(name)
            try Data(name.utf8).write(to: file)
            return file
        }
        let report = await vault.importFiles(sources, into: "")
        #expect(report.saved == 2 && report.left == [])
        #expect(try await vault.list().map(\.name).sorted() == ["\u{e9} (1).txt", "\u{e9}.txt"])
    }

    /// Reading a pipe would wait for someone to write in it.
    @Test(.timeLimit(.minutes(1))) func aPipeDoesNotStopAnImport() async throws {
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        let source = tempDir("src").appendingPathComponent("Docs")
        try FileManager.default.createDirectory(at: source, withIntermediateDirectories: true)
        #expect(mkfifo(source.appendingPathComponent("pipe").path, 0o600) == 0)
        try Data("z".utf8).write(to: source.appendingPathComponent("z.txt"))
        let report = await vault.importFiles([source], into: "")
        #expect(report.left.map(\.path) == ["Docs/pipe"] && !report.canRetry && report.saved == 1)
        await #expect(throws: SealDriveError.self) { try await vault.importFile(source.appendingPathComponent("pipe"), into: "") }
    }
}

/// What the app shows during an import.
@Suite("Import progress") struct ImportProgressTests {
    private func newVault() async throws -> Vault {
        try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
    }

    /// Waits for the count, which has its own thread.
    private func counted(_ progress: ImportProgress) async throws -> ImportProgress.Snapshot {
        while progress.snapshot.isCounting { try await Task.sleep(for: .milliseconds(2)) }
        return progress.snapshot
    }

    @Test(arguments: ImportTests.Photos.allCases) func everythingIsCountedAndDone(_ photos: ImportTests.Photos) async throws {
        let vault = try await newVault()
        let source = try photos.make()
        try Data("x".utf8).write(to: source.appendingPathComponent(".DS_Store"))
        try FileManager.default.createSymbolicLink(at: source.appendingPathComponent("link"), withDestinationURL: source.appendingPathComponent("1"))
        let progress = ImportProgress()
        async let importing = vault.importFiles([source], into: "", progress: progress)
        var last = progress.snapshot, queued = false
        while last.files < photos.count {
            let s = progress.snapshot
            #expect(s.files >= last.files && s.bytes <= s.totalBytes && s.files <= s.totalFiles)
            #expect(s.waiting.count <= 100 && s.waiting.count <= s.waitingCount)
            queued = queued || (!s.current.isEmpty && !s.waiting.isEmpty)
            last = s
            try await Task.sleep(for: .milliseconds(1))
        }
        #expect(await importing.saved == photos.count)
        #expect(queued)
        let end = try await counted(progress)
        #expect(end.files == photos.count && end.totalFiles == photos.count)
        #expect(end.bytes == end.totalBytes && end.bytesLeft == 0 && end.fraction == 1)
    }

    /// The bar must reach its end.
    @Test func whatCanNotBeAddedIsNoLongerWaitedFor() async throws {
        let vault = try await newVault()
        let source = tempDir("src")
        let (good, secret) = (source.appendingPathComponent("good"), source.appendingPathComponent("unreadable"))
        try Data(count: 10).write(to: good)
        try Data(count: 1000).write(to: secret)
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: secret.path)
        let progress = ImportProgress()
        let report = await vault.importFiles([good, secret], into: "", progress: progress)
        #expect(report.left.map(\.path) == ["unreadable"])
        let s = try await counted(progress)
        #expect(s.files == 1 && s.totalFiles == 1 && s.bytes == 10 && s.totalBytes == 10)
    }

    @Test(arguments: ImportTests.Photos.allCases) func anImportThatIsStoppedCanBeContinued(_ photos: ImportTests.Photos) async throws {
        let vault = try await newVault()
        let source = try photos.make()
        let progress = ImportProgress()
        let task = Task { await vault.importFiles([source], into: "", progress: progress) }
        while progress.snapshot.files == 0 { try await Task.sleep(for: .milliseconds(1)) }
        task.cancel()
        let report = await task.value
        #expect(report.stopped == "You stopped it before the end.")
        #expect(report.saved > 0 && report.saved < photos.count && report.canRetry)
        #expect(try await vault.stats().files == UInt64(report.saved))
        let rest = ImportProgress()
        let end = await vault.importRest(of: report, progress: rest)
        #expect(end.left == [] && end.stopped == nil && end.saved == photos.count)
        #expect(try await vault.stats().files == UInt64(photos.count))
        // Only the rest.
        #expect(try await counted(rest).totalFiles == photos.count - report.saved)
    }

    @Test func theSpeedIsTheOneOfTheLastSeconds() {
        let start = ContinuousClock.now
        var speed = TransferSpeed()
        speed.add(0, at: start)
        speed.add(5_000_000, at: start + .seconds(1))
        #expect(speed.bytesPerSecond == nil, "too early")
        for i in 2...60 { speed.add(UInt64(i) * 1_000_000, at: start + .seconds(i)) }
        #expect(speed.bytesPerSecond == 1_000_000)
        #expect(speed.timeLeft(for: 3_000_000) == "A few seconds left")
        #expect(speed.timeLeft(for: 11_000_000) == "About 15 seconds left")
        #expect(speed.timeLeft(for: 58_000_000) == "About 1 minute left")
        #expect(speed.timeLeft(for: 150_000_000) == "About 3 minutes left")
        #expect(speed.timeLeft(for: 7_200_000_000) == "About 2 hours left")
        #expect(speed.timeLeft(for: 300_000_000_000) == "About 3 days left")
        // The storage no longer answers.
        for i in 61...80 { speed.add(60_000_000, at: start + .seconds(i)) }
        #expect(speed.bytesPerSecond == nil && speed.timeLeft(for: 1) == nil)
    }
}
