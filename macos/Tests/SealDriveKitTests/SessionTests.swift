@testable import SealDriveKit
import AppKit
import Foundation
import Testing

/// What limits how long, and where, the content of an unlocked vault can be read.
@Suite("Sessions") struct SessionTests {
    @Test func theExtensionKnowsWhetherTheAppRuns() throws {
        let registry = VaultRegistry(root: tempDir("app").appendingPathComponent("new"))
        #expect(!registry.isAppRunning)
        var app = RunningApp(registry)
        #expect(app != nil && registry.isAppRunning)
        #expect(RunningApp(registry) == nil && registry.isAppRunning, "one at a time")
        app = nil
        #expect(!registry.isAppRunning)
        #expect(RunningApp(registry) != nil)
    }

    /// The system releases it: nothing of the app runs after a crash.
    @Test func aKilledAppIsNotRunning() async throws {
        let registry = VaultRegistry(root: tempDir("app"))
        let app = Process()
        app.executableURL = URL(fileURLWithPath: "/usr/bin/perl")
        app.arguments = ["-e", "use Fcntl ':flock'; open(my $f, '+>', $ARGV[0]); flock($f, LOCK_EX); sleep 60", registry.root.appendingPathComponent("app.lock").path]
        try app.run()
        defer { app.terminate() }
        for _ in 0..<500 where !registry.isAppRunning { try await Task.sleep(for: .milliseconds(10)) }
        #expect(registry.isAppRunning)
        kill(app.processIdentifier, SIGKILL)
        app.waitUntilExit()
        #expect(!registry.isAppRunning)
    }

    @Test func aLockedVaultIsOpenedAgainOnlyIfItCanBe() async throws {
        let connection = device(tempDir("vault"), "Mac")
        try await connection.create(name: "V", password: "password-1", recoveryKey: false).vault.lockVault()
        let opener = VaultOpener { try await connection.unlock(.password("password-1")) }
        let first = try await opener.vault()
        await opener.lock()
        #expect(first.isLocked)
        let second = try await opener.vault()
        #expect(second !== first && !second.isLocked)
    }

    @Test func theUseOfAVaultInFinderIsDated() throws {
        let registry = VaultRegistry(root: tempDir("app"))
        #expect(registry.timeSinceFinderUse(of: "a") == nil)
        registry.noteFinderUse(of: "a")
        let time = try #require(registry.timeSinceFinderUse(of: "a"))
        #expect(time < .seconds(60) && registry.timeSinceFinderUse(of: "b") == nil)

        // As the app uses it.
        let start = ContinuousClock.now
        var activity = VaultActivity()
        activity.setUnlocked(["a"], at: start - .seconds(1000))
        #expect(activity.idle(for: .seconds(900), at: start) == ["a"])
        activity.use("a", at: start - time)
        #expect(activity.idle(for: .seconds(900), at: start) == [])

        // After a change of the date.
        let file = registry.root.appendingPathComponent("finder-use/a")
        try FileManager.default.setAttributes([.modificationDate: Date.now + 3600], ofItemAtPath: file.path)
        #expect(registry.timeSinceFinderUse(of: "a") == nil)
        try FileManager.default.setAttributes([.modificationDate: Date.now - 3600], ofItemAtPath: file.path)
        #expect(try #require(registry.timeSinceFinderUse(of: "a")) >= .seconds(3599))
    }

    @Test func aMovedSecretIsErased() {
        let source = Data("a secret of the Keychain".utf8) as CFData
        let copy = CFDataCreateMutableCopy(nil, 0, source)!
        let secret = SecretData(moving: copy)
        #expect(secret.withUnsafeBytes { Data($0) } == source as Data)
        #expect((copy as Data).allSatisfy { $0 == 0 })
        #expect(SecretData(moving: Data() as CFData).count == 0)
    }

    @MainActor @Test(.timeLimit(.minutes(1))) func theClipboardIsClearedWithTheVault() async throws {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let clipboard = SecretClipboard(pasteboard)
        func text() -> String? { pasteboard.string(forType: .string) }

        clipboard.copy("secret", of: "a")
        #expect(text() == "secret")
        #expect(SecretClipboard.marks.count == 2 && SecretClipboard.marks.allSatisfy { pasteboard.types?.contains($0) == true })
        clipboard.clear(of: "b")
        #expect(text() == "secret", "another vault was locked")
        clipboard.clear(of: "a")
        #expect(text() == nil)

        // Something else was copied since: it is not ours.
        clipboard.copy("secret", of: "a")
        pasteboard.clearContents()
        pasteboard.setString("other", forType: .string)
        clipboard.clear()
        #expect(text() == "other")

        clipboard.copy("words", of: nil, for: .milliseconds(100))
        clipboard.clear(of: "a")
        #expect(text() == "words")
        while text() != nil { try await Task.sleep(for: .milliseconds(20)) }
        // The end of one doesn't clear the next.
        clipboard.copy("words", of: nil, for: .milliseconds(100))
        clipboard.copy("secret", of: "a")
        try await Task.sleep(for: .milliseconds(400))
        #expect(text() == "secret")
    }

    @MainActor @Test func copiedFilesAreDecryptedOnlyWhenAnAppAsks() async throws {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let clipboard = SecretClipboard(pasteboard)
        let vault = try await device(tempDir("vault"), "Mac").create(name: "V", password: "password-1", recoveryKey: false).vault
        for name in ["a b.txt", "é.txt"] { try await vault.importFile(file(Data(name.utf8)), into: "", name: name) }
        let nodes = try await vault.list()
        let folder = tempDir("copies")
        func read() -> [URL] { pasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] ?? [] }

        var asked: [String] = []
        clipboard.copy(nodes, of: "a") { node in
            asked.append(node.name)
            return folder.appendingPathComponent(node.name)
        }
        let copied = try #require(clipboard.items)
        #expect(copied.nodes == nodes && copied.vaultID == "a" && !copied.isCut)
        #expect(pasteboard.pasteboardItems?.allSatisfy { Set(SecretClipboard.marks).isSubset(of: $0.types) } == true)
        // This app doesn't use the decrypted files.
        #expect(!clipboard.hasFiles && clipboard.files.isEmpty)
        #expect(asked.isEmpty)
        #expect(read().map(\.lastPathComponent) == nodes.map(\.name))
        #expect(asked == nodes.map(\.name))
        // The same copies.
        #expect(read().count == 2 && asked.count == 2)
        clipboard.clear(of: "a")
        #expect(clipboard.items == nil && read().isEmpty)

        // One that fails.
        clipboard.copy(nodes, of: "a") { _ in nil }
        #expect(read().isEmpty)

        // Other apps can't move them.
        clipboard.cut(nodes, of: "a")
        #expect(clipboard.items?.isCut == true && clipboard.items?.id != copied.id)
        #expect(read().isEmpty && !clipboard.hasFiles)

        // Files of another app.
        pasteboard.clearContents()
        pasteboard.writeObjects([folder as NSURL])
        #expect(clipboard.items == nil && clipboard.hasFiles)
        #expect(clipboard.files.map(\.lastPathComponent) == [folder.lastPathComponent])
        clipboard.clear()
        #expect(clipboard.hasFiles)
    }
}
