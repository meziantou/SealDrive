import AppKit
import SealDriveKit
@preconcurrency import FileProvider
import Foundation
import IOKit.ps
import Quartz
import SwiftUI
import Synchronization

/// Keychain access group shared with the File Provider extension (needs the signed app's entitlements).
let finderAccessGroup = "group.net.meziantou.sealdrive"

@MainActor
final class AppModel: ObservableObject {
    @Published var entries: [VaultEntry] = []
    @Published var unlocked: [String: Vault] = [:] {
        didSet {
            activity.setUnlocked(unlocked.keys)
            offlineSync.update(entries, unlocked: unlocked)
            // App Nap can delay the timer that locks the vaults, when the app is in the background.
            if unlocked.isEmpty {
                noAppNap = nil
            } else if noAppNap == nil {
                noAppNap = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "Locks the vaults that are not used")
            }
        }
    }
    @Published var selection: String? {
        didSet {
            guard let selection, selection != oldValue else { return }
            activity.use(selection)
            UserDefaults.standard.set(selection, forKey: Self.lastVaultKey)
        }
    }
    /// The vault selected last, selected again at the next start. Only its identifier.
    private static let lastVaultKey = "lastVault"
    private var activity = VaultActivity()
    /// Of the unlocked vaults with a copy on this Mac.
    @Published private(set) var offline: [String: OfflineState] = [:]
    /// The vault whose copy is being turned on or off.
    @Published private(set) var changingOffline: String?
    private lazy var offlineSync = OfflineSync(registry: registry)
    /// Its end is the end of the activity.
    private var noAppNap: (any NSObjectProtocol)? {
        didSet { if let oldValue { ProcessInfo.processInfo.endActivity(oldValue) } }
    }
    @Published var error: String?
    /// The sheet that creates a vault is shown.
    @Published var creating = false
    @Published private(set) var maintaining: String?
    /// Folders with files that were changed in Finder but not uploaded when their vault was locked: path → vault name.
    @Published private(set) var keptFiles = UserDefaults.standard.dictionary(forKey: keptFilesKey) as? [String: String] ?? [:]

    private static let keptFilesKey = "keptFiles"

    /// How many times every vault was locked. A vault whose unlock started before the last time must not open after it.
    private var locks = 0
    private static let lockedMeanwhile = "The vaults were locked while this one was being opened. Unlock it again."

    /// Tells the Finder extension that the app runs: it serves nothing without it. Nil if another process has it.
    private var running: RunningApp?
    /// Whether no other process of the app runs. What another one shows in Finder, and its decrypted copies, are left to it.
    private var isAlone: Bool { running != nil || !registry.isAppRunning }
    /// Vaults shown in Finder, and Finder sessions being ended (a new one waits for the previous one to end).
    private var finderVaults: Set<String> = []
    /// Finder domains only exist for an app bundle with the File Provider extension (not with `swift run` or `build-app.sh`).
    static let hasFinderExtension = Bundle.main.builtInPlugInsURL
        .flatMap { try? FileManager.default.contentsOfDirectory(at: $0, includingPropertiesForKeys: nil) }?
        .contains { $0.pathExtension == "appex" } ?? false
    private var endingFinderSessions: [String: Task<Void, Never>] = [:]
    /// Whether the user was told that FileVault is off (decrypted copies of Finder's files are then not protected at rest).
    private var fileVaultChecked = false

    /// How long locking waits for Finder to save the files changed in it. Going to sleep leaves little time.
    static let uploadWait = Duration.seconds(20)
    static let uploadWaitBeforeSleep = Duration.seconds(5)
    static let uploadWaitBeforeQuit = Duration.seconds(8)

    /// Why the list of vaults must not be saved: it could not be read, nor renamed.
    private var listProblem: String?

    /// Kept for the whole life of the app, like the model.
    private var sleepGuard: SleepGuard?

    static let shared = AppModel()

    let registry = VaultRegistry.default
    private let maintenance = NSBackgroundActivityScheduler(identifier: "net.meziantou.sealdrive.maintenance")

    /// Decrypted copies: of the items dragged to Finder, each deleted as soon as Finder has it, of the previewed file, deleted
    /// when its preview closes, and of the items pasted in Finder (`clipboardCopies`). Each is alone in its own folder, in the one of its vault, deleted when it is locked.
    private static let allCopiesFolder = FileManager.default.temporaryDirectory.appendingPathComponent("net.meziantou.sealdrive.copies")
    /// Those of this process.
    private static let copiesFolder = allCopiesFolder.appendingPathComponent("\(ProcessInfo.processInfo.processIdentifier)")

    /// The decrypted copy that Quick Look shows. Quick Look sets it to nil when the user closes the preview.
    @Published var preview: URL? {
        didSet {
            if let oldValue, oldValue != preview { try? FileManager.default.removeItem(at: oldValue.deletingLastPathComponent()) }
        }
    }
    /// The file being decrypted for its preview.
    @Published private(set) var openingPreview: String?
    private var previews = 0
    /// The window that shows the preview, or is opening a file: "main", or the one of a `FileRef`.
    @Published private(set) var previewHost = mainHost
    static let mainHost = "main"
    /// The vault of the file previewed, or shown as text, last.
    private var previewVault: String?

    private static func deleteCopies(of vaultID: String) { try? FileManager.default.removeItem(at: copiesFolder.appendingPathComponent(vaultID)) }

    /// Decrypts `item` in a private folder, and returns the copy. The caller deletes its folder.
    static func decryptedCopy(of item: NodeInfo, in vault: Vault, vaultID: String) async throws -> URL {
        let folder = newCopyFolder(vaultID)
        let copy = try await decrypt(item, in: vault, to: folder)
        // A call that was running when the vault was locked still ends.
        guard shared.unlocked[vaultID] != nil else {
            try? FileManager.default.removeItem(at: folder)
            throw Problem(errorDescription: "The vault was locked.")
        }
        return copy
    }

    private static func newCopyFolder(_ vaultID: String) -> URL { copiesFolder.appendingPathComponent(vaultID).appendingPathComponent(UUID().uuidString) }

    nonisolated private static func decrypt(_ item: NodeInfo, in vault: Vault, to folder: URL) async throws -> URL {
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let copy = folder.appendingPathComponent(item.name)
            try await vault.exportItem(item, to: copy)
            return copy
        } catch {
            try? FileManager.default.removeItem(at: folder)
            throw error
        }
    }

    /// The folders of the decrypted copies that an app asked to the clipboard, by `CopiedItems.id`. Nothing tells when the app has
    /// read them, and it can ask for them again: they stay as long as the items are in the clipboard, and a little longer.
    private var clipboardCopies: [Int: [URL]] = [:]
    /// For Finder to end the copy of what was pasted before something else was copied.
    private static let clipboardCopiesDelay = Duration.seconds(10 * 60)

    /// How long the system lets an app wait for an item of the clipboard (measured on macOS 27.3). It then pastes nothing.
    private static let clipboardTimeout = Duration.seconds(120)

    func copyToClipboard(_ items: [NodeInfo], of vaultID: String) {
        SecretClipboard.shared.copy(items, of: vaultID) { [weak self] in self?.clipboardCopy(of: $0, vaultID: vaultID) }
    }

    /// The app that pastes waits for the answer, and so does this one: the system has no other way to give it later.
    private func clipboardCopy(of item: NodeInfo, vaultID: String) -> URL? {
        guard let vault = unlocked[vaultID], let id = SecretClipboard.shared.items?.id else { return nil }
        let folder = Self.newCopyFolder(vaultID)
        let result = Mutex<Result<URL, Error>?>(nil)
        let end = DispatchSemaphore(value: 0)
        let start = ContinuousClock.now
        // Nothing in it may need the main thread.
        Task.detached(priority: .userInitiated) {
            let r: Result<URL, Error>
            do { r = .success(try await Self.decrypt(item, in: vault, to: folder)) } catch { r = .failure(error) }
            result.withLock { $0 = r }
            end.signal()
        }
        end.wait()
        activity.use(vaultID)
        switch result.withLock({ $0 }) {
        case .success(let copy):
            clipboardCopies[id, default: []].append(folder)
            if ContinuousClock.now - start >= Self.clipboardTimeout {
                self.error = "\(item.name) took too long to decrypt to be pasted. Drag it to Finder instead."
            }
            return copy
        case .failure(let error): self.error = "\(item.name) could not be copied: \(error.localizedDescription)"
        case nil: break
        }
        return nil
    }

    private func deleteOldClipboardCopies() {
        let current = SecretClipboard.shared.items?.id
        for (id, folders) in clipboardCopies where id != current {
            clipboardCopies[id] = nil
            Task {
                try? await Task.sleep(for: Self.clipboardCopiesDelay)
                for f in folders { try? FileManager.default.removeItem(at: f) }
            }
        }
    }

    /// The preview, for the window that shows it.
    func preview(in host: String) -> Binding<URL?> {
        Binding(get: { self.previewHost == host ? self.preview : nil }, set: { if self.previewHost == host { self.preview = $0 } })
    }

    func isOpening(in host: String) -> Bool { openingPreview != nil && previewHost == host }

    func showPreview(of item: NodeInfo, vaultID: String, in host: String) async {
        guard let vault = unlocked[vaultID] else { return }
        // Quick Look has a single panel: the other window gives it up first.
        let switching = previewHost != host && preview != nil
        if previewHost != host { closePreview() }
        previewHost = host
        previews += 1
        previewVault = vaultID
        let request = previews
        openingPreview = item.name
        defer { if request == previews { openingPreview = nil } }
        do {
            try await whileWorking(in: vaultID) {
                if switching {
                    // Until it has closed, its end would also be the one of the new preview.
                    for _ in 0..<20 where QLPreviewPanel.sharedPreviewPanelExists() && QLPreviewPanel.shared().isVisible {
                        try await Task.sleep(for: .milliseconds(50))
                    }
                    try await Task.sleep(for: .milliseconds(100))
                }
                let copy = try await Self.decryptedCopy(of: item, in: vault, vaultID: vaultID)
                // The vault was locked, or another preview asked for, meanwhile.
                guard request == previews else {
                    try? FileManager.default.removeItem(at: copy.deletingLastPathComponent())
                    return
                }
                // Changes made to the copy would be lost.
                try? FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: copy.path)
                preview = copy
            }
        } catch {
            if request == previews { fail("\(item.name) could not be opened: \(error.localizedDescription)", in: host) }
        }
    }

    /// The files shown as text, by the window whose sheet shows them.
    @Published private(set) var textDocuments: [String: TextDocument] = [:]

    func textDocument(in host: String) -> Binding<TextDocument?> {
        Binding(get: { self.textDocuments[host] }, set: { self.textDocuments[host] = $0 })
    }

    /// Its changes are saved, or given up.
    func closeText(_ document: TextDocument) {
        document.deleteDraft()
        textDocuments = textDocuments.filter { $0.value !== document }
    }

    /// What failed in a window other than the main one, which shows `error`.
    @Published private var windowErrors: [String: String] = [:]

    func error(in host: String) -> Binding<String?> {
        host == Self.mainHost
            ? Binding(get: { self.error }, set: { self.error = $0 })
            : Binding(get: { self.windowErrors[host] }, set: { self.windowErrors[host] = $0 })
    }

    func fail(_ message: String, in host: String) { error(in: host).wrappedValue = message }

    /// Changes with each change made in this app, for every window to show it at once.
    @Published private(set) var changes = 0
    func noteChange() { changes += 1 }

    /// The windows about one vault, other than the main one: closed when it is locked.
    private let vaultWindows = NSMapTable<NSWindow, NSString>.weakToStrongObjects()
    func register(_ window: NSWindow, vaultID: String) { vaultWindows.setObject(vaultID as NSString, forKey: window) }

    private func closeWindows(of vaultID: String) {
        let windows = (vaultWindows.keyEnumerator().allObjects as? [NSWindow] ?? []).filter { vaultWindows.object(forKey: $0) as String? == vaultID }
        for w in windows {
            // A window doesn't close under a sheet.
            while let sheet = w.attachedSheet { w.endSheet(sheet, returnCode: .cancel) }
            vaultWindows.removeObject(forKey: w)
            w.close()
        }
    }

    /// Of the vaults that were locked. The app must not quit before they are saved, or kept on this Mac.
    let unsavedTexts = UnsavedTexts()

    func openAsText(_ item: NodeInfo, vaultID: String, readOnly: Bool = false, in host: String) async {
        guard let vault = unlocked[vaultID] else { return }
        // It would keep the session that is about to end, which couldn't save it.
        guard changingOffline != vaultID else {
            return fail("The copy of this vault on this Mac is being turned on or off. Open \(item.name) again once this is finished.", in: host)
        }
        // Edited in two windows, the file would get a version from each, without the changes of the other.
        if !readOnly, let open = textDocuments.values.first(where: { $0.item.id == item.id && $0.vaultID == vaultID && !$0.isReadOnly }) {
            let sheet = open.textView.window
            (sheet?.sheetParent ?? sheet)?.makeKeyAndOrderFront(nil)
            return
        }
        closePreview()
        previewHost = host
        previewVault = vaultID
        let request = previews
        openingPreview = item.name
        defer { if request == previews { openingPreview = nil } }
        do {
            try await whileWorking(in: vaultID) {
                let document = try await TextDocument(item, vaultID: vaultID, vault: vault, isReadOnly: readOnly)
                // The vault was locked, or another file opened, meanwhile.
                if request == previews, unlocked[vaultID] === vault { textDocuments[host] = document }
            }
        } catch {
            if request == previews { fail("\(item.name) could not be opened: \(error.localizedDescription)", in: host) }
        }
    }

    /// The questions shown, and their vaults.
    private var questions: [(vaultID: String, alert: NSAlert)] = []
    private var mainWindow: NSWindow? { NSApp.windows.first { $0.identifier?.rawValue == "main" } ?? NSApp.mainWindow }

    /// Ends with `.cancel` if the vault is locked meanwhile. Not a modal alert: it would keep the vaults from being locked.
    private func present(_ alert: NSAlert, about vaultID: String, in window: NSWindow) async -> NSApplication.ModalResponse {
        questions.append((vaultID, alert))
        defer { questions.removeAll { $0.alert === alert } }
        return await alert.beginSheetModal(for: window)
    }

    /// Asks what to do with each item that would go into `folder` under the name of another one: `taken` has the items
    /// there, by name. Returns nil if the vault was locked meanwhile.
    func ask<ID: Hashable & Sendable>(about items: [(id: ID, name: String, isFolder: Bool)], taken: [String: NodeInfo], in folder: String, vaultID: String, adding: Bool) async -> [ID: NameClashAnswer]? {
        let clashes = items.compactMap { i in taken[i.name].map { (item: i, old: $0) } }
            // An item moved to the folder it is in stays there.
            .filter { $0.item.id as? String != $0.old.id }
        var answers: [ID: NameClashAnswer] = [:]
        var forAll: NSApplication.ModalResponse?
        for (i, clash) in clashes.enumerated() {
            let (item, old) = clash
            var response = forAll
            if response == nil {
                guard let window = mainWindow else { return nil }
                // The files come from Finder, which is in front.
                NSApp.activate()
                let alert = NSAlert()
                alert.messageText = "“\(old.name)” already exists in “\(folder)”."
                alert.informativeText = adding && !item.isFolder && !old.isFolder
                    ? "If you replace it, its current content is kept as a previous version."
                    : "If you replace it, the \(old.isFolder ? "folder" : "file") that is there now goes to the recycle bin\(old.isFolder ? ", with all it contains" : "")."
                alert.addButton(withTitle: "Keep Both").toolTip = "Add a number to the name of the new one"
                alert.addButton(withTitle: "Replace")
                alert.addButton(withTitle: "Skip").keyEquivalent = "\u{1b}"
                let remaining = clashes.count - i - 1
                if remaining > 0 {
                    alert.showsSuppressionButton = true
                    alert.suppressionButton?.title = "Do the same for the \(remaining == 1 ? "other one" : "\(remaining) others")"
                }
                response = await present(alert, about: vaultID, in: window)
                if alert.suppressionButton?.state == .on { forAll = response }
            }
            guard unlocked[vaultID] != nil else { return nil }
            switch response {
            case .alertFirstButtonReturn: answers[item.id] = .keepBoth
            case .alertSecondButtonReturn: answers[item.id] = .replace(old)
            default: answers[item.id] = .skip
            }
        }
        return answers
    }

    /// Erases the vault's keys. The texts being edited are saved first: nobody may be there to ask, and its previous versions
    /// are kept. Those that can't be are saved after the next unlock (`saveDrafts`). `finder` is the end of its session in
    /// Finder, which needs the keys to encrypt what Finder could not save.
    private func close(_ vaultID: String, after finder: Task<Void, Never>?, isQuitting: Bool = false) {
        guard let vault = unlocked.removeValue(forKey: vaultID) else { return }
        SecretClipboard.shared.clear(of: vaultID)
        Self.deleteCopies(of: vaultID)
        for q in questions where q.vaultID == vaultID { q.alert.window.sheetParent?.endSheet(q.alert.window, returnCode: .cancel) }
        let documents = textDocuments.values.filter { $0.vaultID == vaultID }
        textDocuments = textDocuments.filter { $0.value.vaultID != vaultID }
        closeWindows(of: vaultID)
        unsavedTexts.save(documents.filter { $0.isEdited || $0.isSaving }, of: vaultID, after: finder, thenLock: vault) { [weak self] message in
            // Nobody would read it: `confirmQuit` tells the user.
            if !isQuitting { self?.report(message) }
        }
    }

    /// Saves the changes that could not be saved when the vault was locked.
    private func saveDrafts(of vaultID: String, in vault: Vault) async {
        var result = DraftsReport()
        do {
            try await whileWorking(in: vaultID) { result = try await unsavedTexts.saveDrafts(of: vaultID, in: vault) { Set(self.textDocuments.values.compactMap(\.draft)) } }
        } catch {
            if unlocked[vaultID] === vault { report("The changes that were not saved before the vault was locked still can't be: \(error.localizedDescription)") }
            return
        }
        if !result.saved.isEmpty { noteChange() }
        if let message = result.waitingMessage {
            // Shown once the window is open again.
            guard let window = mainWindow else { return report([message, result.savedMessage].compactMap { $0 }.joined(separator: "\n\n")) }
            let alert = NSAlert()
            alert.messageText = "Some changes are not saved yet."
            alert.informativeText = message
            alert.addButton(withTitle: "Keep")
            alert.addButton(withTitle: "Discard Changes").hasDestructiveAction = true
            if await present(alert, about: vaultID, in: window) == .alertSecondButtonReturn {
                await unsavedTexts.discard(result, of: vaultID, in: vault)
            }
        }
        // After the sheet: the window doesn't show both.
        if let message = result.savedMessage { report(message) }
    }

    /// Before the app ends, once the vaults are locked: some changes may not be in their vault. Returns whether to quit.
    func confirmQuit() -> Bool {
        guard let question = unsavedTexts.quitQuestion else { return true }
        let alert = NSAlert()
        alert.messageText = question.title
        alert.informativeText = question.details
        let quit = question.losesChanges ? NSApplication.ModalResponse.alertSecondButtonReturn : .alertFirstButtonReturn
        for title in question.losesChanges ? ["Cancel", "Quit Anyway"] : ["Quit", "Cancel"] { alert.addButton(withTitle: title) }
        if question.losesChanges { alert.buttons[1].hasDestructiveAction = true }
        NSApp.activate()
        return alert.runModal() == quit
    }

    func closePreview() {
        previews += 1
        openingPreview = nil
        preview = nil
    }

    init() {
        running = RunningApp(registry)
        // What a crash left behind.
        if isAlone { try? FileManager.default.removeItem(at: Self.allCopiesFolder) }
        loadEntries()
        if let last = UserDefaults.standard.string(forKey: Self.lastVaultKey), entries.contains(where: { $0.vaultID == last }) { selection = last }
        offlineSync.changed = { [weak self] id, state in
            if let self, self.offline[id] != state { self.offline[id] = state }
        }
        offlineSync.report = { [weak self] entry, message in self?.report("\(entry.name): \(message)") }
        forgetMissingKeptFiles()
        if !keptFiles.isEmpty { error = [error, keptFilesMessage].compactMap { $0 }.joined(separator: "\n\n") }
        // What a crash, a forced quit or a logout left behind: a locked vault must not stay open in Finder.
        for e in entries { endFinderSession(e.vaultID) }
        // Lock every vault when the Mac sleeps or the screen locks (spec 12 §7).
        sleepGuard = SleepGuard { [weak self] in
            guard let self else { return }
            lockAll(uploadWait: Self.uploadWaitBeforeSleep)
            await unsavedTexts.waitForSaves()
            await finderSessionsEnd()
        }
        DistributedNotificationCenter.default().addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lockAll() }
        }
        // Half a minute late at most. Also while a menu or an open panel is shown, which the default mode excludes.
        RunLoop.main.add(Timer(timeInterval: 30, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.lockIdleVaults()
                self?.deleteOldClipboardCopies()
            }
        }, forMode: .common)
        // Not the moves of the mouse: it can just be crossing the window.
        NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .leftMouseDragged, .scrollWheel, .magnify, .swipe]) { [weak self] event in
            MainActor.assumeIsolated { self?.noteInput(in: event.window) }
            return event
        }
        // The extension only runs on demand: wake it so that it syncs, and shows in Finder what other devices changed
        // (it signals its working set when it finds changes, spec 12 §6.2).
        Timer.scheduledTimer(withTimeInterval: 120, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.signalFinder() }
        }

        UserDefaults.standard.register(defaults: [Self.maintenanceKey: true])
        maintenance.interval = 5 * 60
        maintenance.tolerance = 60
        maintenance.qualityOfService = .background
        maintenance.repeats = true
        maintenance.schedule { [weak self] complete in
            Task { @MainActor in
                let result = await self?.runMaintenance() ?? .finished
                complete(result)
            }
        }
    }

    static let maintenanceKey = "automaticMaintenance"

    private func runMaintenance() async -> NSBackgroundActivityScheduler.Result {
        for (id, vault) in unlocked {
            if maintenance.shouldDefer { return .deferred }
            guard UserDefaults.standard.bool(forKey: Self.maintenanceKey), !activity.isWorking,
                  !ProcessInfo.processInfo.isLowPowerModeEnabled,
                  let sources = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
                  let power = IOPSGetProvidingPowerSourceType(sources)?.takeUnretainedValue(),
                  power as String == kIOPSACPowerValue else { break }
            // A vault can be locked or reopened while the previous one is running.
            guard unlocked[id] === vault else { continue }
            maintaining = id
            defer { maintaining = nil }
            do {
                try await vault.automaticMaintenance()
            } catch let e as SealDriveError where e.isOffline && vault.isOfflineCopy {
                // It needs the storage: tried again later.
                continue
            } catch let e as SealDriveError where ["UnknownKeyEpoch", "UpdateRequired"].contains(e.code) {
                // The banner of the vault says what to do.
                continue
            } catch {
                guard unlocked[id] === vault else { continue }
                let name = entries.first { $0.vaultID == id }?.name ?? id
                self.error = "Automatic maintenance of \(name) failed: \(error.localizedDescription)"
            }
        }
        return .finished
    }

    /// Minutes after which a vault that is not used is locked; 0: never (FR-V-04).
    static let autoLockKey = "autoLockMinutes"
    static let autoLockDefault = 15

    /// Runs an import, an export or another task of the vault, which isn't locked for being idle meanwhile.
    func whileWorking(in vaultID: String, _ f: () async throws -> Void) async rethrows {
        activity.beginTask(vaultID)
        defer { activity.endTask(vaultID) }
        try await f()
    }

    /// Input in a window, one of its sheets, or the preview is a use of the vault shown there.
    private func noteInput(in window: NSWindow?) {
        guard var window else { return }
        while let parent = window.sheetParent { window = parent }
        let used = window is QLPreviewPanel ? previewVault
            : window.identifier?.rawValue == "main" ? selection
            : vaultWindows.object(forKey: window) as String?
        if let used { activity.use(used) }
    }

    private func lockIdleVaults() {
        // Quick Look shows the file from another process, which can get the input: while its panel is the one in use, what
        // the system counts is for it.
        if let previewVault, NSApp.isActive, NSApp.keyWindow is QLPreviewPanel {
            let idle = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: CGEventType(rawValue: ~0)!)
            activity.use(previewVault, at: .now - .seconds(idle))
        }
        let minutes = UserDefaults.standard.object(forKey: Self.autoLockKey) as? Int ?? Self.autoLockDefault
        guard minutes > 0 else { return }
        let limit = Duration.seconds(minutes * 60)
        for id in finderVaults {
            if let time = registry.timeSinceFinderUse(of: id) { activity.use(id, at: .now - time) }
        }
        for id in activity.idle(for: limit) {
            if finderVaults.contains(id) { lockOnceUploaded(id, idleFor: limit) } else { lock(id) }
        }
    }

    /// How much longer an idle vault stays unlocked for Finder to save its changes. Not for ever: its storage may be away.
    private static let longestUploadWait = Duration.seconds(60 * 60)
    private var waitingForUploads: Set<String> = []

    /// Locks an idle vault shown in Finder, unless Finder still has changes to save: this is tried again half a minute later.
    private func lockOnceUploaded(_ vaultID: String, idleFor limit: Duration) {
        guard waitingForUploads.insert(vaultID).inserted else { return }
        Task {
            defer { waitingForUploads.remove(vaultID) }
            let domain = NSFileProviderDomain(identifier: NSFileProviderDomainIdentifier(vaultID), displayName: "")
            var isSaved = true
            if let manager = NSFileProviderManager(for: domain) { isSaved = await Self.waitForUploads(manager, timeout: .seconds(10)) }
            // It may have been used meanwhile.
            if activity.idle(for: isSaved ? limit : limit + Self.longestUploadWait).contains(vaultID) { lock(vaultID) }
        }
    }

    private func loadEntries() {
        do {
            entries = try registry.load()
        } catch {
            let reason = "The list of your vaults can't be read: \(error.localizedDescription)"
            do {
                let kept = try registry.setAside()
                self.error = "\(reason)\n\nThe vaults themselves are not affected: add them again. The list was kept as \(kept.path)."
            } catch {
                listProblem = "\(reason)\n\nNothing is saved in it until it can be read: open the app again to retry."
                self.error = listProblem
            }
        }
    }

    private func saveEntries() throws {
        if let listProblem { throw CocoaError(.fileWriteUnknown, userInfo: [NSLocalizedDescriptionKey: listProblem]) }
        try registry.save(entries)
    }

    func save() {
        do { try saveEntries() } catch { self.error = error.localizedDescription }
    }

    // MARK: Files kept by Finder

    private var keptFilesMessage: String {
        let list = keptFiles.sorted { $0.key < $1.key }.map { "\($0.value): \($0.key)" }.joined(separator: "\n")
        return "Some files changed in Finder were not uploaded before their vault was locked. They were kept on this Mac, not encrypted:\n\(list)\n\nCopy them into the vault, then delete that folder."
    }

    private func keep(_ folder: URL, name: String) {
        // The system may give a folder with nothing in it.
        if let files = try? FileManager.default.contentsOfDirectory(atPath: folder.path), files.allSatisfy({ $0 == ".DS_Store" }) { return }
        keptFiles[folder.path] = name
        UserDefaults.standard.set(keptFiles, forKey: Self.keptFilesKey)
        error = keptFilesMessage
    }

    private func forgetMissingKeptFiles() {
        keptFiles = keptFiles.filter { FileManager.default.fileExists(atPath: $0.key) }
        UserDefaults.standard.set(keptFiles, forKey: Self.keptFilesKey)
    }

    func showKeptFiles(_ path: String) {
        forgetMissingKeptFiles()
        if keptFiles[path] != nil { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)]) }
    }

    /// A vault that lost its `sealdrive.json`: a sheet asks for its password, which tells which vault it is.
    struct UnidentifiedVault: Identifiable {
        let folder: URL
        let name: String
        var id: URL { folder }
    }
    @Published var unidentified: UnidentifiedVault?

    /// Reads a vault that may not be in the list yet.
    private func connection(to folder: URL) -> Connection {
        Connection(storage: .folder(folder), stateDirectory: registry.root.appendingPathComponent("probe"))
    }

    func addExisting(folder: URL) async {
        do {
            let info = try await connection(to: folder).probe()
            let name = info.label ?? folder.lastPathComponent
            if let id = info.vault_id { add(id, name: name, in: folder) } else { unidentified = UnidentifiedVault(folder: folder, name: name) }
        } catch {
            self.error = "\(folder.lastPathComponent) is not a SealDrive vault: \(error.localizedDescription)"
        }
    }

    /// Adds a vault without its `sealdrive.json`, and unlocks it, which writes the file again.
    func add(_ vault: UnidentifiedVault, with credential: Credential) async {
        do {
            let id = try await connection(to: vault.folder).identify(credential)
            let entry = add(id, name: vault.name, in: vault.folder)
            unidentified = nil
            if unlocked[id] == nil { await unlock(entry, with: credential, rememberWithTouchID: false) }
        } catch {
            self.error = error.localizedDescription
        }
    }

    @discardableResult
    private func add(_ vaultID: String, name: String, in folder: URL) -> VaultEntry {
        defer {
            selection = vaultID
            save()
        }
        if let i = entries.firstIndex(where: { $0.vaultID == vaultID }) {
            // Its folder was moved: used from the next unlock on.
            entries[i].storage = .folder(folder)
            // The network share to connect again is the new one.
            if entries[i].offline != nil { entries[i].offline?.remountURL = ShareMounter.remountURL(of: folder) }
            return entries[i]
        }
        let entry = VaultEntry(vaultID: vaultID, name: name, storage: .folder(folder))
        entries.append(entry)
        return entry
    }

    /// Creates a vault in `folder`. Returns nil (and sets `error`) if it could not be created. Once it exists, the
    /// recovery key is always returned, with what failed next, if anything.
    func create(in folder: URL, name: String, password: String) async -> (recoveryKey: String?, problem: String?)? {
        let started = locks
        let tmpState = registry.root.appendingPathComponent("state").appendingPathComponent(UUID().uuidString)
        let created: CreatedVault
        do {
            created = try await Connection(storage: .folder(folder), stateDirectory: tmpState).create(name: name, password: password, recoveryKey: true)
        } catch {
            self.error = error.localizedDescription
            return nil
        }
        let id = created.vaultID
        var problems = created.problem.map { ["The vault's name could not be saved: \($0)"] } ?? []
        created.vault.lockVault()
        // Device state is per vault: move it under the vault's ID.
        let dest = registry.stateDirectory(for: id)
        do {
            try FileManager.default.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
            try FileManager.default.moveItem(at: tmpState, to: dest)
        } catch {
            problems.append("What this Mac remembers of the vault stays in \(tmpState.path), and is not used: \(error.localizedDescription)")
        }
        let entry = VaultEntry(vaultID: id, name: name, storage: .folder(folder))
        entries.append(entry)
        selection = id
        do {
            try saveEntries()
        } catch {
            problems.append("The vault could not be added to the list: \(error.localizedDescription)")
        }
        do {
            let vault = try await registry.connection(for: entry).unlock(.password(password))
            if started == locks {
                unlocked[id] = vault
            } else {
                vault.lockVault()
                problems.append(Self.lockedMeanwhile)
            }
        } catch {
            problems.append("The vault could not be opened: \(error.localizedDescription)")
        }
        return (created.recoveryKey, problems.isEmpty ? nil : problems.joined(separator: "\n"))
    }

    /// Does nothing if the vault is already unlocked: its other session would stay open, with its keys.
    func unlock(_ entry: VaultEntry, with credential: Credential, rememberWithTouchID: Bool) async {
        guard unlocked[entry.vaultID] == nil else { return }
        let started = locks
        do {
            let vault = try await registry.connection(for: entry).unlock(credential)
            guard started == locks else {
                vault.lockVault()
                self.error = Self.lockedMeanwhile
                return
            }
            // Unlocked in another window meanwhile.
            guard unlocked[entry.vaultID] == nil else { return vault.lockVault() }
            // Forgotten meanwhile: nothing would show that it is open. The unlock may have made its copy on this Mac again.
            guard entries.contains(where: { $0.vaultID == entry.vaultID }) else {
                vault.lockVault()
                if entry.offline != nil { deleteOfflineCopy(entry) }
                return
            }
            unlocked[entry.vaultID] = vault
            Task { await saveDrafts(of: entry.vaultID, in: vault) }
            if rememberWithTouchID {
                try KeychainUnlock.store(try await vault.exportKeyBundle(), vaultID: entry.vaultID)
                try await rememberUnlockMethods(of: entry.vaultID, vault)
            }
        } catch let e as SealDriveError where e.code == "UnknownKeyEpoch" {
            // The master key was changed on another device: what Touch ID remembers is useless now.
            try? KeychainUnlock.remove(vaultID: entry.vaultID)
            self.error = "The master key of \(entry.name) was changed on another device. Unlock it with its new password."
        } catch {
            self.error = error.localizedDescription
        }
    }

    func unlockWithTouchID(_ entry: VaultEntry) async {
        let started = locks
        do {
            // Waits for the user. On the main thread, no other vault could be locked meanwhile.
            let bundle = try await Task.detached { try KeychainUnlock.load(vaultID: entry.vaultID, reason: "unlock \(entry.name)") }.value
            guard started == locks else { throw Problem(errorDescription: Self.lockedMeanwhile) }
            await unlock(entry, with: .keyBundle(bundle), rememberWithTouchID: false)
            if let vault = unlocked[entry.vaultID] { await checkTouchID(of: entry, vault) }
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// The unlock methods that each vault had when Touch ID was set up. Only identifiers.
    private static let touchIDMethodsKey = "touchIDUnlockMethods"
    private var touchIDMethods: [String: [String]] {
        get { UserDefaults.standard.dictionary(forKey: Self.touchIDMethodsKey) as? [String: [String]] ?? [:] }
        set { UserDefaults.standard.set(newValue, forKey: Self.touchIDMethodsKey) }
    }

    private func rememberUnlockMethods(of vaultID: String, _ vault: Vault) async throws { touchIDMethods[vaultID] = try await vault.keySlots().map(\.id) }

    /// A new password doesn't change the vault's keys, which Touch ID gives: whoever changed it, because someone else knew it,
    /// may believe that nothing else opens the vault.
    private func checkTouchID(of entry: VaultEntry, _ vault: Vault) async {
        guard let known = touchIDMethods[entry.vaultID], let current = try? await vault.keySlots().map(\.id), !Set(known).isSubset(of: current),
              let window = mainWindow else { return }
        let alert = NSAlert()
        alert.messageText = "The password of “\(entry.name)” was changed, or another way to unlock it was removed."
        alert.informativeText = "Touch ID still unlocks it on this Mac. If you forget it, the password is asked the next time."
        alert.addButton(withTitle: "Keep Touch ID")
        alert.addButton(withTitle: "Forget Touch ID")
        let answer = await present(alert, about: entry.vaultID, in: window)
        do {
            switch answer {
            case .alertFirstButtonReturn: try await rememberUnlockMethods(of: entry.vaultID, vault)
            case .alertSecondButtonReturn:
                try KeychainUnlock.remove(vaultID: entry.vaultID)
                touchIDMethods[entry.vaultID] = nil
            // Locked meanwhile: asked again the next time.
            default: break
            }
        } catch {
            report(error.localizedDescription)
        }
    }

    func lock(_ vaultID: String, uploadWait: Duration = AppModel.uploadWait) {
        // The one of another vault stays.
        if previewVault == vaultID { closePreview() }
        end(vaultID, uploadWait: uploadWait)
    }

    private func end(_ vaultID: String, uploadWait: Duration, isQuitting: Bool = false) {
        let isInFinder = finderVaults.contains(vaultID)
        let finder = endFinderSession(vaultID, uploadWait: uploadWait, encryptingWith: unlocked[vaultID])
        close(vaultID, after: isInFinder ? finder : nil, isQuitting: isQuitting)
    }

    private func report(_ message: String) {
        error = [error, message].compactMap { $0 }.joined(separator: "\n\n")
    }

    private func removeFinderKeys(_ vaultID: String) {
        do {
            try KeychainUnlock.remove(vaultID: vaultID, kind: .finderSession, accessGroup: finderAccessGroup)
        } catch {
            let name = entries.first { $0.vaultID == vaultID }?.name ?? vaultID
            report("The keys of \(name) shared with Finder could not be removed from the Keychain: \(error.localizedDescription)")
        }
    }

    /// Removes the keys shared with Finder for every vault, without waiting: for a quit that can't wait any longer.
    func removeAllFinderKeys() {
        guard isAlone else { return }
        for e in entries { try? KeychainUnlock.remove(vaultID: e.vaultID, kind: .finderSession, accessGroup: finderAccessGroup) }
    }

    /// Ends the vault's Finder session: waits (up to `uploadWait`) for Finder to save the files changed in it into the
    /// vault, which the extension does with the shared keys; then removes those keys, and the Finder domain. The system
    /// deletes the decrypted copies (spec 12 §6.4: evict on lock), except the files with changes that could not be saved
    /// in time: it moves them to a folder. They become drafts of `vault`, if it still has its keys then; the user is told about
    /// those that can't be.
    @discardableResult
    private func endFinderSession(_ vaultID: String, uploadWait: Duration = AppModel.uploadWait, encryptingWith vault: Vault? = nil) -> Task<Void, Never> {
        finderVaults.remove(vaultID)
        guard isAlone else { return Task {} }
        guard Self.hasFinderExtension else {
            removeFinderKeys(vaultID)
            return Task {}
        }
        let name = entries.first { $0.vaultID == vaultID }?.name ?? vaultID
        let previous = endingFinderSessions[vaultID]
        let task = Task {
            await previous?.value
            let domain = NSFileProviderDomain(identifier: NSFileProviderDomainIdentifier(vaultID), displayName: "")
            // When the list of domains can't be read, try to remove it anyway.
            let exists = (try? await NSFileProviderManager.domains())?.contains { $0.identifier == domain.identifier } ?? true
            if exists, let manager = NSFileProviderManager(for: domain) {
                await Self.waitForUploads(manager, timeout: uploadWait)
            }
            removeFinderKeys(vaultID)
            guard exists else { return }
            do {
                if let folder = try await NSFileProviderManager.remove(domain, mode: .preserveDirtyUserData) {
                    let kept = await vault?.encryptFinderFiles(in: folder)
                    if let files = kept?.encrypted, !files.isEmpty {
                        report("Some files changed in Finder were not uploaded before \(name) was locked: \(files.sorted().joined(separator: ", ")). They are kept on this Mac, encrypted, and will be saved when you unlock the vault.")
                    }
                    if kept?.left != [] { keep(folder, name: name) }
                }
            } catch {
                report("\(name) could not be removed from Finder: \(error.localizedDescription)\n\nDecrypted copies of its files may still be on this Mac. Quit and reopen SealDrive to try again.")
            }
        }
        endingFinderSessions[vaultID] = task
        Task {
            await task.value
            if endingFinderSessions[vaultID] == task { endingFinderSessions[vaultID] = nil }
        }
        return task
    }

    /// Waits until Finder has given the extension every change made in the domain, or `timeout`. Returns whether it did.
    @discardableResult
    nonisolated private static func waitForUploads(_ manager: NSFileProviderManager, timeout: Duration) async -> Bool {
        let once = Once()
        return await withCheckedContinuation { (done: CheckedContinuation<Bool, Never>) in
            manager.waitForChanges(below: .rootContainer) { error in
                if once.claim() { done.resume(returning: error == nil) }
            }
            Task {
                try? await Task.sleep(for: timeout)
                if once.claim() { done.resume(returning: false) }
            }
        }
    }

    /// Wakes the Finder extension of the vaults shown in Finder, so that it syncs.
    private func signalFinder() {
        guard Self.hasFinderExtension else { return }
        for id in finderVaults where unlocked[id] != nil {
            let domain = NSFileProviderDomain(identifier: NSFileProviderDomainIdentifier(id), displayName: "")
            NSFileProviderManager(for: domain)?.signalEnumerator(for: .workingSet) { _ in }
        }
    }

    /// Locks every vault before the app quits, and waits for Finder to save its changes and drop them.
    func lockAllForQuit() async {
        locks += 1
        closePreview()
        for id in Array(unlocked.keys) { end(id, uploadWait: Self.uploadWaitBeforeQuit, isQuitting: true) }
        await unsavedTexts.waitForSaves()
        await finderSessionsEnd()
    }

    /// Finder still has the keys of a vault that was just locked.
    var isEndingFinderSessions: Bool { !endingFinderSessions.isEmpty }

    /// Also of the vaults that were locked before.
    private func finderSessionsEnd() async {
        for t in Array(endingFinderSessions.values) { await t.value }
    }

    func lockAll(uploadWait: Duration = AppModel.uploadWait) {
        locks += 1
        for id in unlocked.keys { lock(id, uploadWait: uploadWait) }
    }

    /// Renames the vault in the list, once its own name is changed.
    func rename(_ vaultID: String, to name: String) {
        guard let i = entries.firstIndex(where: { $0.vaultID == vaultID }) else { return }
        entries[i].name = name
        save()
    }

    private var forgetting: Set<String> = []

    /// Locks the vault and removes it from the list, with its copy on this Mac. Asks first if changes would be lost: they can
    /// only be counted once the vault is locked, which saves the texts being edited and what Finder still has.
    func forget(_ vaultID: String) async {
        guard changingOffline != vaultID else { return report("The copy of this vault on this Mac is being turned on or off. Try again once this is finished.") }
        guard forgetting.insert(vaultID).inserted else { return }
        defer { forgetting.remove(vaultID) }
        var accepted = UnsentChanges.none
        while true {
            lock(vaultID)
            await endingFinderSessions[vaultID]?.value
            await unsavedTexts.waitForSaves(of: vaultID)
            guard let entry = entries.first(where: { $0.vaultID == vaultID }) else { return }
            // Unlocked meanwhile: there may be new changes.
            guard unlocked[vaultID] == nil else { continue }
            // With a copy, the drafts are deleted with it. Otherwise they stay, for when the vault is added again.
            let changes = registry.changesOnlyInCopy(of: entry)
            guard changes == accepted else {
                if let warning = changes.warning, await !confirmForget(entry, warning) { return }
                accepted = changes
                continue
            }
            // Nothing can be saved between the count and this.
            try? KeychainUnlock.remove(vaultID: vaultID)
            touchIDMethods[vaultID] = nil
            // Added again, it is a new selection.
            if selection == vaultID { selection = nil }
            if UserDefaults.standard.string(forKey: Self.lastVaultKey) == vaultID { UserDefaults.standard.removeObject(forKey: Self.lastVaultKey) }
            entries.removeAll { $0.vaultID == vaultID }
            save()
            if entry.offline != nil { deleteOfflineCopy(entry) }
            return
        }
    }

    private func confirmForget(_ entry: VaultEntry, _ warning: String) async -> Bool {
        guard let window = mainWindow else { return false }
        let alert = NSAlert()
        alert.messageText = "Forget “\(entry.name)” and lose the changes made on this Mac?"
        alert.informativeText = "\(warning)\n\nTo keep them, unlock the vault while its folder can be reached."
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Forget").hasDestructiveAction = true
        NSApp.activate()
        return await present(alert, about: entry.vaultID, in: window) == .alertSecondButtonReturn
    }

    // MARK: Imports

    /// An import that left something out. Kept until the user dismisses it, whatever happens to the vault: someone who
    /// believes that everything was added deletes the originals.
    struct IncompleteImport: Identifiable {
        let id = UUID()
        let vaultID: String
        /// The folder that got the files.
        let folder: String
        let report: ImportReport
        /// Its list was shown.
        var wasSeen = false
    }
    @Published private(set) var incompleteImports: [IncompleteImport] = []
    /// The one whose list is shown.
    @Published var shownImport: IncompleteImport? {
        didSet {
            if let i = incompleteImports.firstIndex(where: { $0.id == shownImport?.id }) { incompleteImports[i].wasSeen = true }
        }
    }
    /// The imports in progress.
    @Published private(set) var imports: [RunningImport] = []

    /// `folder` is the name of `destination`.
    func add(_ urls: [URL], to vault: Vault, vaultID: String, into destination: String, folder: String, answers: [URL: NameClashAnswer]) async {
        await runImport(vaultID, folder) { await vault.importFiles(urls, into: destination, answers: answers, progress: $0) }
    }

    /// Adds what an import left out, now that its vault is unlocked.
    func addRest(of incomplete: IncompleteImport) async {
        guard let vault = unlocked[incomplete.vaultID] else { return }
        dismiss(incomplete)
        await runImport(incomplete.vaultID, incomplete.folder) { await vault.importRest(of: incomplete.report, progress: $0) }
    }

    func dismiss(_ incomplete: IncompleteImport) {
        if shownImport?.id == incomplete.id { shownImport = nil }
        incompleteImports.removeAll { $0.id == incomplete.id }
    }

    private func runImport(_ vaultID: String, _ folder: String, _ f: @escaping @Sendable (ImportProgress) async -> ImportReport) async {
        let running = RunningImport(vaultID: vaultID, folder: folder)
        imports.append(running)
        activity.beginTask(vaultID)
        let report = await running.run(f)
        activity.endTask(vaultID)
        imports.removeAll { $0 === running }
        noteChange()
        guard !report.left.isEmpty else { return }
        let incomplete = IncompleteImport(vaultID: vaultID, folder: folder, report: report)
        incompleteImports.append(incomplete)
        // Nobody may be there when the vault is locked: the window keeps a message. It is enough for who stopped the import.
        if unlocked[vaultID] != nil, shownImport == nil, !running.isStopping { shownImport = incomplete }
    }

    /// Before the vaults are locked to quit: the app wouldn't show what was not added. Returns whether to quit.
    func confirmQuitDuringImports() -> Bool {
        let unseen = incompleteImports.filter { !$0.wasSeen }
        guard !imports.isEmpty || !unseen.isEmpty else { return true }
        let alert = NSAlert()
        if imports.isEmpty {
            let n = unseen.reduce(0) { $0 + $1.report.left.count }
            alert.messageText = "\(n.formatted()) \(n == 1 ? "item was" : "items were") not added to a vault."
            alert.informativeText = "The list of what is missing is lost when SealDrive quits. It is in the main window."
        } else {
            alert.messageText = "Files are still being added to a vault."
            alert.informativeText = "If you quit now, some of them will be missing from the vault, and SealDrive won't be able to tell which."
        }
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Quit Anyway").hasDestructiveAction = true
        NSApp.activate()
        return alert.runModal() == .alertSecondButtonReturn
    }

    // MARK: Copy on this Mac

    private func deleteOfflineCopy(_ entry: VaultEntry) {
        do {
            try registry.deleteOfflineCopy(of: entry.vaultID)
        } catch {
            report("The copy of \(entry.name) could not be deleted: \(error.localizedDescription)")
        }
    }

    /// Uses `vault` for the rest of the session. The view is made again, as it only knows the previous one.
    private func replace(_ old: Vault, with new: Vault, for vaultID: String) {
        unlocked[vaultID] = new
        // Calls in progress finish first.
        old.lockVault()
    }

    private struct Problem: LocalizedError {
        let errorDescription: String?
    }

    private func prepareOfflineChange(_ vaultID: String) throws -> Vault {
        guard let vault = unlocked[vaultID], changingOffline == nil else { throw Problem(errorDescription: "The vault is locked, or already being changed.") }
        guard !activity.isWorking, !textDocuments.values.contains(where: { $0.vaultID == vaultID }), !unsavedTexts.isSaving else {
            throw Problem(errorDescription: "Files are being added, exported or edited. Try again once this is finished.")
        }
        // They would stay with the state of the current session, or be deleted with it.
        guard !entries.contains(where: { $0.vaultID == vaultID && (try? registry.pendingDrafts(for: $0)) != 0 }) else {
            throw Problem(errorDescription: "Some changes made before the vault was locked are not saved yet. Lock the vault and unlock it again to save them.")
        }
        return vault
    }

    /// Whether nothing that uses the session about to end started since `prepareOfflineChange`: an import would be cut, and
    /// what it still saves in a copy would be deleted with it.
    private func isUnused(_ vaultID: String) -> Bool { !activity.isWorking && !finderVaults.contains(vaultID) }

    /// The error when it is used, once everything is as before.
    private func undoOfflineChange(_ entry: VaultEntry, inFinder: Bool) async -> Problem {
        if inFinder, !finderVaults.contains(entry.vaultID) { await startFinderSession(entry) }
        return Problem(errorDescription: "Files are being added, exported or opened, or the vault was just shown in Finder: this setting was not changed. Try again once this is finished.")
    }

    /// Makes a copy of the vault on this Mac, and uses it from now on. Its content is copied in the background.
    func keepOfflineCopy(of vaultID: String) async throws {
        let vault = try prepareOfflineChange(vaultID)
        changingOffline = vaultID
        defer { changingOffline = nil }
        guard var entry = entries.first(where: { $0.vaultID == vaultID }), entry.offline == nil else { return }
        let needed = try await vault.stats().stored_bytes
        // The Mac needs some space for itself.
        if let free = registry.freeSpace, free < needed + 2_000_000_000 {
            throw Problem(errorDescription: "The vault takes \(formatSize(needed)), and this Mac has \(formatSize(free)) available.")
        }
        var copy = OfflineCopy()
        if case .folder(let folder) = entry.storage { copy.remountURL = ShareMounter.remountURL(of: folder) }
        entry.offline = copy
        let new = try await registry.connection(for: entry).unlock(.keyBundle(try await vault.exportKeyBundle()))
        // Finder's session uses the storage itself.
        let inFinder = finderVaults.contains(vaultID)
        if inFinder { await endFinderSession(vaultID).value }
        guard unlocked[vaultID] === vault, let i = entries.firstIndex(where: { $0.vaultID == vaultID }) else {
            new.lockVault()
            return
        }
        guard isUnused(vaultID) else {
            new.lockVault()
            deleteOfflineCopy(entry)
            throw await undoOfflineChange(entries[i], inFinder: inFinder)
        }
        entries[i].offline = copy
        do {
            try saveEntries()
        } catch {
            entries[i].offline = nil
            new.lockVault()
            throw error
        }
        replace(vault, with: new, for: vaultID)
        if inFinder { await startFinderSession(entries[i]) }
    }

    /// Deletes the copy on this Mac. Does nothing if it has, or may have, changes that the storage doesn't have, and returns
    /// them, unless they are to be discarded. The vault is locked if its storage can't be reached.
    func removeOfflineCopy(of vaultID: String, discardingChanges: Bool) async throws -> UnsentChanges {
        let vault = try prepareOfflineChange(vaultID)
        changingOffline = vaultID
        defer { changingOffline = nil }
        guard var entry = entries.first(where: { $0.vaultID == vaultID }), entry.offline != nil else { return .none }
        let inFinder = finderVaults.contains(vaultID)
        if inFinder { await endFinderSession(vaultID).value }
        // Another error is not a reason to keep the copy, if nothing is waiting.
        _ = try? await vault.replicate()
        entry.offline = nil
        let bundle = try await vault.exportKeyBundle()
        let new = try? await registry.connection(for: entry).unlock(.keyBundle(bundle))
        guard unlocked[vaultID] === vault, let i = entries.firstIndex(where: { $0.vaultID == vaultID }) else {
            new?.lockVault()
            return .none
        }
        guard isUnused(vaultID) else {
            new?.lockVault()
            throw await undoOfflineChange(entries[i], inFinder: inFinder)
        }
        // Last: nothing can be saved between this and the change of session.
        let waiting = registry.changesOnlyInCopy(of: entries[i])
        guard waiting == .none || discardingChanges else {
            new?.lockVault()
            if inFinder { await startFinderSession(entries[i]) }
            return waiting
        }
        let copy = entries[i].offline
        entries[i].offline = nil
        do {
            try saveEntries()
        } catch {
            entries[i].offline = copy
            new?.lockVault()
            throw error
        }
        if let new { replace(vault, with: new, for: vaultID) } else { lock(vaultID) }
        deleteOfflineCopy(entry)
        if inFinder, new != nil { await startFinderSession(entry) }
        return .none
    }

    /// Connects to the network share of the vault, asking for its password if needed.
    func connectShare(of entry: VaultEntry) async {
        if await !offlineSync.connect(entry) { error = "The network share of \(entry.name) can't be reached. You can still use the vault: your changes are sent later." }
    }

    /// Also for a locked vault.
    func isWorkingOffline(_ entry: VaultEntry) -> Bool {
        entry.offline != nil && registry.isWorkingOffline(entry.vaultID)
    }

    /// Stops using the storage of a vault with a copy, even if it can be reached, until the user goes online again.
    func setWorkingOffline(_ on: Bool, for entry: VaultEntry) {
        // `isWorkingOffline` reads a file.
        objectWillChange.send()
        do {
            try offlineSync.setWorkingOffline(on, for: entry)
            offline[entry.vaultID]?.link = on ? .workingOffline : .connecting
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// Shows the vault in Finder through the File Provider extension (needs the signed app bundle).
    func showInFinder(_ entry: VaultEntry) async {
        // Finder would save its changes in the copy that is about to be deleted, or in the storage next to a new copy.
        guard changingOffline != entry.vaultID else {
            return report("The copy of this vault on this Mac is being turned on or off. Show it in Finder once this is finished.")
        }
        await startFinderSession(entry)
    }

    private func startFinderSession(_ entry: VaultEntry) async {
        do {
            // The extension unlocks with the keys the app shares while the vault is unlocked (removed on lock).
            guard let vault = unlocked[entry.vaultID] else { return }
            running = running ?? RunningApp(registry)
            guard running != nil else { throw Problem(errorDescription: "Another SealDrive is running, or its folder can't be written") }
            // The previous session's end removes the keys and the domain: it must not remove the new ones.
            await endingFinderSessions[entry.vaultID]?.value
            guard unlocked[entry.vaultID] === vault else { return }
            await warnIfFileVaultIsOff()
            let bundle = try await vault.exportKeyBundle()
            // Locked meanwhile: the keys must not stay in the Keychain, nor the vault in Finder.
            guard unlocked[entry.vaultID] === vault else { return }
            try KeychainUnlock.store(bundle, vaultID: entry.vaultID, kind: .finderSession, accessGroup: finderAccessGroup)
            let domain = NSFileProviderDomain(identifier: NSFileProviderDomainIdentifier(entry.vaultID), displayName: entry.name)
            // The default, but the files would otherwise go to the Trash of the Mac, not encrypted.
            domain.supportsSyncingTrash = true
            try await NSFileProviderManager.add(domain)
            guard unlocked[entry.vaultID] === vault else {
                endFinderSession(entry.vaultID)
                return
            }
            finderVaults.insert(entry.vaultID)
            if let url = try await NSFileProviderManager(for: domain)?.getUserVisibleURL(for: .rootContainer) {
                NSWorkspace.shared.open(url)
            }
        } catch {
            self.error = "Finder integration is unavailable: \(error.localizedDescription). It needs the signed app with its File Provider extension."
        }
    }

    /// Finder keeps decrypted copies of the files opened in it on this Mac's disk (spec 12 §6.4): says so once if FileVault
    /// doesn't encrypt that disk, or if this can't be known.
    private func warnIfFileVaultIsOff() async {
        guard !fileVaultChecked else { return }
        fileVaultChecked = true
        let isOn = await Task.detached { () -> Bool? in
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/fdesetup")
            p.arguments = ["status"]
            let out = Pipe()
            p.standardOutput = out
            p.standardError = FileHandle.nullDevice
            guard (try? p.run()) != nil else { return nil }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            guard p.terminationStatus == 0 else { return nil }
            let status = String(decoding: data, as: UTF8.self)
            return status.contains("FileVault is On") ? true : status.contains("FileVault is Off") ? false : nil
        }.value
        guard isOn != true else { return }
        let risk = "The files you open from a vault in Finder are decrypted on this Mac's disk while it is unlocked, and are \(isOn == nil ? "only protected there by FileVault" : "not protected there")."
        report(isOn == nil
            ? "SealDrive can't tell whether FileVault is on. \(risk) Check that it is on in System Settings > Privacy & Security."
            : "FileVault is off. \(risk) Turn on FileVault in System Settings > Privacy & Security.")
    }
}

/// True for the first caller only.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    func claim() -> Bool {
        lock.withLock {
            defer { claimed = true }
            return !claimed
        }
    }
}
