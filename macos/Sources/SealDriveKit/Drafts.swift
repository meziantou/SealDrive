import CSealDrive
import Foundation

/// Changes to a file that were not saved in the vault before it was locked, or before the app ended. They are on this Mac, encrypted.
public struct Draft: Decodable, Sendable, Equatable, Identifiable {
    public let id: String
    /// Nil if the draft can't be read.
    public let name: String?
}

/// Where a draft was saved.
public struct PublishedDraft: Decodable, Sendable, Equatable {
    public let node: String
    public let version: String
    public let name: String
    /// The file was deleted meanwhile: this is a new one.
    public let new_file: Bool
}

extension Vault {
    /// Keeps the content of a file on this Mac, encrypted, until `publishDraft` or `deleteDraft`. Never waits for the storage
    /// of the vault: the Mac may be about to sleep. Returns the draft's ID once it is on the disk. `draft` is the one that gets
    /// this content instead of its own, if any.
    public func keepDraft(_ content: Data, of file: NodeInfo, baseVersion: String?, replacing draft: String? = nil) throws -> String {
        try keepDraft(content, node: file.id, name: file.name, baseVersion: baseVersion, replacing: draft)
    }

    /// The same for a file edited out of the app: `node` is the file, or for a new one, the folder where it goes.
    func keepDraft(_ content: Data, named name: String, in node: String) throws -> String {
        try keepDraft(content, node: node, name: name, baseVersion: nil, replacing: nil)
    }

    private func keepDraft(_ content: Data, node: String, name: String, baseVersion: String?, replacing draft: String?) throws -> String {
        try withHandle { h in
            try content.withUnsafeBytes {
                try take(sd_vault_keep_draft(h, node, name, baseVersion ?? "", draft ?? "", $0.bindMemory(to: UInt8.self).baseAddress, UInt64($0.count)))
            }
        }
    }

    /// The oldest first.
    public func drafts() async throws -> [Draft] { try await call("drafts") }
    /// Saves a draft as a new version of its file, or as a new file if it was deleted meanwhile, and forgets it.
    public func publishDraft(_ id: String) async throws -> PublishedDraft { try await call("publish_draft", [id]) }
    /// Never waits for the storage either.
    public func deleteDraft(_ id: String) throws { let _: Nothing = try withHandle { try take(sd_vault_call($0, "delete_draft", json([id]))) } }
}

/// Says when to keep the changes made to a text that is still being edited: a few seconds after the last one, and regularly
/// while the user types. After a crash or a power failure, only the last seconds are missing.
@MainActor public final class DraftSchedule {
    private let pause: Duration, most: Duration
    private let keep: @MainActor () -> Void
    private var first: ContinuousClock.Instant?
    private var last = ContinuousClock.now
    private var waiting: Task<Void, Never>?

    public init(pause: Duration = .seconds(3), most: Duration = .seconds(30), keep: @escaping @MainActor () -> Void) {
        (self.pause, self.most, self.keep) = (pause, most, keep)
    }

    deinit { waiting?.cancel() }

    /// The text has changed.
    public func changed() {
        last = .now
        if first == nil { first = last }
        guard waiting == nil else { return }
        waiting = Task { [weak self] in
            while let next = self?.next, next > .now {
                do { try await Task.sleep(until: next, clock: .continuous) } catch { return }
            }
            guard !Task.isCancelled, let self else { return }
            cancel()
            keep()
        }
    }

    private var next: ContinuousClock.Instant? { first.map { min(last + pause, $0 + most) } }

    /// Nothing is left to keep.
    public func cancel() {
        waiting?.cancel()
        (waiting, first) = (nil, nil)
    }
}

extension VaultRegistry {
    /// How many drafts of a vault are on this Mac. Works for a locked vault. Throws when they can't be counted.
    public func pendingDrafts(for entry: VaultEntry) throws -> Int {
        try names(in: connection(for: entry).stateDirectory).filter { $0.hasPrefix("vault~\(entry.vaultID)~draft~") && !$0.contains(".tmp") }.count
    }
}

/// A text being edited in the app.
@MainActor public protocol EditedText: AnyObject {
    /// Of its file.
    var name: String { get }
    /// Keeps the changes on this Mac with `Vault.keepDraft`.
    func keepDraft() throws
    /// Saves the changes in the vault, and deletes their draft.
    func saveForGood() async throws
    /// The vault was locked, and is unlocked again: its previous session can't save anything.
    func use(_ vault: Vault)
}

/// The changes to texts that are not in their vault yet, although it was locked. Locking never waits for the user, nor for a
/// storage that can't be reached: the changes are then on this Mac until the vault is unlocked again.
@MainActor public final class UnsavedTexts {
    private struct Waiting {
        let vaultID: String
        let name: String
        /// Only if there is no draft: the changes are nowhere else.
        var text: (any EditedText)?
        var noDraft: String?
        /// Why the vault doesn't have them. Nil while they are being saved.
        var reason: String?
    }

    private var waiting: [UUID: Waiting] = [:]
    private var saves: [UUID: (vaultID: String, task: Task<Void, Never>)] = [:]

    public init() {}

    /// Every change is in its vault, and no vault waits for that to be locked.
    public var isEmpty: Bool { waiting.isEmpty && saves.isEmpty }
    public var isSaving: Bool { !saves.isEmpty }

    /// Waits until the texts of a vault, or all of them, are saved or could not be.
    public func waitForSaves(of vaultID: String? = nil) async {
        for save in Array(saves.values) where vaultID == nil || save.vaultID == vaultID { await save.task.value }
    }

    /// Saves the texts, then locks the vault. `failed` gets what to tell the user about a text that could not be saved.
    /// `finder` is the end of its session in Finder, if it has one: the vault encrypts what Finder could not save.
    public func save(_ texts: [any EditedText], of vaultID: String, after finder: Task<Void, Never>? = nil, thenLock vault: Vault, failed: @escaping @MainActor (String) -> Void) {
        guard !texts.isEmpty || finder != nil else { return vault.lockVault() }
        // At once: the storage may not answer before the Mac sleeps, or before the app ends.
        let ids = texts.map { text in
            let id = UUID()
            var w = Waiting(vaultID: vaultID, name: text.name)
            do { try text.keepDraft() } catch { (w.text, w.noDraft) = (text, error.localizedDescription) }
            waiting[id] = w
            return id
        }
        let save = UUID()
        saves[save] = (vaultID, Task {
            for (id, text) in zip(ids, texts) {
                do {
                    try await text.saveForGood()
                    waiting[id] = nil
                } catch {
                    waiting[id]?.reason = error.localizedDescription
                    let kept = waiting[id]?.noDraft.map {
                        "They can't be kept on this Mac's disk either: \($0)\n\nDon't quit SealDrive, which still has them. They will be saved when you unlock the vault."
                    } ?? "They are kept on this Mac, encrypted, and will be saved when you unlock the vault."
                    failed("The changes made to \(text.name) could not be saved before its vault was locked: \(error.localizedDescription)\n\n\(kept)")
                }
            }
            await finder?.value
            vault.lockVault()
            saves[save] = nil
        })
    }

    /// Saves in `vault`, which was just unlocked, what could not be saved when it was locked. Throws if it is locked meanwhile:
    /// the others are for the next time. `edited` has the drafts of the texts being edited again: they are not to be saved yet.
    public func saveDrafts(of vaultID: String, in vault: Vault, except edited: @MainActor () -> Set<String> = { [] }) async throws -> DraftsReport {
        // The previous session may still be saving them.
        await waitForSaves(of: vaultID)
        var report = DraftsReport()
        for (id, w) in waiting where w.vaultID == vaultID {
            guard let text = w.text else { continue }
            text.use(vault)
            do {
                do {
                    // Once on the disk, it is saved with the others.
                    try text.keepDraft()
                } catch {
                    try await text.saveForGood()
                    report.saved.append(w.name)
                }
                waiting[id] = nil
            } catch {
                if vault.isLocked { throw error }
                report.waiting.append(.init(name: w.name, reason: error.localizedDescription, draft: nil))
            }
        }
        for draft in try await vault.drafts() where !edited().contains(draft.id) {
            do {
                let published = try await vault.publishDraft(draft.id)
                report.saved.append(published.name)
                if published.new_file { report.newFiles.append(published.name) }
            } catch {
                if vault.isLocked { throw error }
                report.waiting.append(.init(name: draft.name, reason: error.localizedDescription, draft: draft.id))
            }
        }
        // They are saved, or in the report.
        waiting = waiting.filter { $0.value.vaultID != vaultID || $0.value.text != nil }
        return report
    }

    /// Gives up the changes that still can't be saved.
    public func discard(_ report: DraftsReport, of vaultID: String, in vault: Vault) async {
        for draft in report.waiting.compactMap(\.draft) { try? vault.deleteDraft(draft) }
        waiting = waiting.filter { $0.value.vaultID != vaultID }
    }

    /// What to ask before the app ends, if some changes are not in their vault. `losesChanges`: they are nowhere else.
    public var quitQuestion: (title: String, details: String, losesChanges: Bool)? {
        let lost = waiting.values.filter { $0.text != nil }
        if let problem = lost.first?.noDraft {
            return ("Quit and lose the changes made to \(list(lost.map(\.name)))?",
                    "They could not be saved in the vault, nor kept on this Mac's disk: \(problem)\n\nTo save them, cancel, then unlock the vault.", true)
        }
        guard let first = waiting.values.first else { return nil }
        let reason = first.reason.map { "They could not be saved: \($0)" } ?? "Saving them takes too long."
        return ("The changes made to \(list(waiting.values.map(\.name))) are not in the vault yet.",
                "\(reason)\n\nThey are kept on this Mac, encrypted, and will be saved the next time you unlock the vault here.", false)
    }
}

/// What became of the changes that were not in their vault yet when it was unlocked.
public struct DraftsReport: Sendable {
    public struct Waiting: Sendable {
        /// Nil if the draft can't be read.
        public let name: String?
        public let reason: String
        /// Nil if this Mac's disk can't take the draft either.
        public let draft: String?
    }

    /// The names of the files.
    public internal(set) var saved: [String] = []
    /// The ones among them that are new: the original was deleted meanwhile, or there was none.
    public internal(set) var newFiles: [String] = []
    /// What still can't be saved.
    public internal(set) var waiting: [Waiting] = []

    public init() {}

    /// What to tell the user. Nil if nothing was waiting.
    public var savedMessage: String? {
        if saved.isEmpty { return nil }
        return "The changes made to \(list(saved)) were not saved before the vault was locked, or before SealDrive ended. They are saved now."
            + (newFiles.isEmpty ? "" : "\n\nIn a new file, as the vault doesn't have the original: \(list(newFiles)).")
    }

    public var waitingMessage: String? {
        guard let reason = waiting.first?.reason else { return nil }
        let names = list(waiting.compactMap(\.name))
        let kept = waiting.contains { $0.draft == nil } ? "This Mac's disk can't take them either. Don't quit SealDrive, which still has them." : "They stay on this Mac, encrypted."
        return "The changes made to \(names.isEmpty ? "a file" : names) before the vault was locked still can't be saved: \(reason)\n\n\(kept) They are tried again each time you unlock the vault."
    }
}

private func list(_ names: [String]) -> String { Set(names).sorted().joined(separator: ", ") }
