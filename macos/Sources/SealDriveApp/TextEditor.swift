import AppKit
import SealDriveKit
import SwiftUI

/// Copies through `SecretClipboard`.
private final class SecretTextView: NSTextView {
    var vaultID: String?

    override func copy(_ sender: Any?) {
        let ranges = selectedRanges.map(\.rangeValue).filter { $0.length > 0 }
        guard !ranges.isEmpty else { return }
        SecretClipboard.shared.copy(ranges.map { (string as NSString).substring(with: $0) }.joined(separator: "\n"), of: vaultID)
    }

    override func cut(_ sender: Any?) {
        guard isEditable else { return }
        copy(sender)
        delete(sender)
    }
}

/// A file of a vault shown as text, whatever its type. Its content stays in memory: no decrypted copy is written to the disk.
/// The changes that are not saved yet are kept in an encrypted draft.
@MainActor
final class TextDocument: ObservableObject, Identifiable, EditedText {
    /// A longer file is only shown up to here, and can't be edited.
    static let limit = 5 << 20

    let item: NodeInfo
    let vaultID: String
    /// The session that saves the text.
    private(set) var vault: Vault
    let content: TextContent
    let isTruncated: Bool
    /// An old version: only the current one can be edited.
    let isReadOnly: Bool
    let scrollView = SecretTextView.scrollableTextView()
    @Published private(set) var isEdited = false
    @Published private(set) var isSaving = false
    @Published private(set) var isEditable = false

    /// The version the text was edited from.
    private var version: String?
    private var format: TextContent.Format
    private var changes = 0
    private var saving: Task<Void, Error>?
    /// The changes as they are on this Mac's disk.
    private(set) var draft: String?
    /// Why they are not there.
    @Published private(set) var draftProblem: String?
    private lazy var schedule = DraftSchedule { [weak self] in
        guard let self else { return }
        do { try writeDraft() } catch { draftProblem = error.localizedDescription }
    }
    private let observer = ChangeObserver()

    var textView: NSTextView { scrollView.documentView as! NSTextView }
    var name: String { item.name }
    var formatName: String { format.name }

    init(_ item: NodeInfo, vaultID: String, vault: Vault, isReadOnly: Bool = false) async throws {
        let data = try await vault.read(item, limit: Self.limit)
        self.item = item
        self.vaultID = vaultID
        self.vault = vault
        self.isReadOnly = isReadOnly
        isTruncated = item.size > UInt64(data.count)
        content = await Task.detached { [isTruncated] in
            // The end of a truncated text can be a part of a character.
            let whole = (0...3).lazy.map { TextContent(data.dropLast(isTruncated ? $0 : 0)) }.first { $0.format != .latin1 }
            return whole ?? TextContent(data)
        }.value
        version = item.version
        format = content.format

        let v = textView
        (v as? SecretTextView)?.vaultID = vaultID
        v.isRichText = false
        v.importsGraphics = false
        v.allowsUndo = true
        v.usesFindBar = true
        v.isIncrementalSearchingEnabled = true
        v.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        v.textContainerInset = NSSize(width: 6, height: 8)
        // The text must stay as typed, and must not be given to anything that analyses or completes it.
        v.isAutomaticQuoteSubstitutionEnabled = false
        v.isAutomaticDashSubstitutionEnabled = false
        v.isAutomaticTextReplacementEnabled = false
        v.isAutomaticSpellingCorrectionEnabled = false
        v.isAutomaticTextCompletionEnabled = false
        v.isAutomaticLinkDetectionEnabled = false
        v.isAutomaticDataDetectionEnabled = false
        v.isContinuousSpellCheckingEnabled = false
        v.isGrammarCheckingEnabled = false
        v.smartInsertDeleteEnabled = false
        v.inlinePredictionType = .no
        v.writingToolsBehavior = .none
        v.string = content.text
        v.setSelectedRange(NSRange(location: 0, length: 0))
        v.delegate = observer
        observer.changed = { [weak self] in
            self?.changes += 1
            self?.isEdited = true
            self?.schedule.changed()
        }
        allowEditing(!isTruncated && !content.isBinary && !isReadOnly)
    }

    func allowEditing(_ allowed: Bool = true) {
        isEditable = allowed
        textView.isEditable = allowed
    }

    struct CannotEncode: LocalizedError {
        let format: String
        var errorDescription: String? { "The text has characters that can't be saved as \(format)." }
    }

    /// Saves from now on as UTF-8, which has every character.
    func useUTF8() { format = .utf8 }

    /// Adds the text as a new version of the file. The previous ones are kept in its history.
    func save() async throws {
        // One at a time: each version is based on the one before.
        while let saving { _ = try? await saving.value }
        guard isEdited else { return }
        let started = changes
        guard let data = content.encode(textView.string, as: format) else { throw CannotEncode(format: format.name) }
        // If the app ends between the save and the end of the draft, the next unlock finds that the vault has it.
        if draft != nil { try? writeDraft() }
        let task = Task {
            isSaving = true
            defer { (saving, isSaving) = (nil, false) }
            version = try await vault.writeVersion(data, of: item.id, baseVersion: version)
            if changes == started {
                isEdited = false
                deleteDraft()
            } else if draft != nil {
                // What was typed meanwhile is a change of the new version.
                try? writeDraft()
            }
        }
        saving = task
        try await task.value
    }

    // For when nobody can be asked anymore: the vault is being locked (`UnsavedTexts`). UTF-8 has every character.

    func keepDraft() throws {
        textView.isEditable = false
        schedule.cancel()
        try writeDraft()
    }

    private func writeDraft() throws {
        guard let data = content.encode(textView.string, as: format) ?? content.encode(textView.string, as: .utf8) else { throw CannotEncode(format: format.name) }
        draft = try vault.keepDraft(data, of: item, baseVersion: version, replacing: draft)
        draftProblem = nil
    }

    /// The changes are saved, or given up. If it can't be deleted, the next unlock finds that the vault has them.
    func deleteDraft() {
        schedule.cancel()
        draftProblem = nil
        if let draft { try? vault.deleteDraft(draft) }
        draft = nil
    }

    func saveForGood() async throws {
        textView.isEditable = false
        do { try await save() } catch is CannotEncode {
            useUTF8()
            try await save()
        }
        deleteDraft()
    }

    func use(_ vault: Vault) { self.vault = vault }
}

private final class ChangeObserver: NSObject, NSTextViewDelegate {
    var changed: () -> Void = {}
    func textDidChange(_ notification: Notification) { changed() }
}

private struct TextArea: NSViewRepresentable {
    let document: TextDocument

    func makeNSView(context: Context) -> NSScrollView {
        DispatchQueue.main.async { document.textView.window?.makeFirstResponder(document.textView) }
        return document.scrollView
    }

    func updateNSView(_ view: NSScrollView, context: Context) {}
}

/// The sheet that shows, and edits, a file as text.
struct TextFileView: View {
    @EnvironmentObject private var model: AppModel
    @ObservedObject var document: TextDocument
    /// The window with this sheet.
    let host: String
    @State private var closing = false
    @State private var converting = false
    @State private var closeOnceSaved = false

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                FileLabel(name: document.item.name, isFolder: false).font(.headline)
                if document.isEdited { Text("Edited").foregroundStyle(.secondary) }
                Spacer()
                if document.isSaving { ProgressView().controlSize(.small) }
                Text(document.formatName).foregroundStyle(.secondary).help("The text encoding of the file")
            }
            .padding(12)
            if document.isReadOnly {
                notice("This is an older version, which can't be edited. Restore it to edit it." + (document.isTruncated ? " Only its first \(TextDocument.limit >> 20) MB are shown." : ""))
            } else if document.isTruncated {
                notice("This file is too large to edit here. Only its first \(TextDocument.limit >> 20) MB are shown.")
            } else if document.content.isBinary {
                if document.isEditable {
                    notice("This is not a text file. Your changes may make it unusable.")
                } else {
                    notice("This is not a text file. Changing it as text may make it unusable.") {
                        Button("Edit Anyway") { document.allowEditing() }
                    }
                }
            }
            if let problem = document.draftProblem {
                notice("Your changes are only in memory until you save them: this Mac's disk can't keep them. \(problem)")
            }
            Divider()
            TextArea(document: document)
            Divider()
            HStack {
                Spacer()
                Button("Close") { if document.isEdited { closing = true } else { model.closeText(document) } }
                    .keyboardShortcut(.cancelAction)
                if !document.isReadOnly {
                    Button("Save") { save(thenClose: false) }
                        .keyboardShortcut("s")
                        .disabled(!document.isEdited || document.isSaving)
                }
            }
            .padding(12)
        }
        .frame(minWidth: 680, idealWidth: 760, maxWidth: .infinity, minHeight: 440, idealHeight: 540, maxHeight: .infinity)
        .interactiveDismissDisabled()
        .confirmationDialog("Save the changes made to \(document.item.name)?", isPresented: $closing) {
            Button("Save") { save(thenClose: true) }
            Button("Don't Save", role: .destructive) { model.closeText(document) }
        } message: {
            Text("Your changes are lost if you don't save them.")
        }
        .confirmationDialog("Save as UTF-8?", isPresented: $converting) {
            Button("Save as UTF-8") {
                document.useUTF8()
                save(thenClose: closeOnceSaved)
            }
        } message: {
            Text("The text has characters that can't be saved as \(document.formatName).")
        }
        .errorAlert(model, in: host)
    }

    private func notice(_ text: String, @ViewBuilder action: () -> some View = { EmptyView() }) -> some View {
        HStack {
            Label(text, systemImage: "exclamationmark.triangle.fill")
            Spacer()
            action()
        }
        .padding(8)
        .background(.yellow.opacity(0.25))
    }

    private func save(thenClose close: Bool) {
        Task {
            do {
                try await model.whileWorking(in: document.vaultID) { try await document.save() }
                model.noteChange()
                // What was typed during the save isn't in it.
                if close, !document.isEdited { model.closeText(document) }
            } catch is TextDocument.CannotEncode where !document.content.isBinary {
                closeOnceSaved = close
                converting = true
            } catch {
                model.fail("\(document.item.name) could not be saved: \(error.localizedDescription)", in: host)
            }
        }
    }
}
