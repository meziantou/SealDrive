import AppKit
import Carbon.HIToolbox
import SealDriveKit
import QuickLook
import SwiftUI
import UniformTypeIdentifiers

/// Locks every vault when the app quits, however it is quit (menu, Dock, logout).
final class AppDelegate: NSObject, NSApplicationDelegate {
    /// What waits for the vaults to be locked, while the app is quitting.
    @MainActor private var quitting: [Task<Void, Never>] = []

    @MainActor
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard AppModel.shared.confirmQuitDuringImports() else { return .terminateCancel }
        if AppModel.shared.unlocked.isEmpty, AppModel.shared.unsavedTexts.isEmpty, !AppModel.shared.isEndingFinderSessions {
            forgetDraggedItems()
            return .terminateNow
        }
        quitting = [
            Task {
                await AppModel.shared.lockAllForQuit()
                reply(sender)
            },
            // Finder can take long to save its changes and remove a domain: don't hold a logout for it. The keys must not stay
            // in the Keychain: the next start removes the domain. A text that isn't saved yet has a draft.
            Task {
                do { try await Task.sleep(for: .seconds(12)) } catch { return }
                AppModel.shared.removeAllFinderKeys()
                reply(sender)
            },
        ]
        return .terminateLater
    }

    /// Whatever ended the app: a vault must not stay open in Finder.
    @MainActor
    func applicationWillTerminate(_ notification: Notification) {
        AppModel.shared.removeAllFinderKeys()
        SecretClipboard.shared.clear()
    }

    /// The pasteboard keeps the promise of the last files dragged. When the app quits, the system would wait for them on the
    /// main thread, which has to decrypt them: the app would never end.
    @MainActor
    private func forgetDraggedItems() {
        let dragged = NSPasteboard(name: .drag)
        if dragged.types?.contains(.init(DraggedItem.type.identifier)) == true { dragged.clearContents() }
    }

    @MainActor
    private func reply(_ app: NSApplication) {
        // Once: the first of the two that ends.
        if quitting.isEmpty { return }
        quitting.forEach { $0.cancel() }
        quitting = []
        let quit = AppModel.shared.confirmQuit()
        if quit { forgetDraggedItems() }
        app.reply(toApplicationShouldTerminate: quit)
    }
}

@main
struct SealDriveApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = AppModel.shared

    var body: some Scene {
        Window("SealDrive", id: "main") {
            MainView()
                .environmentObject(model)
                .frame(minWidth: 760, minHeight: 460)
        }
        .commands {
            VaultCommands(model: model)
            BrowserCommands()
        }
        // One window per file, and per vault. Not reopened at the next start: the vaults are then locked.
        WindowGroup("History", id: FileRef.windowID, for: FileRef.self) { $file in
            if let file {
                VaultWindow(vaultID: file.vaultID) { _, vault in VersionsView(file: file, vault: vault).id(ObjectIdentifier(vault)) }.environmentObject(model)
            }
        }
        .defaultSize(width: 680, height: 420)
        .restorationBehavior(.disabled)
        WindowGroup("Vault Settings", id: VaultSettingsView.windowID, for: String.self) { $vaultID in
            if let vaultID {
                // The same view when the copy on this Mac is turned on or off, which changes the session: it keeps what is typed.
                VaultWindow(vaultID: vaultID) { VaultSettingsView(entry: $0, vault: $1) }.environmentObject(model)
            }
        }
        .defaultSize(width: 520, height: 640)
        .windowResizability(.contentSize)
        .restorationBehavior(.disabled)
        MenuBarExtra("SealDrive", systemImage: model.unlocked.isEmpty ? "lock.fill" : "lock.open.fill") {
            MenuContent().environmentObject(model)
        }
        Settings { SettingsView() }
    }
}

/// A file whose history a window shows. Only identifiers.
struct FileRef: Codable, Hashable {
    static let windowID = "history"
    let vaultID: String
    let id: String

    /// The name of its window for the model.
    var host: String { "\(vaultID)/\(id)" }
}

/// The content of a window about an unlocked vault, which closes when the vault is locked.
struct VaultWindow<Content: View>: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let vaultID: String
    @ViewBuilder let content: (VaultEntry, Vault) -> Content

    var body: some View {
        if let entry = model.entries.first(where: { $0.vaultID == vaultID }), let vault = model.unlocked[vaultID] {
            content(entry, vault)
                .background(WindowReader { model.register($0, vaultID: vaultID) })
        } else {
            Color.clear.onAppear { dismiss() }
        }
    }
}

/// Gives the window it is in.
private struct WindowReader: NSViewRepresentable {
    let found: @MainActor (NSWindow) -> Void

    final class Reader: NSView {
        var found: (@MainActor (NSWindow) -> Void)?
        override func viewDidMoveToWindow() { if let window { found?(window) } }
    }

    func makeNSView(context: Context) -> Reader {
        let v = Reader()
        v.found = found
        return v
    }

    func updateNSView(_ view: Reader, context: Context) {}
}

/// Cut, Copy and Paste of the Edit menu, and their shortcuts, ⌘⌫, and the commands of `BrowserAction`, for the files of the
/// window it is in. The focused text field, if any, takes them first: this comes after everything in the window.
private struct EditCommands: NSViewRepresentable {
    let canCopy: () -> Bool
    let canPaste: () -> Bool
    let cut: () -> Void
    let copy: () -> Void
    let paste: () -> Void
    let trash: () -> Void
    /// Returns false if there is nothing to do.
    let run: (BrowserAction) -> Bool
    let undo: FileUndo

    final class Responder: NSResponder, NSMenuItemValidation, BrowserActionTarget {
        var commands: EditCommands?
        weak var window: NSWindow?

        /// The commands also come here from a sheet, or from Quick Look, when they don't take them.
        var isActive: Bool { window.map { $0.isKeyWindow && $0.attachedSheet == nil } ?? false }

        func validateMenuItem(_ item: NSMenuItem) -> Bool {
            guard let commands, isActive else { return false }
            return item.action == #selector(paste(_:)) ? commands.canPaste() : commands.canCopy()
        }

        @objc func cut(_ sender: Any?) { commands?.cut() }
        @objc func copy(_ sender: Any?) { commands?.copy() }
        @objc func paste(_ sender: Any?) { commands?.paste() }

        func runBrowserAction(_ action: NSNumber) {
            guard isActive, let commands, let action = BrowserAction(rawValue: action.intValue), commands.run(action) else { return NSSound.beep() }
        }

        /// ⌘⌫, as in Finder. Not a shortcut of a menu: it would come before the text fields, where it deletes text.
        override func keyDown(with event: NSEvent) {
            let modifiers = event.modifierFlags.intersection([.command, .shift, .option, .control])
            guard event.keyCode == kVK_Delete, modifiers == .command, let commands, isActive, commands.canCopy() else { return super.keyDown(with: event) }
            // Kept pressed, it must not delete what gets selected next.
            if !event.isARepeat { commands.trash() }
        }
    }

    final class Installer: NSView {
        let responder = Responder()
        let undo: FileUndo

        init(_ undo: FileUndo) {
            self.undo = undo
            super.init(frame: .zero)
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError() }

        /// ⌘↑ and ⌘↓, before the list, which would take them, but not before the search field.
        override func performKeyEquivalent(with event: NSEvent) -> Bool {
            let actions = [kVK_UpArrow: BrowserAction.up, kVK_DownArrow: .open]
            guard event.type == .keyDown, event.modifierFlags.intersection([.command, .shift, .option, .control]) == .command,
                  let action = actions[Int(event.keyCode)], responder.isActive, !(window?.firstResponder is NSText) else { return super.performKeyEquivalent(with: event) }
            // Kept pressed, ⌘↓ must not export the first file of the folder it opened.
            if !event.isARepeat { responder.runBrowserAction(NSNumber(value: action.rawValue)) }
            return true
        }

        override func viewWillMove(toWindow new: NSWindow?) {
            var previous: NSResponder? = window
            while let p = previous, p.nextResponder !== responder { previous = p.nextResponder }
            previous?.nextResponder = responder.nextResponder
            responder.nextResponder = new?.nextResponder
            new?.nextResponder = responder
            responder.window = new
            undo.window = new
        }
    }

    func makeNSView(context: Context) -> Installer { Installer(undo) }
    func updateNSView(_ view: Installer, context: Context) { view.responder.commands = self }
}

/// File > New Vault, Open Vault.
struct VaultCommands: Commands {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        // Edit > Find, for the files shown as text.
        TextEditingCommands()
        CommandGroup(replacing: .newItem) {
            Button("New Vault…") {
                openWindow(id: "main")
                model.creating = true
            }
            .keyboardShortcut("n")
            .disabled(model.creating)
            Button("Open Vault…") {
                openWindow(id: "main")
                openVault(model)
            }
            .keyboardShortcut("o")
            .disabled(model.creating)
            Divider()
            Button("Vault Settings…") {
                if let id = model.selection { openWindow(id: VaultSettingsView.windowID, value: id) }
            }
            .disabled(model.selection.flatMap { model.unlocked[$0] } == nil)
        }
    }
}

struct SettingsView: View {
    @AppStorage(AppModel.autoLockKey) private var minutes = AppModel.autoLockDefault
    @AppStorage(AppModel.maintenanceKey) private var automaticMaintenance = true

    var body: some View {
        Form {
            Section {
                Picker("Lock a vault when it is not used for", selection: $minutes) {
                    ForEach([5, 15, 30, 60, 240], id: \.self) { m in Text(m < 60 ? "\(m) minutes" : m == 60 ? "1 hour" : "\(m / 60) hours").tag(m) }
                    Text("Never").tag(0)
                }
            } header: {
                Text("Security")
            } footer: {
                footer("Reading and saving its files in Finder counts as using a vault. What you do in other apps doesn't. Every vault is always locked when the Mac sleeps or its screen locks.")
            }
            Section {
                Toggle("Run automatic maintenance on AC power", isOn: $automaticMaintenance)
            } header: {
                Text("Maintenance")
            } footer: {
                footer("Checks unlocked vaults for due checkpoints and runs daily retention, garbage collection and compaction. Paused in Low Power Mode.")
            }
        }
        .formStyle(.grouped)
        .scrollDisabled(true)
        .frame(width: 480)
        // The window takes the height of the content.
        .fixedSize(horizontal: false, vertical: true)
    }
}

/// The explanation below a section of a form.
@MainActor
func footer(_ text: String) -> some View {
    Text(text)
        .font(.callout)
        .foregroundStyle(.secondary)
        .multilineTextAlignment(.leading)
        .frame(maxWidth: .infinity, alignment: .leading)
}

struct MenuContent: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        ForEach(model.entries) { e in
            if model.unlocked[e.vaultID] != nil {
                Button("Lock \(e.name)") { model.lock(e.vaultID) }
            } else {
                Button("Unlock \(e.name)…") {
                    model.selection = e.vaultID
                    openWindow(id: "main")
                    NSApp.activate()
                }
            }
        }
        if !model.entries.isEmpty { Divider() }
        ForEach(model.keptFiles.sorted { $0.key < $1.key }, id: \.key) { path, name in
            Button("Show the files not uploaded to \(name)…") { model.showKeptFiles(path) }
        }
        if let incomplete = model.incompleteImports.first {
            Button("Show the files not added to \(incomplete.folder)…") {
                openWindow(id: "main")
                NSApp.activate()
                model.shownImport = incomplete
            }
        }
        Button("Open SealDrive") {
            openWindow(id: "main")
            NSApp.activate()
        }
        Button("Lock all") { model.lockAll() }.disabled(model.unlocked.isEmpty)
        SettingsLink { Text("Settings…") }
        Divider()
        Button("Quit") { NSApp.terminate(nil) }
    }
}

struct MainView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        NavigationSplitView {
            List(model.entries, selection: $model.selection) { e in
                Label(e.name, systemImage: model.unlocked[e.vaultID] == nil ? "lock" : "lock.open").tag(e.vaultID)
                    .contextMenu {
                        Button("Lock") { model.lock(e.vaultID) }.disabled(model.unlocked[e.vaultID] == nil)
                        Button("Vault Settings…") { openWindow(id: VaultSettingsView.windowID, value: e.vaultID) }.disabled(model.unlocked[e.vaultID] == nil)
                        Divider()
                        Button("Forget this vault", role: .destructive) { Task { await model.forget(e.vaultID) } }
                    }
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 220)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                Menu {
                    Button("New Vault…") { model.creating = true }
                    Button("Open Vault…") { openVault(model) }
                } label: { Label("Add Vault", systemImage: "plus.circle").labelStyle(.titleAndIcon) }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        } detail: {
            Group { content }
                .safeAreaInset(edge: .top, spacing: 0) { incompleteImports }
                .safeAreaInset(edge: .bottom, spacing: 0) {
                    ImportsView(imports: model.imports) { id in model.entries.first { $0.vaultID == id }?.name ?? "a vault" }
                }
        }
        .sheet(isPresented: $model.creating) { CreateView().environmentObject(model) }
        .sheet(item: $model.unidentified) { IdentifyView(vault: $0).environmentObject(model) }
        .sheet(item: $model.shownImport) { IncompleteImportView(incomplete: $0).environmentObject(model) }
        // A window doesn't show an alert while it has a sheet: the sheet shows it.
        .errorAlert(model, enabled: !model.creating && model.unidentified == nil && model.shownImport == nil && model.textDocuments[AppModel.mainHost] == nil)
    }

    /// Also when the vault is locked.
    private var incompleteImports: some View {
        VStack(spacing: 0) {
            ForEach(model.incompleteImports) { i in
                HStack {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.yellow).accessibilityHidden(true)
                    Text("\(i.report.title(for: i.folder)). \(i.report.details)")
                    Spacer()
                    Button("Show List…") { model.shownImport = i }
                    if i.report.canRetry, model.unlocked[i.vaultID] != nil { Button("Try Again") { Task { await model.addRest(of: i) } } }
                    Button("Forget List") { model.dismiss(i) }.help("Removes this message. The missing items are not added.")
                }
                .padding(8)
                Divider()
            }
        }
        .background(.bar)
    }

    @ViewBuilder
    private var content: some View {
        if let id = model.selection, let entry = model.entries.first(where: { $0.vaultID == id }) {
            if let vault = model.unlocked[id] {
                BrowserView(entry: entry, vault: vault).id(ObjectIdentifier(vault))
            } else {
                UnlockView(entry: entry).id(id)
            }
        } else if model.entries.isEmpty {
            ContentUnavailableView {
                Label("No Vaults", systemImage: "lock.square.stack")
            } description: {
                Text("A vault keeps your files encrypted in a folder you choose.")
            } actions: {
                Button("New Vault…") { model.creating = true }.buttonStyle(.borderedProminent)
                Button("Open Vault…") { openVault(model) }
            }
        } else {
            ContentUnavailableView("No Vault Selected", systemImage: "lock", description: Text("Select a vault in the sidebar."))
        }
    }
}

/// What an import left out, and why.
struct IncompleteImportView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let incomplete: AppModel.IncompleteImport

    var body: some View {
        let report = incomplete.report
        VStack(alignment: .leading) {
            Text(report.title(for: incomplete.folder)).font(.title2)
            Text(report.details).foregroundStyle(.secondary)
            List(Array(report.left.enumerated()), id: \.offset) { _, item in
                VStack(alignment: .leading) {
                    Text(item.path).lineLimit(1).truncationMode(.middle)
                    if let message = item.message { Text(message).font(.caption).foregroundStyle(.secondary) }
                }
                .help(item.source.path)
            }
            Text("\(report.canRetry ? "Try Again adds only the items in this list. " : "")Close keeps the list until you quit SealDrive. Forget List removes it, and the items stay missing.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Forget List") { model.dismiss(incomplete) }
                Spacer()
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Try Again") { Task { await model.addRest(of: incomplete) } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!report.canRetry || model.unlocked[incomplete.vaultID] == nil)
                    .help(model.unlocked[incomplete.vaultID] == nil ? "Unlock the vault first" : "Adds only what is in this list")
            }
        }
        .padding()
        .frame(width: 600, height: 420)
    }
}

extension View {
    func errorAlert(_ model: AppModel, in host: String = AppModel.mainHost, enabled: Bool = true) -> some View {
        let error = model.error(in: host)
        return alert("SealDrive", isPresented: Binding(get: { enabled && error.wrappedValue != nil }, set: { if !$0 { error.wrappedValue = nil } })) {
            Button("OK") { error.wrappedValue = nil }
        } message: { Text(error.wrappedValue ?? "") }
    }
}

@MainActor
func openVault(_ model: AppModel) {
    pickFolder(prompt: "Open", message: "Choose the folder of the vault.") { url in Task { await model.addExisting(folder: url) } }
}

@MainActor
func pickFolder(prompt: String, message: String, _ done: @escaping (URL) -> Void) {
    let p = NSOpenPanel()
    p.prompt = prompt
    p.message = message
    p.canChooseDirectories = true
    p.canChooseFiles = false
    p.canCreateDirectories = true
    if p.runModal() == .OK, let url = p.url { done(url) }
}

struct UnlockView: View {
    @EnvironmentObject var model: AppModel
    let entry: VaultEntry
    @State private var secret = ""
    @State private var usesRecoveryKey = false
    @State private var remember = false
    @State private var busy = false

    var body: some View {
        Form {
            Section("Unlock \(entry.name)") {
                UnlockSecretField(secret: $secret, usesRecoveryKey: $usesRecoveryKey, submitsWhenFilled: true, submit: unlock).disabled(busy)
                if KeychainUnlock.isAvailable { Toggle("Remember with Touch ID on this Mac", isOn: $remember) }
                if entry.offline != nil {
                    Toggle(isOn: Binding(get: { model.isWorkingOffline(entry) }, set: { model.setWorkingOffline($0, for: entry) })) {
                        Text("Work offline")
                        Text("Use only the copy on this Mac, and keep your changes here until you go online.")
                    }
                    .disabled(busy)
                }
                HStack {
                    Button(busy ? "Unlocking…" : "Unlock", action: unlock).keyboardShortcut(.defaultAction).disabled(busy || secret.isEmpty)
                    if KeychainUnlock.isAvailable {
                        Button("Use Touch ID") { Task { busy = true; await model.unlockWithTouchID(entry); busy = false } }.disabled(busy)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .frame(maxWidth: 480)
        // Nothing scrolls under the toolbar here. Its background is as wide as the form, and lights up under the mouse.
        .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
    }

    func unlock() {
        guard !busy, !secret.isEmpty else { return }
        busy = true
        Task {
            await model.unlock(entry, with: UnlockSecretField.credential(secret, usesRecoveryKey: usesRecoveryKey), rememberWithTouchID: remember)
            secret = ""
            busy = false
        }
    }
}

/// Asks for the password, or the recovery key, of a vault that lost its `sealdrive.json`, to add it.
struct IdentifyView: View {
    @EnvironmentObject var model: AppModel
    let vault: AppModel.UnidentifiedVault
    @State private var secret = ""
    @State private var usesRecoveryKey = false
    @State private var busy = false

    var body: some View {
        Form {
            Section {
                UnlockSecretField(secret: $secret, usesRecoveryKey: $usesRecoveryKey, submit: open).disabled(busy)
            } header: {
                Text("Open \(vault.name)")
            } footer: {
                footer("The file sealdrive.json of this vault is missing or damaged. Enter the password or the recovery key of the vault to open it and to write this file again.")
            }
        }
        .formStyle(.grouped)
        .scrollDisabled(true)
        .frame(width: 440)
        .fixedSize(horizontal: false, vertical: true)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { model.unidentified = nil }.disabled(busy) }
            ToolbarItem(placement: .confirmationAction) { Button(busy ? "Opening…" : "Open", action: open).disabled(busy || secret.isEmpty) }
        }
        .interactiveDismissDisabled(busy)
        .errorAlert(model)
    }

    private func open() {
        guard !busy, !secret.isEmpty else { return }
        busy = true
        Task {
            await model.add(vault, with: UnlockSecretField.credential(secret, usesRecoveryKey: usesRecoveryKey))
            secret = ""
            busy = false
        }
    }
}

struct CreateView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var folder: URL?
    @State private var name = "My vault"
    @State private var password = ""
    @State private var confirm = ""
    @State private var phrase: String?
    @State private var problem: String?
    @State private var busy = false
    /// The words are hidden, and some of them asked.
    @State private var check: RecoveryKeyCheck?
    @State private var typed: [String] = []
    @State private var isWrong = false

    var body: some View {
        Form {
            if let check {
                RecoveryKeyCheckFields(check: check, typed: $typed, isWrong: isWrong)
            } else if let phrase {
                recoveryKey(phrase)
            } else {
                fields
            }
        }
        .formStyle(.grouped)
        .scrollDisabled(true)
        .frame(width: 480)
        .fixedSize(horizontal: false, vertical: true)
        .toolbar {
            if let check {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Show the Words Again") { self.check = nil }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Check") { if check.accepts(typed) { close() } else { isWrong = true } }
                        .disabled(typed.contains { $0.trimmingCharacters(in: .whitespaces).isEmpty })
                }
            } else if let phrase {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Skip the Check", action: close).help("Close without checking that the words were written down")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("I Wrote It Down") {
                        let check = RecoveryKeyCheck(phrase)
                        (typed, isWrong) = (check.positions.map { _ in "" }, false)
                        self.check = check
                    }
                }
            } else {
                ToolbarItem(placement: .cancellationAction) {
                    // The vault would still be created, and its recovery key never shown.
                    Button("Cancel") { dismiss() }.disabled(busy)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(busy ? "Creating…" : "Create", action: create)
                        .disabled(busy || folder == nil || name.isEmpty || !NewPasswordFields.isValid(password, confirm))
                }
            }
        }
        .interactiveDismissDisabled(busy || phrase != nil)
        .errorAlert(model)
    }

    @ViewBuilder
    private var fields: some View {
        Section {
            TextField("Name", text: $name)
            LabeledContent("Folder") {
                HStack {
                    if let folder {
                        Text(folder.lastPathComponent).lineLimit(1).truncationMode(.middle).help(folder.path)
                    }
                    Button("Choose…") {
                        pickFolder(prompt: "Choose", message: "Choose where to keep the vault's encrypted files.") { folder = $0 }
                    }
                }
            }
        } header: {
            Text("New Vault")
        } footer: {
            footer("The encrypted files are kept directly in this folder. Use an empty one.")
        }
        NewPasswordFields(password: $password, confirm: $confirm, explanation: "At least 12 characters: several random words are easy to remember. You get a recovery key next, in case you forget the password.")
            .disabled(busy)
    }

    private func close() {
        (phrase, check, typed) = (nil, nil, [])
        dismiss()
    }

    @ViewBuilder
    private func recoveryKey(_ phrase: String) -> some View {
        Section {
            // Not selectable: what is copied by hand stays in the clipboard.
            Text(phrase).font(.system(.body, design: .monospaced))
            Button("Copy") { SecretClipboard.shared.copy(phrase, of: nil, for: .seconds(60)) }
                .help("The clipboard is cleared after a minute")
            if let problem {
                Label("The vault was created, with a problem. \(problem)", systemImage: "exclamationmark.triangle.fill").fixedSize(horizontal: false, vertical: true)
            }
        } header: {
            Text("Recovery Key")
        } footer: {
            footer("Write these 24 words down. They are the only way to open the vault without the password.")
        }
    }

    private func create() {
        guard let folder else { return }
        busy = true
        Task {
            if let r = await model.create(in: folder, name: name, password: password) {
                password = ""
                confirm = ""
                phrase = r.recoveryKey
                problem = r.problem
            }
            busy = false
        }
    }
}

extension OfflineState {
    var symbol: String {
        switch link {
        case .connecting, .connected: status.pending_changes > 0 || status.missing_bytes > 0 || link == .connecting ? "arrow.triangle.2.circlepath" : "checkmark.circle"
        case .disconnected, .workingOffline: "wifi.slash"
        case .paused, .failed: "exclamationmark.triangle"
        }
    }
}

/// The icon and the kind Finder shows for a type of file. Only the name is used: nothing is decrypted for it.
@MainActor
struct FileType {
    let icon: NSImage
    let kind: String

    /// The one of the startup disk: the icon of the generic volume type is a folder.
    static let drive = NSWorkspace.shared.icon(forFile: "/")
    private static var known: [String: FileType] = [:]

    static func of(_ name: String, isFolder: Bool) -> FileType {
        // "/" can't be in an extension.
        let key = isFolder ? "/" : (name as NSString).pathExtension.lowercased()
        if let t = known[key] { return t }
        let type = isFolder ? .folder : UTType(filenameExtension: key)
        let kind = isFolder ? "Folder" : type?.localizedDescription ?? "Document"
        let t = FileType(icon: NSWorkspace.shared.icon(for: type ?? .data), kind: kind.prefix(1).uppercased() + kind.dropFirst())
        known[key] = t
        return t
    }
}

/// A step of the path shown above the files.
struct PathItem: View {
    let name: String
    let icon: NSImage
    let isLast: Bool
    let open: () -> Void
    let drop: ([URL], [DraggedItem]) -> Void
    @State private var hovering = false
    @State private var dropTargeted = false

    var body: some View {
        Button(action: open) {
            HStack(spacing: 5) {
                Image(nsImage: icon).resizable().frame(width: 16, height: 16).accessibilityHidden(true)
                Text(name).lineLimit(1).truncationMode(.middle)
                    .foregroundStyle(hovering || isLast ? .primary : .secondary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .background(RoundedRectangle(cornerRadius: 4).fill(Color.accentColor.opacity(dropTargeted ? 0.4 : 0)).padding(-3))
        .onDrop(of: FolderDrop.types, delegate: FolderDrop(targeted: { dropTargeted = $0 }, drop: drop))
        // The folder shown is the last to be shortened when the window is narrow.
        .layoutPriority(isLast ? 1 : 0)
        .onHover { hovering = $0 }
        .help(name)
    }
}

struct FileLabel: View {
    let name: String
    let isFolder: Bool

    var body: some View {
        HStack(spacing: 6) {
            Image(nsImage: FileType.of(name, isFolder: isFolder).icon).resizable().frame(width: 16, height: 16).accessibilityHidden(true)
            Text(name).lineLimit(1).truncationMode(.middle)
        }
    }
}

/// What is dropped on a folder: files from Finder, to add, or items of the vault, to move.
///
/// `dropDestination` can't be used: it doesn't deliver the items of the vault, which are also files promised to Finder, and
/// on a row of the table, it can give the content of a row to the folder above it.
struct FolderDrop: DropDelegate {
    static let types = [DraggedItem.type, .fileURL]
    var isEnabled = true
    let targeted: (Bool) -> Void
    let drop: ([URL], [DraggedItem]) -> Void

    func validateDrop(info: DropInfo) -> Bool { isEnabled }
    func dropEntered(info: DropInfo) { targeted(true) }
    func dropExited(info: DropInfo) { targeted(false) }

    func dropUpdated(info: DropInfo) -> DropProposal? {
        DropProposal(operation: info.hasItemsConforming(to: [DraggedItem.type]) ? .move : .copy)
    }

    func performDrop(info: DropInfo) -> Bool {
        targeted(false)
        // Not `info.itemProviders`: for the items of the vault, it asks for the files promised to Finder, which decrypts them,
        // and doesn't give the other types.
        let pasteboard = NSPasteboard(name: .drag)
        let items = (pasteboard.pasteboardItems ?? []).compactMap { $0.data(forType: .init(DraggedItem.type.identifier)) }
            .compactMap { try? JSONDecoder().decode(DraggedItem.self, from: $0) }
        let files = items.isEmpty ? pasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] ?? [] : []
        if items.isEmpty, files.isEmpty { return false }
        drop(files, items)
        return true
    }
}

struct DraggedItem: Codable {
    /// Declared in the Info.plist that build-app.sh writes.
    static let type = UTType(exportedAs: "net.meziantou.sealdrive.item", conformingTo: .data)
    let vault: String
    let id: String
}

/// The rows of a folder, and below each expanded folder, its own.
struct NodeRows: TableRowContent {
    let folder: String
    let children: [String: [NodeInfo]]
    let expanded: Set<String>
    let expand: (NodeInfo, Bool) -> Void
    let dragged: (NodeInfo) -> NSItemProvider

    var tableRowBody: some TableRowContent<NodeInfo> {
        ForEach(children[folder] ?? []) { n in
            if n.isFolder {
                DisclosureTableRow(n, isExpanded: Binding(get: { expanded.contains(n.id) }, set: { expand(n, $0) })) {
                    NodeRows(folder: n.id, children: children, expanded: expanded, expand: expand, dragged: dragged)
                }
                .itemProvider { dragged(n) }
            } else {
                TableRow(n).itemProvider { dragged(n) }
            }
        }
    }
}

struct BrowserView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow
    let entry: VaultEntry
    let vault: Vault
    @State private var path: [NodeInfo] = []
    /// The content of the folder shown and of the expanded ones, by folder, in the order shown.
    @State private var children: [String: [NodeInfo]] = [:]
    /// The same items, by ID.
    @State private var nodes: [String: NodeInfo] = [:]
    /// The storage doesn't answer. With a copy on this Mac, the line below the files says it.
    @State private var isUnreachable = false
    /// Why the vault can't be synchronized, although its storage answers.
    @State private var syncProblem: String?
    @State private var expanded = Set<String>()
    @State private var sortOrder = [KeyPathComparator(\NodeInfo.name)]
    @State private var selection = Set<String>()
    @State private var showTrash = false
    @State private var showStats = false
    /// The size shown below the list.
    @State private var size: UInt64?
    @State private var renaming: NodeInfo?
    @State private var newName = ""
    @State private var counter: UInt64 = 0
    @State private var status: SyncStatus?
    /// In the whole vault.
    @State private var conflicts: [VersionConflict] = []
    @State private var accepting = false
    @State private var confirmingDate = false
    @State private var checking = false
    /// The folder that gets what is being dragged.
    @State private var dropTarget: String?
    @State private var checkResult: String?
    /// To the network share of the vault.
    @State private var connecting = false

    /// What the search field contains.
    @State private var query = ""
    @State private var isSearchFieldActive = false
    /// What was found in the whole vault, in the order shown. Nil when nothing is searched: the files of the folder are shown.
    @State private var results: [NodeInfo]?
    /// The same items with their paths, by ID.
    @State private var found: [String: SearchResult] = [:]
    /// The item to scroll to, once its folder is shown.
    @State private var revealed: String?

    /// The folders shown before the one shown, and after it once the user went back: the last one is the next to show.
    @State private var previous: [[NodeInfo]] = []
    @State private var next: [[NodeInfo]] = []
    @State private var isGoing = false
    @State private var info: NodeInfo?
    @State private var undo = FileUndo()

    var folder: String { path.last?.id ?? "" }
    private var searched: String { query.trimmingCharacters(in: .whitespaces) }
    private var isAdding: Bool { model.imports.contains { $0.vaultID == entry.vaultID } }

    /// Apart from `body`, which would take too long to compile.
    private var content: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                if results != nil {
                    Label("Search results in \(entry.name)", systemImage: "magnifyingglass").lineLimit(1)
                } else {
                    PathItem(name: entry.name, icon: FileType.drive, isLast: path.isEmpty) { go(to: []) } drop: { drop($0, $1, into: "") }
                    ForEach(Array(path.enumerated()), id: \.offset) { i, p in
                        Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary).accessibilityHidden(true)
                        PathItem(name: p.name, icon: FileType.of(p.name, isFolder: true).icon, isLast: i == path.count - 1) {
                            go(to: Array(path.prefix(i + 1)))
                        } drop: { drop($0, $1, into: p.id) }
                    }
                }
                Spacer()
                if model.isOpening(in: AppModel.mainHost), let name = model.openingPreview {
                    ProgressView().controlSize(.small)
                    Text("Opening \(name)…").foregroundStyle(.secondary).lineLimit(1)
                }
                if model.maintaining == entry.vaultID {
                    Text("Running maintenance…").foregroundStyle(.secondary)
                }
            }
            .padding(8)
            if isUnreachable {
                banner("The folder of this vault can't be reached. What you see may be out of date, and nothing can be saved until it is back.")
            }
            if let syncProblem { banner("This vault can't be synchronized, and what you see may be out of date: \(syncProblem)") }
            ForEach(status?.warnings ?? [], id: \.self) { w in
                switch w.action {
                case .lock: banner(w.text, button: "Lock now") { model.lock(entry.vaultID) }
                case .acceptRollback: banner(w.text, button: "Use this state…") { accepting = true }
                case .confirmDate: banner(w.text, button: "The date is right…") { confirmingDate = true }
                case nil: banner(w.text)
                }
            }
            if !conflicts.isEmpty { conflictBanner }
            if let results {
                if results.isEmpty {
                    ContentUnavailableView.search(text: searched).frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    resultsTable(results)
                }
            } else if children[folder]?.isEmpty == true, !isAdding {
                ContentUnavailableView {
                    Label("Empty Folder", systemImage: "folder")
                } description: {
                    Text("Drag files and folders here from Finder.")
                } actions: {
                    HStack {
                        Button("Add Files…") { chooseFiles() }
                        Button("New Folder") { newFolder() }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                // As in the empty part of the list.
                .contentShape(Rectangle())
                .contextMenu {
                    Button("Add Files…") { chooseFiles() }
                    Button("New Folder") { newFolder() }
                    Divider()
                    Button("Paste") { paste(into: folder) }
                }
            } else {
                ScrollViewReader { table in
                    withActions(Table(of: NodeInfo.self, selection: $selection, sortOrder: $sortOrder) {
                        nameColumn
                        detailColumns
                    } rows: {
                        NodeRows(folder: folder, children: children, expanded: expanded, expand: expand, dragged: dragged)
                    })
                    // Once its folder is listed.
                    .onChange(of: revealed.map { id in children[folder]?.contains { $0.id == id } == true }, initial: true) { _, isListed in
                        guard isListed == true, let id = revealed else { return }
                        revealed = nil
                        table.scrollTo(id)
                    }
                }
            }
            Divider()
            HStack {
                Text(summary).lineLimit(1).frame(maxWidth: .infinity)
                if let offline = model.offline[entry.vaultID] {
                    Label(offline.summary, systemImage: offline.symbol).lineLimit(1).truncationMode(.tail)
                        .help("This Mac has a copy of this vault. \(offline.summary)\(offline.link == .workingOffline && offline.status.missing_bytes > 0 ? ". Some files are not copied yet: they can't be opened until you go online." : "")")
                    if offline.link == .disconnected, entry.offline?.remountURL != nil {
                        Button(connecting ? "Connecting…" : "Connect") {
                            connecting = true
                            Task {
                                await model.connectShare(of: entry)
                                connecting = false
                            }
                        }
                        .buttonStyle(.link)
                        .disabled(connecting)
                    }
                    let workingOffline = offline.link == .workingOffline
                    Button(workingOffline ? "Go Online" : "Work Offline") { model.setWorkingOffline(!workingOffline, for: entry) }
                        .buttonStyle(.link)
                        .fixedSize()
                        .help(workingOffline ? "Synchronize this vault again" : "Use only the copy on this Mac, and keep your changes here until you go online")
                }
            }
                .font(.callout)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .task(id: Measured(nodes: measured, counter: counter)) {
                    let size = try? await vault.totalSize(of: Array(measured))
                    // For what is selected now, the next task has it.
                    if !Task.isCancelled { self.size = size }
                }
        }
        .quickLookPreview(model.preview(in: AppModel.mainHost))
        .sheet(item: model.textDocument(in: AppModel.mainHost)) { TextFileView(document: $0, host: AppModel.mainHost) }
        .onDisappear { if model.previewHost == AppModel.mainHost { model.closePreview() } }
        .onChange(of: model.changes) { Task { await reload() } }
        // The folder isn't shown during a search.
        .onDrop(of: FolderDrop.types, delegate: FolderDrop(isEnabled: results == nil, targeted: { target($0, folder) }, drop: { drop($0, $1, into: folder) }))
        .overlay {
            if dropTarget == folder, results == nil { Rectangle().strokeBorder(Color.accentColor, lineWidth: 3).allowsHitTesting(false) }
        }
    }

    var body: some View {
        content
        .toolbar {
            Button { chooseFiles() } label: { Label("Add Files", systemImage: "doc.badge.plus") }
                .help("Add files or folders to this vault")
                .disabled(results != nil)
            Button { newFolder() } label: { Label("New folder", systemImage: "folder.badge.plus") }
                .help("Create a folder")
                .disabled(results != nil)
            Menu {
                Button("Check structure") { verify(full: false) }
                Button("Full check (reads everything)") { verify(full: true) }
            } label: { Label(checking ? "Checking…" : "Check vault", systemImage: "checkmark.shield") }
            .disabled(checking)
            .help("Check the vault for missing or damaged data")
            Button { showTrash = true } label: { Label("Recycle bin", systemImage: "trash") }
                .help("Show the recycle bin")
            if AppModel.hasFinderExtension {
                Button { Task { await model.showInFinder(entry) } } label: { Label("Show in Finder", systemImage: "macwindow") }
                    .help("Show this vault in Finder")
            }
            Button { showStats = true } label: { Label("Statistics", systemImage: "chart.pie") }
                .help("Show what this vault contains and the space it takes")
            Button { openWindow(id: VaultSettingsView.windowID, value: entry.vaultID) } label: { Label("Vault settings", systemImage: "gearshape") }
                .help("Change this vault's name, compression and retention")
            Button { model.lock(entry.vaultID) } label: { Label("Lock", systemImage: "lock") }
                .help("Lock this vault")
        }
        .searchable(text: $query, isPresented: $isSearchFieldActive, placement: .toolbar, prompt: "Search names")
        .background {
            Button("Search") { isSearchFieldActive = true }.keyboardShortcut("f").hidden().accessibilityHidden(true)
            EditCommands(canCopy: { !copyable(selection).isEmpty }, canPaste: { results == nil && canPaste },
                         cut: { cut(selection) }, copy: { copy(selection) }, paste: { paste(into: folder) },
                         trash: { trash(selection) }, run: run, undo: undo)
                .accessibilityHidden(true)
        }
        // Also after a change: what was found can have another name or place.
        .task(id: Search(text: searched, counter: counter)) { await search() }
        .onChange(of: searched.isEmpty) { if searched.isEmpty, results != nil { endSearch() } }
        .alert("Vault check", isPresented: Binding(get: { checkResult != nil }, set: { if !$0 { checkResult = nil } })) {
            Button("OK") { checkResult = nil }
        } message: {
            Text(checkResult ?? "")
        }
        .sheet(isPresented: $showStats) { VaultStatsView(entry: entry, vault: vault, counter: counter) }
        .sheet(item: $info) { ItemInfoView(item: $0, entry: entry, vault: vault, counter: counter) }
        .sheet(isPresented: $showTrash) { TrashView(vault: vault) { model.noteChange() } }
        .confirmationDialog("Is today \(Date.now.formatted(date: .complete, time: .omitted))?", isPresented: $confirmingDate) {
            Button("Yes, Resume the Deletions") {
                act {
                    try await vault.confirmDate()
                    status = try await vault.sync()
                }
            }
        } message: {
            Text("Items that are in the recycle bin for too long, and versions over the limits of this vault, are then deleted for good. With a wrong date, that would be too early.")
        }
        .confirmationDialog("Use the vault as it is now?", isPresented: $accepting) {
            Button("Use this state", role: .destructive) {
                act {
                    try await vault.acceptRollback()
                    status = try await vault.sync()
                }
            }
        } message: {
            Text("Changes made after this state are lost if they don't come back. If your sync service is still working, cancel and wait for it instead.")
        }
        .sheet(item: $renaming) { n in
            Form {
                TextField("Name", text: $newName)
                HStack {
                    Button("Cancel") { renaming = nil }
                    Button("Rename") { rename(n, to: newName); renaming = nil }.keyboardShortcut(.defaultAction)
                }
            }
            .padding()
            .frame(width: 360)
        }
        .task(id: folder) { await reload() }
        .task {
            // Poll storage for other devices' changes.
            await sync()
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                await sync()
                if let c = try? await vault.changeCounter(), c != counter { await reload() }
            }
        }
    }

    @TableColumnBuilder<NodeInfo, KeyPathComparator<NodeInfo>>
    private var nameColumn: some TableColumnContent<NodeInfo, KeyPathComparator<NodeInfo>> {
        TableColumn("Name", value: \.name) { n in
            cell(n, HStack(spacing: 6) {
                FileLabel(name: n.name, isFolder: n.isFolder)
                if n.hasVersionConflict {
                    Button { showHistory(n) } label: {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("Changed on two devices at the same time. Click to choose the version to keep.")
                    .accessibilityLabel("Version conflict in \(n.name)")
                }
            })
        }
        .width(min: 150, ideal: 210)
    }

    @TableColumnBuilder<NodeInfo, KeyPathComparator<NodeInfo>>
    private var detailColumns: some TableColumnContent<NodeInfo, KeyPathComparator<NodeInfo>> {
        TableColumn("Date Modified", value: \.modified_ms) { n in
            cell(n, Text(Date(timeIntervalSince1970: Double(n.modified_ms) / 1000).formatted(date: .abbreviated, time: .shortened))
                .foregroundStyle(.secondary))
        }
        .width(min: 90, ideal: 165)
        TableColumn("Size", value: \.size) { n in
            cell(n, alignment: .trailing, Text(n.isFolder ? "--" : ByteCountFormatter.string(fromByteCount: Int64(n.size), countStyle: .file))
                .foregroundStyle(.secondary))
        }
        .width(min: 60, ideal: 75)
        TableColumn("Kind", value: \.kind) { n in
            cell(n, Text(FileType.of(n.name, isFolder: n.isFolder).kind).foregroundStyle(.secondary))
        }
        .width(min: 60, ideal: 110)
        TableColumn("History", value: \.versions) { n in
            cell(n, alignment: .trailing, history(n))
        }
        .width(min: 60, ideal: 68)
    }

    /// What was found, in the whole vault.
    private func resultsTable(_ results: [NodeInfo]) -> some View {
        withActions(Table(of: NodeInfo.self, selection: $selection, sortOrder: $sortOrder) {
            nameColumn
            TableColumn("Folder", value: \.parent) { n in
                let folder = found[n.id]?.folder ?? ""
                cell(n, Text(folder.isEmpty ? entry.name : folder).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).help(found[n.id]?.path ?? ""))
            }
            .width(min: 90, ideal: 150)
            detailColumns
        } rows: {
            ForEach(results) { n in TableRow(n).itemProvider { dragged(n) } }
        })
    }

    /// The menu, the keys and the double-click of the items of a table.
    private func withActions(_ table: some View) -> some View {
        table
            .contextMenu(forSelectionType: String.self) { ids in
                if ids.isEmpty, results == nil {
                    Button("Add Files…") { chooseFiles() }
                    Button("New Folder") { newFolder() }
                    Divider()
                    Button("Paste") { paste(into: folder) }
                }
                if ids.count == 1, let n = ids.first.flatMap(node) {
                    if results != nil { Button("Show in Enclosing Folder") { leaveSearch(for: n, opening: false) } }
                    Button("Rename…") { startRenaming(n) }
                    Button("Get Info") { info = n }
                    if !n.isFolder {
                        Button("Quick Look") { quickLook([n.id]) }
                        Button("Open as Text") { Task { await model.openAsText(n, vaultID: entry.vaultID, in: AppModel.mainHost) } }
                        Button("Export…") { export(n) }
                        Button("Show History") { showHistory(n) }
                    }
                }
                if !ids.isEmpty {
                    Divider()
                    Button("Cut") { cut(ids) }
                    Button("Copy") { copy(ids) }
                    Button("Duplicate") { duplicate(ids) }
                    if ids.count == 1, let n = ids.first.flatMap(node), n.isFolder { Button("Paste into “\(n.name)”") { paste(into: n.id) } }
                    Divider()
                    Button("Move to recycle bin") { trash(ids) }
                }
            } primaryAction: { ids in
                // Double-click. A tap gesture on the name would keep the clicks on it from selecting the row.
                open(ids)
            }
            .tableStyle(.inset(alternatesRowBackgrounds: true))
            // As in Finder. Otherwise, they would open the item. The second one is the Enter key of the keypad.
            .onKeyPress(keys: [.return, "\u{3}"]) { _ in
                if selection.count == 1, let n = selection.first.flatMap(node) { startRenaming(n) }
                return .handled
            }
            // As in Finder. With the preview open, Space goes to Quick Look, which closes it.
            .onKeyPress(.space) {
                quickLook(selection)
                return .handled
            }
            .onChange(of: sortOrder) {
                children = children.mapValues(sorted)
                results = results.map(sorted)
            }
            .onChange(of: selection) { if model.preview(in: AppModel.mainHost).wrappedValue != nil { quickLook(selection) } }
    }

    private func sync() async {
        do {
            status = try await vault.sync()
            (isUnreachable, syncProblem) = (false, nil)
        } catch let e as SealDriveError where e.isMissingStorage {
            (isUnreachable, syncProblem) = (!vault.isOfflineCopy, nil)
        } catch let e as SealDriveError where e.code == "Locked" {
            // The window is about to show it.
        } catch {
            (isUnreachable, syncProblem) = (false, error.localizedDescription)
        }
    }

    private struct Measured: Equatable {
        let nodes: Set<String>
        let counter: UInt64
    }

    private struct Search: Equatable {
        let text: String
        let counter: UInt64
    }

    private func search() async {
        let text = searched
        if text.isEmpty { return }
        // The user may still be typing.
        do { try await Task.sleep(for: .milliseconds(150)) } catch { return }
        do {
            let all = try await vault.search(text)
            // Otherwise, the answer to another search is about to come.
            guard text == searched else { return }
            found = Dictionary(all.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
            // What is no longer shown must not be deleted with the rest of the selection.
            if results == nil { selection = [] } else { selection.formIntersection(found.keys) }
            results = sorted(all.map(\.node))
        } catch let e as SealDriveError where e.code == "Locked" {
            // The window is about to show it.
        } catch {
            if text == searched { model.error = error.localizedDescription }
        }
    }

    private func endSearch(selecting id: String? = nil) {
        query = ""
        isSearchFieldActive = false
        (results, found) = (nil, [:])
        selection = id.map { [$0] } ?? []
        revealed = id
    }

    /// Shows a folder that was found, or the folder of an item that was found.
    private func leaveSearch(for n: NodeInfo, opening: Bool) {
        Task {
            do {
                // It can have been moved since the search.
                let n = try await vault.stat(n.id)
                let above = try await vault.folders(above: n)
                go(to: opening ? above + [n] : above)
                endSearch(selecting: opening ? nil : n.id)
            } catch {
                model.error = error.localizedDescription
            }
        }
    }

    /// What the size shown below the list is about.
    private var measured: Set<String> {
        selection.isEmpty ? results.map { Set($0.map(\.id)) } ?? [folder] : selection
    }

    /// As in Finder: the number of rows shown, or selected, and their size. Unlike in Finder, with what the folders contain.
    private var summary: String {
        if let results {
            if selection.isEmpty, results.count >= Vault.searchLimit {
                return "Only \(Vault.searchLimit) results are shown. Type more of the name to find the others."
            }
            let text = selection.isEmpty ? formatCount(results.count, "result") : "\(selection.count.formatted()) of \(results.count.formatted()) selected"
            return size.map { "\(text), \(formatSize($0))" } ?? text
        }
        guard children[folder] != nil else { return " " }
        func rows(in id: String) -> Int {
            (children[id] ?? []).reduce(0) { $0 + 1 + ($1.isFolder && expanded.contains($1.id) ? rows(in: $1.id) : 0) }
        }
        let count = rows(in: folder)
        let text = selection.isEmpty ? formatCount(count, "item") : "\(selection.count.formatted()) of \(count.formatted()) selected"
        return size.map { "\(text), \(formatSize($0))" } ?? text
    }

    /// Lists the files with a conflict: they can be in folders that are not shown.
    private var conflictBanner: some View {
        let shown = conflicts.count > 4 ? 3 : conflicts.count
        return VStack(alignment: .leading, spacing: 4) {
            Label(conflicts.count == 1 ? "1 file was changed on two devices at the same time. Choose the version to keep:"
                : "\(conflicts.count.formatted()) files were changed on two devices at the same time. Choose the versions to keep:", systemImage: "exclamationmark.triangle.fill")
            ForEach(conflicts.prefix(shown)) { c in
                Button { showHistory(c.node) } label: { Text(c.path.dropFirst()).lineLimit(1).truncationMode(.middle) }
                    .buttonStyle(.link)
                    .help("Show the versions of \(c.node.name)")
                    .padding(.leading, 24)
            }
            if conflicts.count > shown {
                Menu("\((conflicts.count - shown).formatted()) more") {
                    ForEach(conflicts.dropFirst(shown)) { c in Button(c.path.dropFirst()) { showHistory(c.node) } }
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .padding(.leading, 24)
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.yellow.opacity(0.25))
        .layoutPriority(1)
    }

    private func verify(full: Bool) {
        checking = true
        act {
            defer { checking = false }
            let report = try await vault.verify(full: full)
            var copy = ""
            if report.copy_repaired > 0 { copy += " \(report.copy_repaired) damaged object(s) of the copy on this Mac were repaired." }
            if report.copy_damaged > 0 { copy += " \(report.copy_damaged) damaged object(s) of the copy on this Mac can't be repaired: the storage doesn't have them." }
            if report.ok {
                if let methods = report.unlockMethodsMessage { copy += " \(methods)" }
                checkResult = (report.full ? "No problem found (\(report.packs_checked) packs authenticated)." : "No structural problem found. File contents were not checked.") + copy
                return
            }
            var message = report.incomplete ? "Check incomplete." : "Problems found."
            if report.rollback_suspected { message += " The storage may have been rolled back." }
            if report.needs_reunlock { message += " Unlock again with the new password." }
            if report.needs_update { message += " What a newer version of SealDrive wrote was not checked: update this app." }
            if report.marker_missing { message += " The file sealdrive.json is missing or damaged, and could not be written again." }
            if report.recovery_pending > 0 { message += " \(report.recovery_pending) interrupted save(s) pending." }
            if let error = report.recovery_error { message += " \(error)" }
            if let methods = report.unlockMethodsMessage { message += " \(methods)" }
            message += " \(report.missing_packs.count) missing packs, \(report.size_mismatches.count) size mismatches, \(report.damaged_blobs.count) damaged blobs or packs."
            if !report.damaged_files.isEmpty {
                message += " \(report.damaged_files.count) files with unreadable versions: " + report.damaged_files.prefix(10).joined(separator: ", ")
            } else if report.full && !report.incomplete && !report.rollback_suspected {
                message += " All retained file versions were readable despite the storage damage."
            }
            checkResult = message + copy
        }
    }

    private func banner(_ text: String, button: String? = nil, action: @escaping () -> Void = {}) -> some View {
        HStack {
            Label(text, systemImage: "exclamationmark.triangle.fill")
            Spacer()
            if let button { Button(button, action: action) }
        }
        .padding(8)
        .background(.yellow.opacity(0.25))
        // Before the list. A fixed height would be the one of the narrowest text, and make the content taller than the window.
        .layoutPriority(1)
    }

    func reload() async {
        do {
            // Read first: a change made during the listing is then seen by the next check.
            let counter = try await vault.changeCounter()
            var root: String, open: Set<String>, found: [String: [NodeInfo]]
            repeat {
                (root, open) = (folder, expanded)
                found = [root: try await vault.list(root)]
                var pending = found[root]!
                while let n = pending.popLast() {
                    guard n.isFolder, open.contains(n.id) else { continue }
                    // It can be gone since its parent was listed: the next check sees it.
                    let content = (try? await vault.list(n.id)) ?? []
                    found[n.id] = content
                    pending += content
                }
                // The user can open or expand another folder meanwhile.
            } while root != folder || open != expanded
            let conflicts = try await vault.versionConflicts()
            children = found.mapValues(sorted)
            nodes = Dictionary(found.values.joined().map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
            if conflicts != self.conflicts { self.conflicts = conflicts }
            self.counter = counter
            // What is no longer shown must not be deleted with the rest of the selection.
            let shown = Set(children.values.joined().map(\.id))
            if results == nil, !selection.isSubset(of: shown) { selection.formIntersection(shown) }
        } catch {
            path = []
        }
    }

    private func node(_ id: String) -> NodeInfo? { results == nil ? nodes[id] : found[id]?.node }

    /// The folders between the one shown and `n`, outermost first.
    private func ancestors(of n: NodeInfo) -> [NodeInfo] {
        var found: [NodeInfo] = []
        var next = n.parent
        while next != folder, let p = node(next) {
            found.insert(p, at: 0)
            next = p.parent
        }
        return found
    }

    /// Without the items in a folder that is also in `ids`: deleted on their own, they would not come back with their folder.
    private func topmost(_ ids: Set<String>) -> [String] {
        // The folders between two results may not have been found.
        if results != nil { return SearchResult.topmost(ids.compactMap { found[$0] }).map(\.id) }
        return ids.filter { id in node(id).map { !ancestors(of: $0).contains { ids.contains($0.id) } } ?? false }
    }

    private func expand(_ n: NodeInfo, _ open: Bool) {
        if open {
            expanded.insert(n.id)
            Task { await reload() }
        } else {
            // As in Finder, what gets hidden is no longer selected.
            let hidden = selection.filter { id in node(id).map { ancestors(of: $0).contains { $0.id == n.id } } ?? false }
            if !hidden.isEmpty { selection.subtract(hidden) }
            expanded.remove(n.id)
        }
    }

    /// Folders always come first, as in the other apps. Items that are equal in the chosen column are sorted by name.
    private func sorted(_ nodes: [NodeInfo]) -> [NodeInfo] {
        guard let order = sortOrder.first else { return nodes }
        let kinds = order.keyPath == \NodeInfo.kind
            ? Dictionary(nodes.map { ($0.id, FileType.of($0.name, isFolder: $0.isFolder).kind) }, uniquingKeysWith: { a, _ in a }) : [:]
        func compare(_ a: NodeInfo, _ b: NodeInfo) -> ComparisonResult {
            switch order.keyPath {
            case \NodeInfo.modified_ms: a.modified_ms == b.modified_ms ? .orderedSame : a.modified_ms < b.modified_ms ? .orderedAscending : .orderedDescending
            // A folder's size isn't shown.
            case \NodeInfo.size: a.isFolder || a.size == b.size ? .orderedSame : a.size < b.size ? .orderedAscending : .orderedDescending
            case \NodeInfo.versions: a.versions == b.versions ? .orderedSame : a.versions < b.versions ? .orderedAscending : .orderedDescending
            // The kind shown, not the one of the node.
            // The folder of a search result: its path, not its ID.
            case \NodeInfo.parent: (found[a.id]?.folder ?? "").localizedStandardCompare(found[b.id]?.folder ?? "")
            case \NodeInfo.kind: kinds[a.id, default: ""].localizedStandardCompare(kinds[b.id, default: ""])
            default: a.name.localizedStandardCompare(b.name)
            }
        }
        return nodes.sorted { a, b in
            if a.isFolder != b.isFolder { return a.isFolder }
            let c = compare(a, b)
            if c != .orderedSame { return (c == .orderedAscending) == (order.order == .forward) }
            var n = a.name.localizedStandardCompare(b.name)
            // Only for search results: two items of a folder can't have the same name.
            if n == .orderedSame { n = (found[a.id]?.folder ?? "").localizedStandardCompare(found[b.id]?.folder ?? "") }
            return n == .orderedSame ? a.id < b.id : n == .orderedAscending
        }
    }

    func act(_ f: @escaping () async throws -> Void) {
        Task {
            do { try await model.whileWorking(in: entry.vaultID, f) } catch { model.error = error.localizedDescription }
            model.noteChange()
        }
    }

    /// An action that can be undone, for what `f` adds to the change, even if it then fails.
    private func act(_ name: String, _ f: @escaping (inout FileChange) async throws -> Void) {
        act {
            var change = FileChange()
            let result: Result<Void, Error>
            do { result = .success(try await f(&change)) } catch { result = .failure(error) }
            undo.add(change, name) { [vault, model, id = entry.vaultID] change in
                var problems: [String] = []
                await model.whileWorking(in: id) { problems = await vault.make(change) }
                model.noteChange()
                if !problems.isEmpty { model.error = "Some items could not be changed:\n" + Self.list(problems) }
            }
            try result.get()
        }
    }

    private static func list(_ problems: [String]) -> String {
        problems.prefix(10).joined(separator: "\n") + (problems.count > 10 ? "\nand \(problems.count - 10) more" : "")
    }

    /// Returns false if there is nothing to do.
    private func run(_ action: BrowserAction) -> Bool {
        let showsFolder = results == nil
        switch action {
        case .open where selection.count == 1: open(selection)
        case .newFolder where showsFolder: newFolder()
        case .duplicate where !selection.isEmpty: duplicate(selection)
        // About the selected item, or the folder shown.
        case .info where selection.count == 1: info = selection.first.flatMap(node)
        case .info where selection.isEmpty && showsFolder: if let n = path.last { info = n } else { showStats = true }
        case .moveHere where showsFolder: paste(into: folder, moving: true)
        case .back where !showsFolder: endSearch()
        case .back where !previous.isEmpty: goThrough(from: $previous, to: $next)
        case .forward where showsFolder && !next.isEmpty: goThrough(from: $next, to: $previous)
        case .up where showsFolder && !path.isEmpty: goUp()
        default: return false
        }
        return true
    }

    /// Opens a folder, or exports a file.
    private func open(_ ids: Set<String>) {
        guard ids.count == 1, let n = ids.first.flatMap(node) else { return }
        if !n.isFolder { export(n) } else if results != nil { leaveSearch(for: n, opening: true) } else { go(to: path + ancestors(of: n) + [n]) }
    }

    private func go(to new: [NodeInfo]) {
        if new.last?.id != path.last?.id {
            previous.append(path)
            next = []
        }
        path = new
    }

    /// Shows the enclosing folder, with the one that was shown selected.
    private func goUp() {
        guard let n = path.last else { return }
        go(to: path.dropLast())
        (selection, revealed) = ([n.id], n.id)
    }

    /// Back and Forward. The folders that are gone are skipped, and the ones that were moved are shown where they are now.
    private func goThrough(from: Binding<[[NodeInfo]]>, to: Binding<[[NodeInfo]]>) {
        if isGoing { return }
        isGoing = true
        Task {
            defer { isGoing = false }
            while let p = from.wrappedValue.popLast() {
                var target: [NodeInfo] = []
                if let id = p.last?.id {
                    guard let n = try? await vault.stat(id), n.state == "active", let above = try? await vault.folders(above: n) else { continue }
                    target = above + [n]
                }
                // The folders skipped can have left the same one twice.
                if target.last?.id == path.last?.id { continue }
                to.wrappedValue.append(path)
                path = target
                return
            }
        }
    }

    private func showHistory(_ n: NodeInfo) { openWindow(id: FileRef.windowID, value: FileRef(vaultID: entry.vaultID, id: n.id)) }

    func quickLook(_ ids: Set<String>) {
        guard ids.count == 1, let n = ids.first.flatMap(node), !n.isFolder else { return }
        Task { await model.showPreview(of: n, vaultID: entry.vaultID, in: AppModel.mainHost) }
    }

    /// What is dragged to Finder: decrypted only once dropped there.
    func dragged(_ n: NodeInfo) -> NSItemProvider {
        let p = NSItemProvider()
        p.suggestedName = n.name
        // To move it in the vault. Other apps can't see it.
        let item = DraggedItem(vault: entry.vaultID, id: n.id)
        p.registerDataRepresentation(forTypeIdentifier: DraggedItem.type.identifier, visibility: .ownProcess) { done in
            done(try? JSONEncoder().encode(item), nil)
            return nil
        }
        // The generic types: with the one of the file, its extension would be added to the name again, and a text would be
        // dragged as text.
        let type: UTType = n.isFolder ? .folder : .data
        p.registerFileRepresentation(forTypeIdentifier: type.identifier, fileOptions: [], visibility: .all) { [vault, entry, model] done in
            Task { @MainActor in
                do {
                    var copy: URL?
                    try await model.whileWorking(in: entry.vaultID) { copy = try await AppModel.decryptedCopy(of: n, in: vault, vaultID: entry.vaultID) }
                    // `done` copies the item before it returns.
                    done(copy, false, nil)
                    if let copy { try? FileManager.default.removeItem(at: copy.deletingLastPathComponent()) }
                } catch {
                    model.error = "\(n.name) could not be copied: \(error.localizedDescription)"
                    done(nil, false, error)
                }
            }
            return nil
        }
        return p
    }

    func newFolder() {
        let parent = folder
        act("New Folder") { change in
            await vault.recordCreation(of: try await vault.createFolderKeepingBoth(in: parent, name: "New folder"), in: &change)
        }
    }

    func chooseFiles() {
        let p = NSOpenPanel()
        p.allowsMultipleSelection = true
        p.canChooseDirectories = true
        p.prompt = "Add"
        p.message = "Choose the files and folders to add to \(entry.name)."
        if p.runModal() == .OK { add(p.urls, into: folder) }
    }

    private func target(_ on: Bool, _ id: String) {
        if on { dropTarget = id } else if dropTarget == id { dropTarget = nil }
    }

    /// Adds the files and moves the items to `destination`.
    func drop(_ files: [URL], _ items: [DraggedItem], into destination: String) {
        dropTarget = nil
        if !files.isEmpty { add(files, into: destination) }
        let ids = Set(items.filter { $0.vault == entry.vaultID && $0.id != destination }.map(\.id))
        if !ids.isEmpty { place(copyable(ids), into: destination, copying: false) }
    }

    /// The items to copy or move for `ids`: a folder takes what it contains with it.
    private func copyable(_ ids: Set<String>) -> [NodeInfo] { topmost(ids).compactMap(node) }

    private func cut(_ ids: Set<String>) { SecretClipboard.shared.cut(copyable(ids), of: entry.vaultID) }
    private func copy(_ ids: Set<String>) { model.copyToClipboard(copyable(ids), of: entry.vaultID) }

    private func trash(_ ids: Set<String>) {
        let items = topmost(ids)
        // Until the list is read again, the same items could be deleted twice.
        selection.subtract(ids)
        act("Move to Recycle Bin") { change in try await vault.recording(items, in: &change) { try await vault.trash(items) } }
    }

    private func startRenaming(_ n: NodeInfo) { (renaming, newName) = (n, n.name) }

    private func rename(_ n: NodeInfo, to name: String) {
        act("Rename") { change in try await vault.recording([n.id], in: &change) { try await vault.rename(n.id, to: name) } }
    }

    /// Copies the items next to them.
    private func duplicate(_ ids: Set<String>) {
        let items = copyable(ids)
        act("Duplicate") { change in
            for n in items { await vault.recordCreation(of: try await vault.copy(n.id, to: n.parent), in: &change) }
        }
    }

    private var canPaste: Bool {
        let clipboard = SecretClipboard.shared
        return clipboard.items.map { $0.vaultID == entry.vaultID } ?? clipboard.hasFiles
    }

    /// Copies or moves the items of this vault that are in the clipboard, or adds the files copied in another app.
    /// `moving` moves the items that were copied, as if they had been cut. Not the files of another app, which stay there.
    private func paste(into destination: String, moving: Bool = false) {
        let clipboard = SecretClipboard.shared
        // The menus don't know what the clipboard has.
        guard canPaste, !moving || clipboard.items != nil else { return NSSound.beep() }
        guard let copied = clipboard.items else { return add(clipboard.files, into: destination) }
        // They can only be moved once.
        if copied.isCut { clipboard.clear() }
        Task {
            // They can have another name since. One that is gone fails later, which tells the user.
            var items: [NodeInfo] = []
            for n in copied.nodes { items.append((try? await vault.stat(n.id)) ?? n) }
            place(items, into: destination, copying: !copied.isCut && !moving)
        }
    }

    /// The number of older versions of a file, which shows them. Nothing without any.
    @ViewBuilder
    private func history(_ n: NodeInfo) -> some View {
        if n.versions > 1 {
            let older = n.versions - 1
            Button { showHistory(n) } label: {
                Text(older.formatted()).monospacedDigit().padding(.leading, 16).contentShape(Rectangle())
            }
            .buttonStyle(.link)
            .help("Show the \(formatCount(older, "older version")) of \(n.name)")
        }
    }

    /// A cell of the table: what is dropped on it goes to the folder of its row, or next to the file of its row.
    private func cell(_ n: NodeInfo, alignment: Alignment = .leading, _ content: some View) -> some View {
        let destination = n.isFolder ? n.id : ancestors(of: n).last?.id ?? folder
        // Next to a file that was found would be in a folder that isn't shown.
        let acceptsDrops = n.isFolder || results == nil
        return content
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: alignment)
            .background(RoundedRectangle(cornerRadius: 4).fill(Color.accentColor.opacity(n.isFolder && dropTarget == n.id ? 0.4 : 0)).allowsHitTesting(false))
            // Behind the content: over it, it would keep the clicks from selecting the row.
            .background(Color.clear.onDrop(of: FolderDrop.types, delegate: FolderDrop(isEnabled: acceptsDrops, targeted: { target($0, destination) }, drop: { drop($0, $1, into: destination) })))
    }

    private func name(of folder: String) -> String {
        folder.isEmpty ? entry.name : (path.first { $0.id == folder } ?? node(folder))?.name ?? "this folder"
    }

    /// Asks what to do with the items whose name is taken in `destination`, then runs `f` with the answers.
    private func resolve<ID: Hashable & Sendable>(_ items: [(id: ID, name: String, isFolder: Bool)], into destination: String, adding: Bool, _ f: @escaping ([ID: NameClashAnswer]) -> Void) {
        let name = name(of: destination)
        Task {
            do {
                let taken = try await vault.items(named: items.map(\.name), in: destination)
                guard let answers = await model.ask(about: items, taken: taken, in: name, vaultID: entry.vaultID, adding: adding) else { return }
                f(answers)
            } catch {
                model.error = error.localizedDescription
            }
        }
    }

    /// Copies or moves items of this vault.
    private func place(_ nodes: [NodeInfo], into destination: String, copying: Bool) {
        let items = nodes.map { (id: $0.id, name: $0.name, isFolder: $0.isFolder) }
        resolve(items, into: destination, adding: false) { answers in act(copying ? "Copy" : "Move") { change in
            var failed: [String] = []
            // Two items can have the same name: the second one must not replace the first.
            var replaced = Set<String>()
            for (id, name, _) in items {
                do {
                    switch answers[id] {
                    case .skip: continue
                    case .replace(let old) where replaced.insert(old.id).inserted:
                        // First the one that leaves its name to the other.
                        if copying {
                            let new = try await vault.recording([old.id], in: &change) { try await vault.copy(id, to: destination, replacing: old) }
                            await vault.recordCreation(of: new, in: &change)
                        } else {
                            try await vault.recording([old.id, id], in: &change) { try await vault.move(id, to: destination, replacing: old) }
                        }
                    default:
                        if copying {
                            await vault.recordCreation(of: try await vault.copy(id, to: destination), in: &change)
                        } else {
                            try await vault.recording([id], in: &change) { try await vault.moveKeepingBoth(id, to: destination) }
                        }
                    }
                } catch {
                    failed.append("\(name) could not be \(copying ? "copied" : "moved"): \(error.localizedDescription)")
                }
            }
            if !failed.isEmpty { model.error = Self.list(failed) }
        } }
    }

    func add(_ urls: [URL], into destination: String) {
        let items = urls.map { (id: $0, name: $0.lastPathComponent, isFolder: (try? $0.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true) }
        let folder = name(of: destination)
        resolve(items, into: destination, adding: true) { answers in
            act { await model.add(urls, to: vault, vaultID: entry.vaultID, into: destination, folder: folder, answers: answers) }
        }
    }

    func export(_ n: NodeInfo) {
        let p = NSSavePanel()
        p.nameFieldStringValue = n.name
        guard p.runModal() == .OK, let url = p.url else { return }
        act { try await vault.exportFile(n.id, to: url) }
    }
}

struct TrashView: View {
    let vault: Vault
    let changed: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var items: [TrashItem] = []
    @State private var emptying = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading) {
            Text("Recycle bin").font(.title2)
            List(items) { t in
                HStack {
                    FileLabel(name: t.name, isFolder: t.kind == "folder")
                    Text(t.original_path).foregroundStyle(.secondary)
                    Spacer()
                    Button("Restore") { act { try await vault.restore(t.id) } }
                }
            }
            HStack {
                Button("Empty recycle bin…", role: .destructive) { emptying = true }.disabled(items.isEmpty)
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding()
        .frame(width: 560, height: 380)
        .task { await load() }
        .confirmationDialog("Empty the recycle bin?", isPresented: $emptying) {
            Button("Delete permanently", role: .destructive) { act { _ = try await vault.emptyTrash() } }
        } message: {
            Text("Everything in it is deleted permanently, with all its versions, on all your devices. This cannot be undone.")
        }
        .alert("SealDrive", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
            Button("OK") { error = nil }
        } message: { Text(error ?? "") }
    }

    func act(_ f: @escaping () async throws -> Void) {
        Task {
            do { try await f() } catch { self.error = error.localizedDescription }
            await load()
            changed()
        }
    }

    func load() async {
        do { items = try await vault.listTrash() } catch { self.error = error.localizedDescription }
    }
}
