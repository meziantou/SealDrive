import AppKit
import SealDriveKit
import SwiftUI

/// The commands for the files of the main window, with the shortcuts of Finder.
enum BrowserAction: Int {
    case open, newFolder, duplicate, info, moveHere, back, forward, up

    /// Sent like the commands of AppKit: it gets to the files of the window in use, if it shows some (`EditCommands`).
    @MainActor
    func send() {
        if !NSApp.sendAction(#selector(BrowserActionTarget.runBrowserAction(_:)), to: nil, from: NSNumber(value: rawValue)) { NSSound.beep() }
    }
}

@MainActor @objc
protocol BrowserActionTarget {
    /// `action` is the number of a `BrowserAction`.
    func runBrowserAction(_ action: NSNumber)
}

/// Always enabled: SwiftUI can update the menus after the next shortcut, which would then do nothing. A command that can't do
/// anything beeps.
struct BrowserCommands: Commands {
    var body: some Commands {
        CommandGroup(after: .newItem) {
            Divider()
            Button("New Folder") { BrowserAction.newFolder.send() }.keyboardShortcut("n", modifiers: [.command, .shift])
            // Without its shortcut, ⌘↓, as Enclosing Folder without ⌘↑: a menu would keep them from the text being edited,
            // where they move the cursor. `EditCommands` has them.
            Button("Open") { BrowserAction.open.send() }
            Button("Duplicate") { BrowserAction.duplicate.send() }.keyboardShortcut("d")
            Button("Get Info") { BrowserAction.info.send() }.keyboardShortcut("i")
        }
        CommandGroup(after: .pasteboard) {
            Button("Move Copied Items Here") { BrowserAction.moveHere.send() }.keyboardShortcut("v", modifiers: [.command, .option])
        }
        CommandMenu("Go") {
            Button("Back") { BrowserAction.back.send() }.keyboardShortcut("[")
            Button("Forward") { BrowserAction.forward.send() }.keyboardShortcut("]")
            Button("Enclosing Folder") { BrowserAction.up.send() }
        }
    }
}

/// Undoes the changes made to the files shown in a window, with Edit > Undo and Redo. Everything is forgotten when the files are
/// no longer shown: when the vault is locked, or another one selected.
@MainActor
final class FileUndo {
    weak var window: NSWindow? {
        willSet { if newValue !== window { window?.undoManager?.removeAllActions(withTarget: self) } }
    }
    /// One at a time, in order.
    private var running: Task<Void, Never>?

    /// `name` is shown after "Undo". `make` makes a change, and tells the user what failed.
    func add(_ change: FileChange, _ name: String, make: @escaping @MainActor (FileChange) async -> Void) {
        guard !change.isEmpty, let manager = window?.undoManager else { return }
        manager.registerUndo(withTarget: self) { target in
            MainActor.assumeIsolated {
                // While undoing, this is what Redo does.
                target.add(change.reversed, name, make: make)
                target.running = Task { [previous = target.running] in
                    await previous?.value
                    await make(change.reversed)
                }
            }
        }
        manager.setActionName(name)
    }
}

/// What Get Info shows about a file or a folder.
struct ItemInfoView: View {
    let item: NodeInfo
    let entry: VaultEntry
    let vault: Vault
    /// Changes with the vault.
    let counter: UInt64
    @Environment(\.dismiss) private var dismiss
    /// As it is now.
    @State private var current: NodeInfo?
    @State private var folders: [NodeInfo]?
    @State private var size: UInt64?
    @State private var count: Int?
    @State private var problem: String?

    var body: some View {
        let n = current ?? item
        VStack(alignment: .leading, spacing: 0) {
            FileLabel(name: n.name, isFolder: n.isFolder).font(.headline).padding([.horizontal, .top], 20)
            Form {
                if let problem { Label(problem, systemImage: "exclamationmark.triangle.fill") }
                Section {
                    row("Kind", FileType.of(n.name, isFolder: n.isFolder).kind)
                    row("Size", size.map { n.isFolder || $0 < 1000 ? formatSize($0) : "\(formatSize($0)) (\(formatCount($0, "byte")))" } ?? "…")
                    if n.isFolder { row("Contains", count.map { formatCount($0, "item") } ?? "…") }
                    row("Where", folders.map { ([entry.name] + $0.map(\.name)).joined(separator: " › ") } ?? "…")
                }
                Section {
                    row("Created", date(n.created_ms))
                    row("Modified", date(n.modified_ms))
                    if !n.isFolder { row("Older versions", n.versions > 1 ? (n.versions - 1).formatted() : "None") }
                }
            }
            .formStyle(.grouped)
        }
        .frame(width: 420, height: 340)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
        }
        .task(id: counter) {
            do {
                let n = try await vault.stat(item.id)
                current = n
                folders = try await vault.folders(above: n)
                size = n.isFolder ? try await vault.totalSize(of: [n.id]) : n.size
                if n.isFolder { count = try await vault.list(n.id).count }
                problem = n.state == "active" ? nil : "This item is in the recycle bin."
            } catch {
                problem = error.localizedDescription
            }
        }
    }

    private func row(_ title: String, _ value: String) -> some View {
        LabeledContent(title) { Text(value).textSelection(.enabled) }
    }

    private func date(_ ms: UInt64) -> String {
        Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .long, time: .shortened)
    }
}
