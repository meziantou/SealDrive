import AppKit
import SealDriveKit
import SwiftUI

/// The versions of a file that the vault keeps, to look at them, and to get one back.
struct VersionsView: View {
    @EnvironmentObject var model: AppModel
    let file: FileRef
    let vault: Vault
    /// Nil until it is read.
    @State private var item: NodeInfo?
    @State private var isGone = false
    @State private var counter: UInt64?
    @State private var versions: [VersionInfo] = []
    @State private var selection: String?
    @State private var deleting: VersionInfo?
    @State private var busy = false

    private var selected: VersionInfo? { versions.first { $0.id == selection } }
    private var hasConflict: Bool { versions.contains(where: \.conflict) }

    var body: some View {
        Group {
            if isGone {
                ContentUnavailableView("File Not Found", systemImage: "doc", description: Text("This file was permanently deleted."))
            } else if let item {
                content(item)
            } else {
                Color.clear
            }
        }
        .frame(minWidth: 560, maxWidth: .infinity, minHeight: 300, maxHeight: .infinity)
        .navigationTitle(item.map { "\($0.name) – History" } ?? "History")
        .errorAlert(model, in: file.host, enabled: model.textDocuments[file.host] == nil)
        .quickLookPreview(model.preview(in: file.host))
        .onDisappear { if model.previewHost == file.host { model.closePreview() } }
        .task(id: model.changes) { await load() }
        .task {
            // The main window can be closed, or show another vault: also look for other devices' changes here.
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                _ = try? await vault.sync()
                if let c = try? await vault.changeCounter(), c != counter { await load() }
            }
        }
    }

    private func content(_ item: NodeInfo) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                FileLabel(name: item.name, isFolder: false).font(.headline)
                if item.state == "trashed" { Text("In the recycle bin").foregroundStyle(.secondary) }
                Spacer()
                if busy || model.isOpening(in: file.host) { ProgressView().controlSize(.small) }
                Text(formatCount(versions.count, "version")).foregroundStyle(.secondary)
            }
            .padding(12)
            if hasConflict {
                Label("This file was changed on two devices at the same time. Keep one version; the others stay in this list.", systemImage: "exclamationmark.triangle.fill")
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.yellow.opacity(0.25))
                    .layoutPriority(1)
            }
            Divider()
            Table(versions, selection: $selection) {
                TableColumn("Date Saved") { v in
                    HStack {
                        Text(Self.date(v))
                        if v.current { Text("Current").foregroundStyle(.secondary) }
                        if v.conflict { Text("Conflict").foregroundStyle(.orange) }
                    }
                }
                .width(min: 200, ideal: 290)
                TableColumn("Size") { v in
                    Text(formatSize(v.size)).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .trailing)
                }
                .width(min: 60, ideal: 80)
                TableColumn("Device") { v in Text(v.device_name).foregroundStyle(.secondary) }
                    .width(min: 80, ideal: 180)
            }
            .contextMenu(forSelectionType: String.self) { ids in
                if let v = versions.first(where: { ids.contains($0.id) }) { actions(v, of: item) }
            } primaryAction: { ids in
                if let v = versions.first(where: { ids.contains($0.id) }) { quickLook(v) }
            }
            .tableStyle(.inset(alternatesRowBackgrounds: true))
            .onKeyPress(.space) {
                if let selected { quickLook(selected) }
                return .handled
            }
            .onChange(of: selection) { if model.preview(in: file.host).wrappedValue != nil, let selected { quickLook(selected) } }
            Divider()
            HStack {
                if let selected { actions(selected, of: item) }
                Spacer()
            }
            .padding(12)
        }
        .sheet(item: model.textDocument(in: file.host)) { TextFileView(document: $0, host: file.host) }
        .confirmationDialog("Delete this version?", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), presenting: deleting) { v in
            Button("Delete", role: .destructive) { act { try await vault.deleteVersion(v.id, of: item.id) } }
        } message: { v in
            Text("The version saved on \(Self.date(v)) is deleted permanently, on all your devices. This cannot be undone.")
        }
    }

    /// The buttons below the list, and the menu of a version.
    @ViewBuilder
    private func actions(_ v: VersionInfo, of item: NodeInfo) -> some View {
        Group {
            Button("Quick Look") { quickLook(v) }
            Button("Open as Text") { Task { await model.openAsText(item.at(v), vaultID: file.vaultID, readOnly: !v.current, in: file.host) } }
            Button("Export…") { export(v, of: item) }
            if hasConflict {
                if v.current || v.conflict {
                    Button("Keep This One") { act { try await vault.resolveConflict(item.id, keep: v.id) } }
                }
            } else if !v.current {
                Button("Restore") { act { try await vault.restoreVersion(v.id, of: item.id) } }
                    .help("Make this version the current one. The current one stays in this list.")
            }
            if !v.current { Button("Delete…", role: .destructive) { deleting = v } }
        }
        .disabled(busy)
    }

    /// With the seconds: several versions can be saved in the same minute.
    private static func date(_ v: VersionInfo) -> String {
        Date(timeIntervalSince1970: Double(v.created_ms) / 1000).formatted(date: .abbreviated, time: .standard)
    }

    private func quickLook(_ v: VersionInfo) {
        guard let item else { return }
        Task { await model.showPreview(of: item.at(v), vaultID: file.vaultID, in: file.host) }
    }

    private func export(_ v: VersionInfo, of item: NodeInfo) {
        let p = NSSavePanel()
        p.nameFieldStringValue = item.name
        guard p.runModal() == .OK, let url = p.url else { return }
        act { try await vault.exportFile(item.id, version: v.id, to: url) }
    }

    private func act(_ f: @escaping () async throws -> Void) {
        busy = true
        Task {
            do { try await model.whileWorking(in: file.vaultID, f) } catch { model.fail(error.localizedDescription, in: file.host) }
            busy = false
            model.noteChange()
        }
    }

    private func load() async {
        do {
            // Read first: a change made meanwhile is then seen by the next check.
            counter = try await vault.changeCounter()
            // It can have been renamed.
            let item = try await vault.stat(file.id)
            self.item = item
            isGone = item.state == "purged"
            if isGone { return }
            versions = try await vault.versions(file.id)
            if selected == nil { selection = versions.first?.id }
        } catch let e as SealDriveError where e.code == "NotFound" {
            isGone = true
        } catch {
            // Not once the vault is locked, which closes this window.
            if model.unlocked[file.vaultID] === vault { model.fail(error.localizedDescription, in: file.host) }
        }
    }
}
