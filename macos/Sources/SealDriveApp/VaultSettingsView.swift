import SealDriveKit
import SwiftUI

/// The settings of a vault, which all its devices share. Saved together: a shorter retention deletes data for good, so a
/// value must not apply while it is being typed.
struct VaultSettingsView: View {
    static let windowID = "vault-settings"
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let entry: VaultEntry
    let vault: Vault
    /// The settings as last read. Nil until then.
    @State private var saved: VaultSettings?
    @State private var settings = VaultSettings()
    // As typed. Empty: no limit.
    @State private var trashDays = ""
    @State private var versionsCount = ""
    @State private var versionsDays = ""
    @State private var graceDays = ""
    @State private var saving = false
    @State private var problem: String?
    @State private var isShown = false
    /// The changes that would be lost with the copy on this Mac: the user is asked.
    @State private var changesToLose = UnsentChanges.none

    /// The settings with the numbers typed, or nil if one is not valid.
    private var edited: VaultSettings? {
        guard let trash = number(trashDays, in: VaultSettings.retentionDays),
              let count = number(versionsCount, in: VaultSettings.versionCounts),
              let days = number(versionsDays, in: VaultSettings.retentionDays),
              let grace = number(graceDays, in: VaultSettings.gracePeriods),
              !settings.name.trimmingCharacters(in: .whitespaces).isEmpty
        else { return nil }
        var s = settings
        (s.trashDays, s.versionsCount, s.versionsDays, s.graceDays) = (trash, count, days, grace)
        return s
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            footer("These settings are kept encrypted in the vault, and apply to all your devices, except the copy on this Mac.").padding([.horizontal, .top], 20)
            Form { fields }
                .formStyle(.grouped)
                .disabled(saved == nil || saving)
            Divider()
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction).disabled(saving)
                Button(saving ? "Saving…" : "Save", action: save).keyboardShortcut(.defaultAction).disabled(saving || saved == nil || edited == nil || model.changingOffline != nil)
            }
            .padding(12)
        }
        .frame(width: 520)
        .frame(minHeight: 360, idealHeight: 640, maxHeight: .infinity)
        .navigationTitle("\(entry.name) Settings")
        .onAppear { isShown = true }
        .onDisappear { isShown = false }
        .alert("The settings could not be saved or read", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
            Button("OK") { if saved == nil { dismiss() } }
        } message: { Text(problem ?? "") }
        .confirmationDialog("Delete the copy and lose your last changes?", isPresented: Binding(get: { changesToLose != .none }, set: { if !$0 { changesToLose = .none } })) {
            Button("Delete the Copy", role: .destructive) { setOffline(false, discardingChanges: true) }
        } message: {
            Text("\(changesToLose.warning ?? "") To keep them, connect to the vault's folder first.")
        }
        .task { await load() }
    }

    private var hasCopy: Bool { model.entries.first { $0.vaultID == entry.vaultID }?.offline != nil }

    private func setOffline(_ on: Bool, discardingChanges: Bool = false) {
        Task {
            do {
                if on {
                    try await model.keepOfflineCopy(of: entry.vaultID)
                } else {
                    let waiting = try await model.removeOfflineCopy(of: entry.vaultID, discardingChanges: discardingChanges)
                    if waiting != .none, isShown { changesToLose = waiting }
                }
            } catch {
                fail(error)
            }
        }
    }

    @ViewBuilder
    private var fields: some View {
        Section {
            TextField("Name", text: $settings.name)
        }
        Section {
            Toggle(isOn: Binding(get: { hasCopy }, set: { setOffline($0) })) {
                HStack {
                    Text("Keep a copy on this Mac")
                    if model.changingOffline == entry.vaultID { ProgressView().controlSize(.small) }
                }
            }
            // Without the copy, the vault would be used where it is stored.
            .disabled(model.changingOffline != nil || model.offline[entry.vaultID]?.link == .workingOffline)
        } header: {
            Text("Offline")
        } footer: {
            footer(model.offline[entry.vaultID]?.link == .workingOffline ? "You are working offline. To delete the copy, first choose Go Online below the list of files." : "Read and change your files without a connection. Your changes are sent when the connection is back and the vault is unlocked. The copy is encrypted, and takes as much space as the vault. It is not a backup: what you delete is deleted from it too. Applies at once.")
        }
        Section {
            Toggle("Compress files", isOn: $settings.compression)
            LabeledContent("Compression level") {
                HStack {
                    Slider(value: level, in: 1...19, step: 1) { Text("Compression level") } minimumValueLabel: { Text("Faster") } maximumValueLabel: { Text("Smaller") }
                        .labelsHidden()
                        .frame(width: 250)
                    Text("\(settings.compressionLevel)").monospacedDigit().frame(width: 22, alignment: .trailing)
                }
            }
            .disabled(!settings.compression)
            Toggle("Store identical data only once", isOn: $settings.deduplication)
            Toggle("Check files after writing them", isOn: $settings.verifyWrites)
        } header: {
            Text("Storage")
        } footer: {
            footer("Applies to files added from now on. The default level is 3; higher levels are slower to add files. The web app ignores the level. Checking reads the data back from the storage before a file is saved, which makes adding files slower.")
        }
        Section {
            field("Keep items in the recycle bin for", $trashDays, unit: "days", empty: "Forever", in: VaultSettings.retentionDays)
            field("Previous versions to keep", $versionsCount, unit: "per file", empty: "No limit", in: VaultSettings.versionCounts)
            field("Keep previous versions for", $versionsDays, unit: "days", empty: "Forever", in: VaultSettings.retentionDays)
        } header: {
            Text("Retention")
        } footer: {
            footer("Leave a field empty for no limit. Maintenance permanently deletes what is over a limit.")
        }
        Section {
            field("Delete unused data after", $graceDays, unit: "days", empty: "", in: VaultSettings.gracePeriods)
            Picker("Size of data files", selection: $settings.packSize) {
                ForEach(choices([8, 16, 32, 64, 128, 256].map { $0 << 20 }, saved?.packSize), id: \.self) { s in
                    Text(ByteCountFormatter.string(fromByteCount: Int64(s), countStyle: .binary)).tag(s)
                }
            }
            Picker("Rewrite data files when used at less than", selection: $settings.minLiveRatio) {
                ForEach(choices([0, 0.25, 0.5, 0.65, 0.8], saved?.minLiveRatio), id: \.self) { r in
                    Text(r == 0 ? "Never" : r.formatted(.percent.precision(.fractionLength(0...1)))).tag(r)
                }
            }
        } header: {
            Text("Advanced")
        } footer: {
            footer("A device that was offline for longer than the first delay must catch up before it can save. The minimum is 7 days.")
        }
    }

    private var level: Binding<Double> {
        Binding(get: { Double(settings.compressionLevel) }, set: { settings.compressionLevel = UInt64($0.rounded()) })
    }

    /// The usual choices, and the current value when another client set a different one.
    private func choices<T: Comparable>(_ usual: [T], _ current: T?) -> [T] {
        guard let current, !usual.contains(current) else { return usual }
        return (usual + [current]).sorted()
    }

    @ViewBuilder
    private func field(_ title: String, _ text: Binding<String>, unit: String, empty: String, in range: ClosedRange<UInt64>) -> some View {
        LabeledContent(title) {
            VStack(alignment: .trailing, spacing: 2) {
                HStack {
                    TextField(title, text: text, prompt: Text(empty))
                        .labelsHidden()
                        .multilineTextAlignment(.trailing)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 90)
                    Text(unit).foregroundStyle(.secondary).frame(width: 52, alignment: .leading)
                }
                if saved != nil, number(text.wrappedValue, in: range) == nil {
                    Text("Enter a whole number from \(max(range.lowerBound, 1).formatted()) to \(range.upperBound.formatted()).")
                        .font(.caption).foregroundStyle(.red)
                }
            }
        }
    }

    private func number(_ text: String, in range: ClosedRange<UInt64>) -> UInt64? {
        let text = text.trimmingCharacters(in: .whitespaces)
        guard let n = text.isEmpty ? 0 : UInt64(text), range.contains(n) else { return nil }
        return n
    }

    private func load() async {
        do {
            var s = try await vault.settings()
            // A vault without a saved name is listed under the name of its folder.
            if s.name.isEmpty { s.name = entry.name }
            let text = { (n: UInt64) in n == 0 ? "" : String(n) }
            (trashDays, versionsCount, versionsDays, graceDays) = (text(s.trashDays), text(s.versionsCount), text(s.versionsDays), text(s.graceDays))
            settings = s
            saved = s
        } catch {
            fail(error)
        }
    }

    private func save() {
        guard let saved, let edited else { return }
        saving = true
        Task {
            defer { saving = false }
            do {
                try await vault.save(edited, replacing: saved)
                if edited.name != saved.name { model.rename(entry.vaultID, to: edited.name) }
                if isShown { dismiss() }
            } catch {
                fail(error)
                // Some may be saved: the next attempt starts from what the vault has now.
                if let now = try? await vault.settings() { self.saved = now }
            }
        }
    }

    private func fail(_ error: Error) {
        // Not once the vault is locked, which closes this window.
        guard model.unlocked[entry.vaultID] === vault else { return }
        if isShown {
            problem = error.localizedDescription
        } else {
            model.error = "The settings of \(entry.name) could not be saved: \(error.localizedDescription)"
        }
    }
}
