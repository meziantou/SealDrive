import SealDriveKit
import SwiftUI

func formatSize(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
}

func formatCount(_ n: some BinaryInteger, _ one: String) -> String {
    "\(n.formatted()) \(one)\(n == 1 ? "" : "s")"
}

/// What the vault contains, and the space it takes.
struct VaultStatsView: View {
    let entry: VaultEntry
    let vault: Vault
    /// Changes with the vault, whose numbers are then read again.
    let counter: UInt64
    @Environment(\.dismiss) private var dismiss
    @State private var stats: VaultStats?
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Statistics of “\(entry.name)”").font(.headline).padding([.horizontal, .top], 20)
            Form {
                if let stats {
                    rows(stats)
                } else if let problem {
                    Label(problem, systemImage: "exclamationmark.triangle.fill")
                }
            }
            .formStyle(.grouped)
        }
        .frame(width: 480, height: 660)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
        }
        .task(id: counter) {
            do { stats = try await vault.stats() } catch { problem = error.localizedDescription }
        }
    }

    @ViewBuilder
    private func rows(_ s: VaultStats) -> some View {
        Section("Contents") {
            row("Files", s.files.formatted())
            row("Folders", s.folders.formatted())
            row("Total size", formatSize(s.logical_bytes))
        }
        Section {
            row("Recycle bin", count(s.trash_items, "item", s.trash_bytes))
            row("Older versions", count(s.history_versions, "version", s.history_bytes))
        } header: {
            Text("Kept for Recovery")
        } footer: {
            footer("Older versions include those of the items in the recycle bin. The vault settings say how long they are kept.")
        }
        Section {
            row("Encrypted files on disk", formatSize(s.stored_bytes))
            row("Saved by compression and deduplication", saved(s))
            row("Waiting to be deleted", s.condemned_bytes == 0 ? "None" : formatSize(s.condemned_bytes))
            row("Devices", s.devices.formatted())
        } header: {
            Text("Storage")
        } footer: {
            footer("The size on disk includes the recycle bin and older versions, but not the vault's index. Data that is no longer used is deleted after the delay chosen in the vault settings.")
        }
    }

    private func row(_ title: String, _ value: String) -> some View {
        LabeledContent(title) { Text(value).monospacedDigit().textSelection(.enabled) }
    }

    private func count(_ n: UInt64, _ one: String, _ bytes: UInt64) -> String {
        n == 0 ? "None" : "\(formatCount(n, one)), \(formatSize(bytes))"
    }

    private func saved(_ s: VaultStats) -> String {
        guard let saved = s.savedBytes else { return "None" }
        return "\(formatSize(saved)) (\((Double(saved) / Double(s.contentBytes)).formatted(.percent.precision(.fractionLength(0)))))"
    }
}
