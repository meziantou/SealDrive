import SealDriveKit
import SwiftUI

/// An import in progress. Its own object: it changes twice per second, and the rest of the window doesn't.
@MainActor
final class RunningImport: ObservableObject, Identifiable {
    let vaultID: String
    /// The folder that gets the files.
    let folder: String
    let progress = ImportProgress()
    @Published private(set) var state = ImportProgress.Snapshot()
    @Published private(set) var speed = TransferSpeed()
    @Published private(set) var isStopping = false
    @Published var showsQueue = false
    private var task: Task<ImportReport, Never>?

    init(vaultID: String, folder: String) {
        self.vaultID = vaultID
        self.folder = folder
    }

    func run(_ add: @escaping @Sendable (ImportProgress) async -> ImportReport) async -> ImportReport {
        let following = Task {
            while !Task.isCancelled {
                let new = progress.snapshot
                if new != state { state = new }
                speed.add(new.bytes)
                try? await Task.sleep(for: .milliseconds(500))
            }
        }
        defer { following.cancel() }
        let task = Task { [progress] in await add(progress) }
        self.task = task
        return await task.value
    }

    /// What is being saved stops at its next part.
    func stop() {
        isStopping = true
        task?.cancel()
    }
}

/// The imports in progress, below the files, whatever the vault that is shown.
struct ImportsView: View {
    let imports: [RunningImport]
    let vaultName: (String) -> String

    var body: some View {
        VStack(spacing: 0) {
            ForEach(imports) { i in
                Divider()
                ImportRow(running: i, vaultName: vaultName(i.vaultID))
            }
        }
        .background(.bar)
    }
}

private struct ImportRow: View {
    @ObservedObject var running: RunningImport
    let vaultName: String

    var body: some View {
        ImportStatus(
            title: "Adding \(running.state.totalFiles > 0 ? formatCount(running.state.totalFiles, "file") : "files") to “\(running.folder)”\(running.folder == vaultName ? "" : " in \(vaultName)")",
            state: running.state, speed: running.speed, isStopping: running.isStopping, showsQueue: $running.showsQueue, stop: running.stop
        )
    }
}

struct ImportStatus: View {
    let title: String
    let state: ImportProgress.Snapshot
    let speed: TransferSpeed
    let isStopping: Bool
    @Binding var showsQueue: Bool
    let stop: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title).lineLimit(1).truncationMode(.middle)
                Spacer()
                Button(showsQueue ? "Hide Queue" : "Show Queue") { showsQueue.toggle() }.buttonStyle(.link)
            }
            HStack {
                // The bar without a value is animated: the total is still being counted.
                ProgressView(value: state.fraction).progressViewStyle(.linear).labelsHidden().accessibilityLabel(title)
                Button(action: stop) { Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary) }
                    .buttonStyle(.plain)
                    .help("Stop adding these files. Those already added stay in the vault.")
                    .accessibilityLabel("Stop")
                    .disabled(isStopping)
            }
            Text(details).font(.callout).monospacedDigit().foregroundStyle(.secondary).lineLimit(1)
            if showsQueue { queue }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
    }

    private var details: String {
        if isStopping { return "Stopping…" }
        let done = "\(formatSize(state.bytes)) of \(formatSize(state.totalBytes))"
        let files = "\(state.files.formatted()) of \(formatCount(state.totalFiles, "file"))"
        let rate = speed.bytesPerSecond.map { "\(formatSize(UInt64($0)))/s" }
        // The time that is left is not known before the total is.
        let left = state.isCounting ? "Counting files…" : speed.timeLeft(for: state.bytesLeft)
        return [done, files, rate, left].compactMap { $0 }.joined(separator: " — ")
    }

    private var queue: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 5) {
                ForEach(Array(state.current.enumerated()), id: \.offset) { _, item in
                    row(item) {
                        if let f = state.currentFraction {
                            ProgressView(value: f).progressViewStyle(.linear).labelsHidden().frame(width: 90)
                            Text(f.formatted(.percent.precision(.fractionLength(0)))).monospacedDigit().foregroundStyle(.secondary).frame(width: 40, alignment: .trailing)
                        } else {
                            Text("Saving…").foregroundStyle(.secondary)
                        }
                    }
                }
                // After the IDs of the rows above: a lazy stack doesn't show a row whose ID is already used.
                ForEach(Array(zip(state.current.count..., state.waiting)), id: \.0) { _, item in
                    row(item) { Text("Waiting").foregroundStyle(.tertiary) }
                }
                if state.waitingCount > state.waiting.count {
                    Text("and \((state.waitingCount - state.waiting.count).formatted()) more").foregroundStyle(.secondary)
                }
            }
            .font(.callout)
            .padding(6)
        }
        .frame(height: 150)
        .background(.background, in: RoundedRectangle(cornerRadius: 6))
    }

    private func row(_ item: ImportProgress.Item, @ViewBuilder status: () -> some View) -> some View {
        HStack {
            Image(systemName: item.isFolder ? "folder" : "doc").foregroundStyle(.secondary).frame(width: 16).accessibilityHidden(true)
            Text(item.path).lineLimit(1).truncationMode(.middle).help(item.path)
            Spacer()
            status()
        }
    }
}
