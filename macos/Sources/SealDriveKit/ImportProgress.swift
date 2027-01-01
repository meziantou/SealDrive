import Foundation

/// How far an import is. The import writes it, and the app reads it from time to time.
public final class ImportProgress: @unchecked Sendable {
    public struct Item: Sendable, Equatable {
        /// Under what was imported: "Photos/2026/a.jpg".
        public let path: String
        public let isFolder: Bool
    }

    public struct Snapshot: Sendable, Equatable {
        /// What is in the vault.
        public internal(set) var files = 0
        public internal(set) var bytes: UInt64 = 0
        /// What there is to add. It still grows while `isCounting`.
        public internal(set) var totalFiles = 0
        public internal(set) var totalBytes: UInt64 = 0
        public internal(set) var isCounting = true
        /// What is being saved: a file, or several small ones together.
        public internal(set) var current: [Item] = []
        /// How much of it is done, from 0 to 1. Nil for small files: they are saved at once.
        public internal(set) var currentFraction: Double?
        /// What comes next, in order. Only its start: see `waitingCount`.
        public internal(set) var waiting: [Item] = []
        /// A folder whose turn has not come counts for one.
        public internal(set) var waitingCount = 0

        public init() {}

        public var bytesLeft: UInt64 { totalBytes - min(bytes, totalBytes) }
        /// From 0 to 1. Nil as long as the total is not known.
        public var fraction: Double? {
            if isCounting { return nil }
            if totalBytes > 0 { return min(Double(bytes) / Double(totalBytes), 1) }
            return totalFiles > 0 ? min(Double(files) / Double(totalFiles), 1) : nil
        }
    }

    /// The start of the queue that a snapshot has.
    static let shownItems = 100

    private let lock = NSLock()
    private var state = Snapshot()
    private var transfer: Progress?
    private var isOver = false

    public init() {}

    public var snapshot: Snapshot {
        lock.withLock {
            var s = state
            if let transfer, transfer.totalUnitCount > 0 {
                let done = min(max(transfer.completedUnitCount, 0), transfer.totalUnitCount)
                s.bytes += UInt64(done)
                s.currentFraction = Double(done) / Double(transfer.totalUnitCount)
            }
            // A file can change, or come, after it was counted.
            s.totalFiles = max(s.totalFiles, s.files)
            s.totalBytes = max(s.totalBytes, s.bytes)
            return s
        }
    }

    /// Before each save. The next one of `pending` is the last.
    func begin(_ items: [LeftOutItem], transfer: Progress? = nil, pending: [LeftOutItem]) {
        let shown = { (i: LeftOutItem) in Item(path: i.path, isFolder: i.source.hasDirectoryPath) }
        let current = items.prefix(Self.shownItems).map(shown), waiting = pending.suffix(Self.shownItems).reversed().map(shown)
        lock.withLock {
            state.current = current
            state.waiting = waiting
            state.waitingCount = pending.count
            self.transfer = transfer
        }
    }

    /// A file is in the vault.
    func saved(_ size: UInt64) {
        lock.withLock {
            transfer = nil
            state.files += 1
            state.bytes += size
        }
    }

    /// A file won't be added by this import: it is no longer to be waited for.
    func leftOut(_ size: UInt64) {
        lock.withLock {
            transfer = nil
            leftOutFiles += 1
            leftOutBytes += size
            updateTotal()
        }
    }

    func end() { lock.withLock { isOver = true } }

    // MARK: Total

    private var countedFiles = 0, countedBytes: UInt64 = 0
    private var leftOutFiles = 0, leftOutBytes: UInt64 = 0

    private func updateTotal() {
        state.totalFiles = max(countedFiles - leftOutFiles, 0)
        state.totalBytes = countedBytes - min(leftOutBytes, countedBytes)
    }

    /// Returns false once the import is over: there is nothing to count any more.
    private func add(files: Int, bytes: UInt64) -> Bool {
        lock.withLock {
            countedFiles += files
            countedBytes += bytes
            updateTotal()
            return !isOver
        }
    }

    /// Counts the files of `items` on another thread: the import doesn't wait for it, as a large folder takes long to read.
    func count(_ items: [LeftOutItem]) {
        // What an item in the vault contains has its own item.
        let sources = items.filter { $0.added == nil }.map(\.source)
        DispatchQueue.global(qos: .utility).async { [self] in
            for s in sources where !count(s) { break }
            lock.withLock { state.isCounting = false }
        }
    }

    private func count(_ source: URL) -> Bool {
        guard let a = try? attributes(of: source) else { return true }
        if a.isFile { return add(files: 1, bytes: a.size) }
        // Links are not followed.
        guard a.isFolder else { return true }
        let keys: Set<URLResourceKey> = [.isRegularFileKey, .fileSizeKey]
        let entries = FileManager.default.enumerator(at: source, includingPropertiesForKeys: Array(keys)) { _, _ in true }
        var files = 0, bytes: UInt64 = 0
        while true {
            // The enumerator and its URLs would otherwise stay in memory until the end.
            let hasMore = autoreleasepool {
                guard let url = entries?.nextObject() as? URL else { return false }
                if let v = try? url.resourceValues(forKeys: keys), v.isRegularFile == true, url.lastPathComponent != ".DS_Store" {
                    files += 1
                    bytes += UInt64(max(v.fileSize ?? 0, 0))
                }
                return true
            }
            if !hasMore || files >= 200 {
                guard add(files: files, bytes: bytes) else { return false }
                (files, bytes) = (0, 0)
            }
            if !hasMore { return true }
        }
    }
}

/// The speed of a transfer over its last seconds. The storage gets large parts one by one: over less, it would jump.
public struct TransferSpeed: Sendable {
    public typealias Instant = ContinuousClock.Instant
    static let window = Duration.seconds(15), shortest = Duration.seconds(2)

    private var samples: [(time: Instant, bytes: UInt64)] = []

    public init() {}

    /// `bytes` is the total transferred so far.
    public mutating func add(_ bytes: UInt64, at now: Instant = .now) {
        samples.append((now, bytes))
        // The last one before the window is its start.
        while samples.count > 2, samples[1].time.duration(to: now) >= Self.window { samples.removeFirst() }
    }

    /// Nil when it is not known yet, or nothing was transferred lately.
    public var bytesPerSecond: Double? {
        guard let first = samples.first, let last = samples.last, last.bytes > first.bytes else { return nil }
        let time = first.time.duration(to: last.time)
        return time >= Self.shortest ? Double(last.bytes - first.bytes) / (time / .seconds(1)) : nil
    }

    /// "About 2 minutes left", for `bytes` more.
    public func timeLeft(for bytes: UInt64) -> String? {
        guard let speed = bytesPerSecond else { return nil }
        let seconds = Double(bytes) / speed
        let about = { (n: Double, unit: String) in "About \(Int(n).formatted()) \(unit)\(n == 1 ? "" : "s") left" }
        switch seconds {
        case ..<5: return "A few seconds left"
        // 5, 10, 15...: it would otherwise change all the time.
        case ..<55: return about((seconds / 5).rounded(.up) * 5, "second")
        case ..<(59.5 * 60): return about(max((seconds / 60).rounded(), 1), "minute")
        case ..<(47.5 * 3600): return about(max((seconds / 3600).rounded(), 1), "hour")
        default: return about((seconds / 86400).rounded(), "day")
        }
    }
}
