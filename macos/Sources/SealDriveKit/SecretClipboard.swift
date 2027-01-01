import AppKit

/// The clipboard, for what comes from a vault. It is not sent to the user's other devices, and clipboard managers are asked to
/// ignore it. It is cleared when the vault is locked, unless something else was copied since.
@MainActor public final class SecretClipboard {
    public static let shared = SecretClipboard(.general)

    /// See nspasteboard.org: known by most clipboard managers.
    static let marks = ["org.nspasteboard.ConcealedType", "org.nspasteboard.TransientType"].map(NSPasteboard.PasteboardType.init(rawValue:))

    private let pasteboard: NSPasteboard
    private var copied: (change: Int, vaultID: String?, items: CopiedItems?)?

    public init(_ pasteboard: NSPasteboard) { self.pasteboard = pasteboard }

    /// `vaultID` is nil for a secret that is not in a vault. `duration` is how long it stays, at most.
    public func copy(_ text: String, of vaultID: String?, for duration: Duration? = nil) {
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        pasteboard.setString(text, forType: .string)
        for mark in Self.marks { pasteboard.setString("", forType: mark) }
        let change = pasteboard.changeCount
        copied = (change, vaultID, nil)
        guard let duration else { return }
        Task { [weak self] in
            try? await Task.sleep(for: duration)
            if let self, copied?.change == change { clear() }
        }
    }

    /// Files and folders, to paste in their vault, or in Finder and other apps, which get decrypted copies. `decrypt` makes one, only
    /// when an app asks for it: its content is then the one that the item had when it was copied.
    public func copy(_ nodes: [NodeInfo], of vaultID: String, decrypt: @escaping @MainActor (NodeInfo) -> URL?) {
        put(nodes, of: vaultID, isCut: false, nodes.map { node in
            let item = NSPasteboardItem()
            item.setDataProvider(DecryptedCopy { decrypt(node) }, forTypes: [.fileURL])
            return item
        })
    }

    /// Files and folders, to move in their vault. Other apps get nothing: they can't move them.
    public func cut(_ nodes: [NodeInfo], of vaultID: String) { put(nodes, of: vaultID, isCut: true, [NSPasteboardItem()]) }

    private func put(_ nodes: [NodeInfo], of vaultID: String, isCut: Bool, _ content: [NSPasteboardItem]) {
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        for item in content { for mark in Self.marks { item.setString("", forType: mark) } }
        pasteboard.writeObjects(content)
        copied = (pasteboard.changeCount, vaultID, CopiedItems(id: pasteboard.changeCount, vaultID: vaultID, nodes: nodes, isCut: isCut))
    }

    /// The files and folders of a vault that were copied or cut, unless something else was copied since.
    public var items: CopiedItems? { copied?.change == pasteboard.changeCount ? copied?.items : nil }

    /// Whether `files` has some. Doesn't read them.
    public var hasFiles: Bool { items == nil && pasteboard.canReadObject(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) }

    /// The files and folders copied in another app. Not those of a vault: that would decrypt them.
    public var files: [URL] {
        guard items == nil else { return [] }
        return pasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] ?? []
    }

    /// Only what comes from this vault, or anything of this app if it is nil.
    public func clear(of vaultID: String? = nil) {
        guard let copied, vaultID == nil || copied.vaultID == vaultID else { return }
        self.copied = nil
        if pasteboard.changeCount == copied.change { pasteboard.clearContents() }
    }
}

/// Files and folders of a vault in the clipboard.
public struct CopiedItems: Sendable {
    /// Another one at each copy.
    public let id: Int
    public let vaultID: String
    /// As they were when they were copied.
    public let nodes: [NodeInfo]
    public let isCut: Bool
}

/// Gives the clipboard the file of an item of a vault, once an app asks for it.
private final class DecryptedCopy: NSObject, NSPasteboardItemDataProvider {
    private let decrypt: @MainActor () -> URL?

    init(_ decrypt: @escaping @MainActor () -> URL?) { self.decrypt = decrypt }

    // On the main thread, which wrote to the clipboard.
    func pasteboard(_ pasteboard: NSPasteboard?, item: NSPasteboardItem, provideDataForType type: NSPasteboard.PasteboardType) {
        let decrypt = decrypt
        if let url = MainActor.assumeIsolated({ decrypt()?.absoluteString }) { item.setString(url, forType: .fileURL) }
    }
}
