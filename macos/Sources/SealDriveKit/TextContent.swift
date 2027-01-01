import Foundation

/// The content of any file as text, that can be edited then turned back into bytes. What isn't edited keeps its exact bytes.
public struct TextContent: Sendable, Equatable {
    public enum Format: Sendable, Equatable {
        case utf8, utf8WithBOM, utf16LittleEndian, utf16BigEndian
        /// Neither of the above: one character per byte, so that nothing is lost.
        case latin1

        public var name: String {
            switch self {
            case .utf8: "UTF-8"
            case .utf8WithBOM: "UTF-8 with BOM"
            case .utf16LittleEndian: "UTF-16 LE"
            case .utf16BigEndian: "UTF-16 BE"
            case .latin1: "Latin-1"
            }
        }

        fileprivate var mark: [UInt8] {
            switch self {
            case .utf8, .latin1: []
            case .utf8WithBOM: [0xEF, 0xBB, 0xBF]
            case .utf16LittleEndian: [0xFF, 0xFE]
            case .utf16BigEndian: [0xFE, 0xFF]
            }
        }

        fileprivate var encoding: String.Encoding {
            switch self {
            case .utf8, .utf8WithBOM: .utf8
            case .utf16LittleEndian: .utf16LittleEndian
            case .utf16BigEndian: .utf16BigEndian
            case .latin1: .isoLatin1
            }
        }

        /// nil if this format has no bytes for some of the characters.
        fileprivate func encode(_ text: String) -> Data? {
            text.data(using: encoding, allowLossyConversion: false).map { Data(mark) + $0 }
        }
    }

    public let text: String
    public let format: Format
    /// Not a text file (an image, an archive...): changing it as text most likely breaks it.
    public let isBinary: Bool
    /// Every line ends with CR LF, as on Windows.
    private let usesCRLF: Bool

    public init(_ data: Data) {
        var found: (String, Format)?
        for format in [Format.utf8WithBOM, .utf16LittleEndian, .utf16BigEndian, .utf8] where data.starts(with: format.mark) {
            // Some invalid contents are repaired silently: only take what gives the same bytes back.
            if let s = String(data: data.dropFirst(format.mark.count), encoding: format.encoding), format.encode(s) == data {
                found = (s, format)
                break
            }
        }
        let (text, format) = found ?? (String(data: data, encoding: .isoLatin1) ?? "", .latin1)
        self.text = text
        self.format = format
        // Tabs, line ends, form feeds and escapes (colors in logs) are common in texts; the other control characters aren't.
        isBinary = text.unicodeScalars.contains { $0.value < 32 && ![9, 10, 12, 13, 27].contains($0.value) }
        let all = text as NSString
        let bare = all.replacingOccurrences(of: "\r\n", with: "", options: .literal, range: NSRange(location: 0, length: all.length))
        usesCRLF = !isBinary && bare.utf16.count < all.length && !bare.utf16.contains(10) && !bare.utf16.contains(13)
    }

    /// The bytes of `edited`, in the same format as the original. nil if it has characters that this format can't store.
    public func encode(_ edited: String) -> Data? { encode(edited, as: format) }

    public func encode(_ edited: String, as format: Format) -> Data? {
        guard usesCRLF else { return format.encode(edited) }
        // The new lines typed are LF only.
        func replace(_ s: String, _ a: String, _ b: String) -> String { s.replacingOccurrences(of: a, with: b, options: .literal) }
        return format.encode(replace(replace(edited, "\r\n", "\n"), "\n", "\r\n"))
    }
}
