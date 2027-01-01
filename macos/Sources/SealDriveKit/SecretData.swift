import CSealDrive
import Foundation

/// Bytes of a key, erased from memory when no longer used. `Data` and `String` can't do that: they leave copies.
public final class SecretData: @unchecked Sendable {
    // Never written after `init`: safe to read from several threads.
    private let bytes: UnsafeMutableRawBufferPointer

    /// Copies `source`, which stays the caller's to erase.
    public init(copying source: UnsafeRawBufferPointer) {
        bytes = .allocate(byteCount: source.count, alignment: 1)
        bytes.copyMemory(from: source)
    }

    public init(copying source: Data) {
        let bytes = UnsafeMutableRawBufferPointer.allocate(byteCount: source.count, alignment: 1)
        source.withUnsafeBytes { bytes.copyMemory(from: $0) }
        self.bytes = bytes
    }

    /// Copies `source`, then erases it: only for data that nothing else uses.
    init(moving source: CFData) {
        let count = CFDataGetLength(source)
        bytes = .allocate(byteCount: count, alignment: 1)
        guard count > 0, let from = CFDataGetBytePtr(source) else { return }
        bytes.copyMemory(from: UnsafeRawBufferPointer(start: from, count: count))
        memset_s(UnsafeMutableRawPointer(mutating: from), count, 0, count)
    }

    deinit {
        if let base = bytes.baseAddress { memset_s(base, bytes.count, 0, bytes.count) }
        bytes.deallocate()
    }

    public var count: Int { bytes.count }

    /// The bytes, valid during the call only. Copies made from them are not erased.
    public func withUnsafeBytes<T>(_ body: (UnsafeRawBufferPointer) throws -> T) rethrows -> T {
        try withExtendedLifetime(self) { try body(UnsafeRawBufferPointer(bytes)) }
    }
}

/// Reads a secret returned by the core (nil for null), then erases and frees it.
func takeSecret<T>(_ secret: OpaquePointer?, _ body: (UnsafeRawBufferPointer) -> T) -> T? {
    guard let secret else { return nil }
    defer { sd_secret_free(secret) }
    return body(UnsafeRawBufferPointer(start: sd_secret_data(secret), count: Int(sd_secret_length(secret))))
}
