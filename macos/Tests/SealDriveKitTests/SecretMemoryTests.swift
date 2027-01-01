import SealDriveKit
import Darwin
import Foundation
import Testing

/// Looks for secrets in all the writable memory of this process, freed blocks included.
///
/// The searched bytes and the buffer they are searched in are in one mapping, which is skipped: use a single scanner at
/// a time, or it finds what the other one copied.
private final class MemoryScanner {
    private static let chunk = 4 << 20
    private static let secretsSize = 64 << 10
    private let base: UnsafeMutableRawPointer
    private let size = MemoryScanner.chunk + MemoryScanner.secretsSize
    private var secrets: [(name: String, bytes: UnsafeMutableRawBufferPointer)] = []
    private var used = MemoryScanner.chunk

    init() {
        base = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0)
        precondition(base != MAP_FAILED)
    }

    deinit { munmap(base, size) }

    private func reserve(_ name: String, _ count: Int) -> UnsafeMutableRawBufferPointer {
        precondition(count > 0 && used + count <= size)
        let bytes = UnsafeMutableRawBufferPointer(start: base + used, count: count)
        used += count
        secrets.append((name, bytes))
        return bytes
    }

    func add(_ name: String, _ secret: UnsafeRawBufferPointer) {
        reserve(name, secret.count).copyMemory(from: secret)
    }

    func add(_ name: String, _ secret: String) {
        var secret = secret
        secret.withUTF8 { add(name, UnsafeRawBufferPointer($0)) }
    }

    /// Searches the hexadecimal digits of the secret.
    func addHex(_ name: String, _ secret: UnsafeRawBufferPointer) {
        let out = reserve(name, secret.count * 2)
        func digit(_ d: UInt8) -> UInt8 { d < 10 ? 48 + d : 87 + d }
        for (i, byte) in secret.enumerated() {
            out[i * 2] = digit(byte >> 4)
            out[i * 2 + 1] = digit(byte & 15)
        }
    }

    /// The number of copies of each secret that is found.
    func scan() -> [String: Int] {
        defer { memset_s(base, Self.chunk, 0, Self.chunk) }
        let own = mach_vm_address_t(UInt(bitPattern: base))
        let ownEnd = own + mach_vm_size_t(size)
        let overlap = mach_vm_size_t(secrets.map(\.bytes.count).max()! - 1)
        var found: [String: Int] = [:]
        var address: mach_vm_address_t = 0
        while true {
            var regionSize: mach_vm_size_t = 0
            var info = vm_region_basic_info_data_64_t()
            var infoCount = mach_msg_type_number_t(MemoryLayout<vm_region_basic_info_data_64_t>.size / MemoryLayout<integer_t>.size)
            var object: mach_port_t = 0
            let status = withUnsafeMutablePointer(to: &info) {
                $0.withMemoryRebound(to: integer_t.self, capacity: Int(infoCount)) {
                    mach_vm_region(mach_task_self_, &address, &regionSize, VM_REGION_BASIC_INFO_64, $0, &infoCount, &object)
                }
            }
            guard status == KERN_SUCCESS else { return found }
            let end = address + regionSize
            var start = address
            address = end
            guard info.protection & (VM_PROT_READ | VM_PROT_WRITE) == VM_PROT_READ | VM_PROT_WRITE else { continue }
            while start < end {
                // The kernel can merge neighbouring mappings into one region: skip the scanner's part only.
                if start >= own, start < ownEnd {
                    start = ownEnd
                    continue
                }
                let limit = start < own ? min(end, own) : end
                let stop = min(limit, start + mach_vm_size_t(Self.chunk))
                search(start, stop - start, &found)
                // Parts overlap, for a secret that spans two of them. It may then be counted twice.
                start = stop == limit ? stop : stop - overlap
            }
        }
    }

    /// Copies the memory with the kernel: another thread can unmap it at any time.
    private func search(_ start: mach_vm_address_t, _ count: mach_vm_size_t, _ found: inout [String: Int]) {
        var got: mach_vm_size_t = 0
        guard mach_vm_read_overwrite(mach_task_self_, start, count, mach_vm_address_t(UInt(bitPattern: base)), &got) == KERN_SUCCESS else { return }
        for (name, secret) in secrets {
            var from = base
            let end = base + Int(got)
            while from < end, let hit = memmem(from, end - from, secret.baseAddress!, secret.count) {
                found[name, default: 0] += 1
                from = hit + 1
            }
        }
    }
}

/// The sanitizers keep freed memory, to detect its use.
private let sanitized = ["__asan_init", "__tsan_init"].contains { (name: String) in dlsym(dlopen(nil, RTLD_NOW), name) != nil }

extension SealDriveKitTests {
    @Test(.enabled(if: !sanitized)) func noSecretStaysInMemoryAfterLocking() async throws {
        let root = tempDir()
        defer { try? FileManager.default.removeItem(at: root) }
        let scanner = MemoryScanner()
        try await useAVault(root, scanner)
        // The last tasks and autorelease pools end.
        try await Task.sleep(for: .milliseconds(300))
        #expect(scanner.scan() == [:])
    }

    /// Unlocks a vault in every way, then locks it.
    @inline(never)
    private func useAVault(_ root: URL, _ scanner: MemoryScanner) async throws {
        let password = "pw-" + UUID().uuidString
        let created = try await device(root, "Mac").create(name: "S", password: password, recoveryKey: true)
        let phrase = created.recoveryKey!
        let bundle = try await created.vault.exportKeyBundle()
        scanner.add("password", password)
        scanner.add("recovery phrase", phrase)
        bundle.withUnsafeBytes { bytes in
            // The key follows its CBOR header, "32 bytes".
            let header = bytes.indices.first { bytes[$0] == 0x58 && bytes[$0 + 1] == 0x20 }!
            let key = UnsafeRawBufferPointer(rebasing: bytes[header + 2..<header + 34])
            scanner.add("master key", key)
            scanner.addHex("master key (hex)", key)
        }
        // They are found while in use.
        let unlocked = scanner.scan()
        #expect(unlocked["password"] != nil && unlocked["recovery phrase"] != nil && unlocked["master key"] != nil)
        created.vault.lockVault()
        for credential in [Credential.password(password), .recoveryKey(phrase), .keyBundle(bundle)] {
            try await device(root, "Mac").unlock(credential).lockVault()
        }
    }
}
