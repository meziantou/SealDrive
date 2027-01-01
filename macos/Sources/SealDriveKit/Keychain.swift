import Foundation
import LocalAuthentication
import Security

/// Keeps a vault's key bundle in the Keychain (spec 12 §4.2). Items are device-only.
public enum KeychainUnlock {
    public enum Kind: String, Sendable {
        /// "Remember with Touch ID": behind biometry, invalidated when the enrolled fingerprints change.
        case touchID = "net.meziantou.sealdrive.keybundle"
        /// Shared with the Finder extension while the vault is shown in Finder; removed when it locks. After a crash, removed
        /// by the extension once it finds that the app has ended (`VaultRegistry.isAppRunning`), and at the app's start. No user-presence check: the extension reads it in the background. It holds the vault's
        /// master keys, readable by the app and the extension (same signing team) while the Mac is unlocked (spec 12 §4.2).
        case finderSession = "net.meziantou.sealdrive.session"
    }

    /// Whether this app can use the data protection Keychain: it needs an entitlement that an ad hoc signature can't have.
    public static let isAvailable: Bool = {
        // Deletes nothing, as there is no such item: only the status matters.
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "net.meziantou.sealdrive.availability",
            kSecAttrAccount as String: "none",
            kSecUseDataProtectionKeychain as String: true,
        ]
        return SecItemDelete(query as CFDictionary) != errSecMissingEntitlement
    }()

    /// The access group of this app alone. An item without a group goes to the first one of the app, which may be shared with
    /// the Finder extension. Nil without a developer identity.
    private static let ownGroup: String? = SecTaskCreateFromSelf(nil).flatMap {
        SecTaskCopyValueForEntitlement($0, "com.apple.application-identifier" as CFString, nil) as? String
    }

    private static func query(_ vaultID: String, _ kind: Kind, _ accessGroup: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: kind.rawValue,
            kSecAttrAccount as String: vaultID,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let group = accessGroup ?? (kind == .touchID ? ownGroup : nil) { query[kSecAttrAccessGroup as String] = group }
        return query
    }

    /// Replaces the previous one, if any.
    public static func store(_ bundle: SecretData, vaultID: String, kind: Kind = .touchID, accessGroup: String? = nil) throws {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kind == .touchID ? .biometryCurrentSet : [], &error) else {
            throw error!.takeRetainedValue() as Error
        }
        let item = query(vaultID, kind, accessGroup)
        let status = bundle.withUnsafeBytes { bytes -> OSStatus in
            // Only during the call: no copy that isn't erased, except the Keychain's own.
            let value: [String: Any] = [
                kSecAttrAccessControl as String: access,
                kSecValueData as String: CFDataCreateWithBytesNoCopy(nil, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, kCFAllocatorNull) as Any,
            ]
            // Never in iCloud Keychain: the bundle holds the vault's master keys.
            let new = item.merging(value) { $1 }.merging([kSecAttrSynchronizable as String: false]) { $1 } as CFDictionary
            let added = SecItemAdd(new, nil)
            guard added == errSecDuplicateItem else { return added }
            // In place: if it fails, the previous one is still there. Without asking for Touch ID, which is not needed to replace it.
            let context = LAContext()
            context.interactionNotAllowed = true
            let updated = SecItemUpdate(item.merging([kSecUseAuthenticationContext as String: context]) { $1 } as CFDictionary, value as CFDictionary)
            if updated == errSecSuccess { return updated }
            SecItemDelete(item as CFDictionary)
            return SecItemAdd(new, nil)
        }
        guard status == errSecSuccess else { throw SealDriveError(code: "Keychain", message: "Keychain error \(status)") }
    }

    /// Returns the key bundle (asks for Touch ID for `.touchID` items).
    public static func load(vaultID: String, reason: String, kind: Kind = .touchID, accessGroup: String? = nil) throws -> SecretData {
        let context = LAContext()
        context.localizedReason = reason
        let search = query(vaultID, kind, accessGroup).merging([kSecReturnData as String: true, kSecUseAuthenticationContext as String: context]) { $1 }
        var out: CFTypeRef?
        let status = SecItemCopyMatching(search as CFDictionary, &out)
        guard status == errSecSuccess, let out, CFGetTypeID(out) == CFDataGetTypeID() else { throw SealDriveError(code: "Keychain", message: "Keychain error \(status)") }
        return SecretData(moving: out as! CFData)
    }

    public static func remove(vaultID: String, kind: Kind = .touchID, accessGroup: String? = nil) throws {
        let status = SecItemDelete(query(vaultID, kind, accessGroup) as CFDictionary)
        // Missing entitlement: an app that isn't signed with a developer identity can't store such items either.
        guard [errSecSuccess, errSecItemNotFound, errSecMissingEntitlement].contains(status) else { throw SealDriveError(code: "Keychain", message: "Keychain error \(status)") }
    }
}
