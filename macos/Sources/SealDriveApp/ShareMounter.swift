import Foundation
import NetFS

/// Connects to the network share of a vault again: macOS doesn't do it by itself when the network is back.
enum ShareMounter {
    /// Nil if `folder` isn't on a network share, or can't be reached.
    static func remountURL(of folder: URL) -> URL? {
        try? folder.resourceValues(forKeys: [.volumeURLForRemountingKey]).volumeURLForRemounting
    }

    /// Without `askingUser`, only works with a password saved in the Keychain. Returns the error, 0 for none.
    @discardableResult
    static func mount(_ share: URL, askingUser: Bool) async -> Int32 {
        await withCheckedContinuation { done in
            // Can last until the network gives up.
            DispatchQueue.global(qos: .utility).async {
                let options = NSMutableDictionary()
                options[kNAUIOptionKey] = askingUser ? kNAUIOptionAllowUI : kNAUIOptionNoUI
                let result = NetFSMountURLSync(share as CFURL, nil, nil, nil, options as CFMutableDictionary, nil, nil)
                // Someone else connected it meanwhile.
                done.resume(returning: result == EEXIST ? 0 : result)
            }
        }
    }
}
