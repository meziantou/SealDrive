import SealDriveKit
import SwiftUI

/// The two fields of a new password, and how hard it is to guess.
struct NewPasswordFields: View {
    @Binding var password: String
    @Binding var confirm: String
    let explanation: String

    static func isValid(_ password: String, _ confirm: String) -> Bool { password == confirm && PasswordStrength(of: password).ok }

    var body: some View {
        let strength = PasswordStrength(of: password)
        Section {
            SecureField("Password", text: $password)
                .textContentType(.newPassword)
            if !password.isEmpty {
                LabeledContent("Strength") {
                    Gauge(value: Double(strength.score), in: 0...4) {} currentValueLabel: { Text(Self.names[strength.score]) }
                        .gaugeStyle(.accessoryLinearCapacity)
                        .tint([.red, .orange, .yellow, .green, .green][strength.score])
                        .frame(width: 160)
                }
            }
            SecureField("Confirm password", text: $confirm)
                .textContentType(.newPassword)
        } footer: {
            footer(password.isEmpty ? explanation : strength.hint ?? (!confirm.isEmpty && password != confirm ? "The passwords don't match." : explanation))
        }
    }

    private static let names = ["Too weak", "Weak", "Fair", "Good", "Strong"]
}

/// Asks for some words of the recovery key, which is no longer shown.
struct RecoveryKeyCheckFields: View {
    let check: RecoveryKeyCheck
    @Binding var typed: [String]
    /// The words typed last were not the right ones.
    let isWrong: Bool

    var body: some View {
        Section {
            ForEach(Array(check.positions.enumerated()), id: \.offset) { i, position in
                TextField("Word \(position)", text: Binding(get: { typed.indices.contains(i) ? typed[i] : "" }, set: { if typed.indices.contains(i) { typed[i] = $0 } }))
                    .autocorrectionDisabled()
            }
        } header: {
            Text("Check Your Recovery Key")
        } footer: {
            footer(isWrong ? "These are not the right words. Look at what you wrote down, or show the words again." : "Type these words from what you wrote down. A mistake would only show on the day you need them.")
        }
    }
}

/// What opens a vault: its password, or the 24 words of its recovery key.
struct UnlockSecretField: View {
    @Binding var secret: String
    @Binding var usesRecoveryKey: Bool
    /// Also submits a password that a password manager fills, without waiting for Return.
    var submitsWhenFilled = false
    let submit: () -> Void
    @State private var isShown = false
    @State private var wasFilled = false
    @State private var timesKey = 0
    @FocusState private var isFocused: Bool
    @Environment(\.isEnabled) private var isEnabled

    static func credential(_ secret: String, usesRecoveryKey: Bool) -> Credential { usesRecoveryKey ? .recoveryKey(secret) : .password(secret) }

    /// macOS doesn't say that it filled a field: several characters that arrive at once in an empty one were not typed. They may
    /// have been pasted. Seen here rather than in `onChange`, which can merge several keys typed quickly into one change.
    private var observedSecret: Binding<String> {
        Binding(get: { secret }, set: { new in
            guard new != secret else { return }
            wasFilled = submitsWhenFilled && !usesRecoveryKey && secret.isEmpty && new.count > 1
            secret = new
        })
    }

    var body: some View {
        Group {
            if usesRecoveryKey, isShown {
                TextField("Recovery key", text: $secret, prompt: Text("The 24 words, separated by spaces"), axis: .vertical)
                    .lineLimit(3...5)
                    .autocorrectionDisabled()
                    .focused($isFocused)
                    .onSubmit(submit)
            } else {
                SecureField(usesRecoveryKey ? "Recovery key" : "Password", text: observedSecret, prompt: usesRecoveryKey ? Text("The 24 words, separated by spaces") : nil)
                    // For the password managers. The recovery key is not a password that they should offer to fill.
                    .textContentType(usesRecoveryKey ? nil : .password)
                    .focused($isFocused)
                    .onSubmit(submit)
                    .task(id: wasFilled) {
                        // Any other change meanwhile cancels this: the password was not complete.
                        guard wasFilled, (try? await Task.sleep(for: .milliseconds(100))) != nil else { return }
                        wasFilled = false
                        submit()
                    }
                    // A disabled field loses the focus: give it back after a wrong password.
                    .onChange(of: isEnabled) { if isEnabled { isFocused = true } }
                    // Here and not on the group, which would do it once for each of its views.
                    .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in timesKey += 1 }
                    .task(id: timesKey) { if !usesRecoveryKey { await PasswordSuggestions.show() } }
            }
            if usesRecoveryKey {
                Toggle("Show the words", isOn: $isShown).onChange(of: isShown) { isFocused = true }
            }
            Button(usesRecoveryKey ? "Use the password" : "Use the recovery key") {
                secret = ""
                usesRecoveryKey.toggle()
                isShown = false
                isFocused = true
            }
            .buttonStyle(.link)
        }
        // Not in `onAppear`: the click that selects the vault then gives the focus to the sidebar.
        .task { isFocused = true }
    }
}

/// The passwords that macOS suggests under a password field when it gets the focus. They are missing in two cases, until the
/// field loses the focus and gets it again: for the first field of the app's life, as AutoFill is still starting, and when the
/// user comes back to the app, which closed them.
@MainActor
enum PasswordSuggestions {
    private static var hasStarted = false

    /// Gives the focus again to the empty password field that has it, if nothing is suggested under it.
    static func show() async {
        // AutoFill may need more time to start. Later, one attempt is enough.
        for _ in 0..<(hasStarted ? 1 : 3) {
            // Too early, the focus is ignored as the first one was (50 ms is, 300 ms isn't).
            guard (try? await Task.sleep(for: .milliseconds(300))) != nil else { return }
            if areShown { break }
            guard let window = NSApp.keyWindow, let editor = window.firstResponder as? NSTextView,
                  let field = editor.delegate as? NSSecureTextField, editor.string.isEmpty else { return }
            window.makeFirstResponder(nil)
            window.makeFirstResponder(field)
        }
        // Without a password manager, nothing is ever suggested: don't insist each time.
        hasStarted = true
    }

    /// The suggestions are a window of the app, at the level of the menus.
    private static var areShown: Bool { NSApp.windows.contains { $0.isVisible && $0.level == .popUpMenu } }
}
