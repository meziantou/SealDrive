/// What an action changed in the tree of a vault: where each item was, and where it is now. Undoing it is making the reversed
/// change. Only kept in memory.
public struct FileChange: Sendable, Equatable {
    public enum Place: Sendable, Equatable {
        case folder(String, name: String)
        /// Also where an item was before it existed: undoing its creation moves it to the recycle bin.
        case recycleBin
    }

    struct Item: Sendable, Equatable {
        let id: String
        let name: String
        let from: Place
        let to: Place
    }

    /// In the order of the changes: an item can take the name of one that was deleted just before.
    var items: [Item] = []

    public init() {}
    public var isEmpty: Bool { items.isEmpty }
    public var reversed: FileChange {
        var r = FileChange()
        r.items = items.reversed().map { Item(id: $0.id, name: $0.name, from: $0.to, to: $0.from) }
        return r
    }
}

extension Vault {
    private func place(of node: NodeInfo) -> FileChange.Place { node.state == "active" ? .folder(node.parent, name: node.name) : .recycleBin }

    /// Runs `f`, and adds to `change` what it did to `nodes`, also when it fails halfway.
    public func recording<T>(_ nodes: [String], in change: inout FileChange, isolation: isolated (any Actor)? = #isolation, _ f: () async throws -> T) async throws -> T {
        var before: [NodeInfo] = []
        for id in nodes { before.append(try await stat(id)) }
        let result: Result<T, Error>
        do { result = .success(try await f()) } catch { result = .failure(error) }
        for old in before {
            guard let new = try? await stat(old.id), place(of: new) != place(of: old) else { continue }
            change.items.append(.init(id: old.id, name: old.name, from: place(of: old), to: place(of: new)))
        }
        return try result.get()
    }

    /// Adds to `change` the creation of `node`.
    public func recordCreation(of node: String, in change: inout FileChange) async {
        guard let n = try? await stat(node) else { return }
        change.items.append(.init(id: node, name: n.name, from: .recycleBin, to: place(of: n)))
    }

    /// Makes `change`, and returns why some items could not be changed. An item that is no longer where the change starts
    /// from stays as it is: it was changed since, maybe on another device.
    public func make(_ change: FileChange) async -> [String] {
        var problems: [String] = []
        for item in change.items {
            do {
                let now = place(of: try await stat(item.id))
                if now == item.to { continue }
                guard now == item.from else {
                    problems.append("“\(item.name)” was moved, renamed, deleted or restored since.")
                    continue
                }
                switch (item.from, item.to) {
                case (_, .recycleBin): try await trash([item.id])
                // Where it was deleted. If its name is taken, it gets another one.
                case (.recycleBin, _): try await restore(item.id)
                case (.folder, .folder(let parent, let name)): try await move(item.id, to: parent, name: name)
                }
            } catch {
                problems.append("“\(item.name)”: \(error.localizedDescription)")
            }
        }
        return problems
    }
}
