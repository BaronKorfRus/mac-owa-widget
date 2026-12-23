import Combine
import CryptoKit
import Darwin
import Foundation
import UniformTypeIdentifiers

/// The panel approves a regular file at a specific path and revision. No open or read
/// until the user chooses Send or Open as Draft. Never return local metadata to the caller.
struct MCPMailFile: Sendable, Equatable {
    let path: String
    let size: Int
    private let revision: String
    fileprivate var payload: Data?
    var name: String { (path as NSString).lastPathComponent }
    var identity: String { "\(path.utf8.count):\(path):\(revision)" }

    private static let unavailable = MCPToolError("Check the local attachment paths. Only regular, visible files are supported. Nothing was sent.")

    static func proposals(_ value: JSONValue?) throws -> [Self] {
        guard let value else { return [] }
        guard let paths = value.arrayValue, paths.count <= 5 else {
            throw MCPToolError("attachment_paths must be an array of at most five local paths")
        }
        var seen = Set<String>()
        var remaining = MailInlineImage.maxTotalBytes
        return try paths.map { item in
            guard let raw = item.stringValue, raw.hasPrefix("/"), raw.utf8.count < 1024,
                  !raw.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
                  !MCPMeetingTextPolicy.containsHiddenCharacters(raw),
                  !MCPMeetingTextPolicy.containsBidiControls(raw),
                  !raw.split(separator: "/").contains(where: { $0.hasPrefix(".") }),
                  raw == raw.trimmingCharacters(in: .whitespacesAndNewlines)
            else { throw unavailable }
            var info = stat()
            guard lstat(raw, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
                  info.st_size > 0, info.st_size <= remaining,
                  info.st_flags & UInt32(UF_HIDDEN) == 0 else { throw unavailable }
            // Foundation shortens /private/var to /var. Keep the actual physical path
            // for O_NOFOLLOW_ANY, including files in the system temporary directory.
            guard let pointer = realpath(raw, nil) else { throw unavailable }
            defer { free(pointer) }
            let physical = String(cString: pointer)
            let url = URL(fileURLWithPath: physical)
            guard url.lastPathComponent == (raw as NSString).lastPathComponent,
                  !url.pathComponents.contains(where: { $0.hasPrefix(".") }),
                  seen.insert(url.lastPathComponent.lowercased()).inserted,
                  (try? url.resourceValues(forKeys: [.volumeIsLocalKey]).volumeIsLocal) == true
            else { throw unavailable }
            remaining -= Int(info.st_size)
            return Self(path: physical, size: Int(info.st_size), revision: fingerprint(info))
        }
    }

    private static func fingerprint(_ info: stat) -> String {
        "\(info.st_dev):\(info.st_ino):\(info.st_size):\(info.st_ctimespec.tv_sec):\(info.st_ctimespec.tv_nsec):\(info.st_mtimespec.tv_sec):\(info.st_mtimespec.tv_nsec)"
    }

    static func uploads(_ value: JSONValue) throws -> [Self] {
        guard let items = value.arrayValue, items.count <= 5 else { throw unavailable }
        var seen = Set<String>()
        var remaining = MailInlineImage.maxTotalBytes
        return try items.map { item in
            guard let name = item["name"]?.stringValue, !name.isEmpty, name.utf8.count <= 255,
                  name == name.trimmingCharacters(in: .whitespacesAndNewlines),
                  !name.hasPrefix("."), !name.contains("/"), !name.contains("\\"), !name.contains(":"),
                  !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
                  !MCPMeetingTextPolicy.containsHiddenCharacters(name),
                  !MCPMeetingTextPolicy.containsBidiControls(name), seen.insert(name.lowercased()).inserted,
                  let encoded = item["base64"]?.stringValue, encoded.utf8.count <= 4 * ((remaining + 2) / 3),
                  let data = Data(base64Encoded: encoded), !data.isEmpty, data.count <= remaining
            else { throw MCPToolError("Invalid upload. Use unique plain filenames and base64, up to 6 MiB total.") }
            remaining -= data.count
            return Self(path: "LAN/" + name, size: data.count, revision: Data(SHA256.hash(data: data)).base64EncodedString(), payload: data)
        }
    }

    func read() throws -> MailOutgoingFile {
        if let payload { return MailOutgoingFile(name: name, contentType: "application/octet-stream", data: payload) }
        let fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW_ANY)
        guard fd >= 0 else { throw Self.unavailable }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, Self.fingerprint(info) == revision,
              let data = try? file.read(upToCount: size + 1), data.count == size,
              fstat(fd, &info) == 0, Self.fingerprint(info) == revision else { throw Self.unavailable }
        let type = UTType(filenameExtension: (name as NSString).pathExtension)?.preferredMIMEType
        return MailOutgoingFile(name: name, contentType: type ?? "application/octet-stream", data: data)
    }
}

/// Per-confirmation state. Changing the list must never refresh an earlier file's revision.
@MainActor
final class MCPMailFileSelection: ObservableObject, Equatable {
    nonisolated static func == (lhs: MCPMailFileSelection, rhs: MCPMailFileSelection) -> Bool { lhs === rhs }
    @Published private(set) var files: [MCPMailFile]
    @Published private(set) var failed = false
    private let reserved: Set<String>

    init(_ files: [MCPMailFile], forwarded: [String]) {
        self.files = files
        reserved = Set(forwarded.map { $0.lowercased() })
    }

    func add(_ urls: [URL]) {
        do {
            guard urls.allSatisfy(\.isFileURL) else { throw MCPToolError("Expected local files") }
            let previous = files.filter { $0.payload == nil }
            let verified = try MCPMailFile.proposals(.array(previous.map { .string($0.path) }))
            guard previous == verified else { throw MCPToolError("File changed") }
            let paths = urls.map(\.path)
            let next = files + (try MCPMailFile.proposals(.array(paths.map(JSONValue.string))))
            guard next.count <= 5, next.reduce(0, { $0 + $1.size }) <= MailInlineImage.maxTotalBytes,
                  Set(next.map { $0.name.lowercased() }).count == next.count, next.allSatisfy({ !reserved.contains($0.name.lowercased()) })
            else { throw MCPToolError("Invalid selection") }
            files = next
            failed = false
        } catch {
            failed = true
        }
    }

    func remove(_ file: MCPMailFile) {
        files.removeAll { $0 == file }
        failed = false
    }

    func dismissError() { failed = false }
}
