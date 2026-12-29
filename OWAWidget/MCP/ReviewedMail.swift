import CryptoKit
import Foundation

/// A dev-only capability for a paired local review UI. No caller-supplied key,
/// confirmation flag, or model assertion can authorize an outgoing message.
struct ReviewedMail: Sendable {
    struct File: Codable, Equatable, Sendable {
        let name: String
        let sha256: String
        let size: Int
    }

    struct Receipt: Codable, Sendable {
        let scope: String
        let nonce: UUID
        let armed: Int64
        let issued: Int64
        let account: UUID
        let kind: String
        let source: String
        let subject: String
        let bodySHA256: String
        let to: [String]
        let cc: [String]
        let files: [File]

        func valid(at date: Date) -> Bool {
            let time = Int64(date.timeIntervalSince1970)
            return scope == ReviewedMail.scope && issued <= time + 1 && issued >= time - 75
                && armed >= time - 135 && armed <= issued - 15 && issued <= armed + 60
        }

        func permits(_ message: MailMessage, subject shown: String) -> Bool {
            guard message.isDraft, message.ref.changeKey?.isEmpty == false,
                  message.bcc.isEmpty, message.hiddenRecipientCount == 0,
                  message.attachments.isEmpty, message.subject == shown else { return false }
            func exact(_ addresses: [MailAddress], _ expected: [String]) -> Bool {
                addresses.count == expected.count &&
                addresses.compactMap { $0.email?.lowercased() }.sorted() == expected.sorted()
            }
            return exact(message.to, to) && exact(message.cc, cc)
        }
    }

    static let scope = "maiday.owa.mail.v1"
    let publicKey: Data
    let used: URL

    static var local: Self? {
        // Only the owner's signed development bundle can opt in. Production and
        // all other installations always use the widget's own confirmation UI.
        guard Bundle.main.bundleIdentifier == "com.owawidget.MacOwaWidget.dev",
              let key = Bundle.main.url(forResource: "MAIDAY-approval", withExtension: "pub"),
              let data = try? Data(contentsOf: key), data.count == 32,
              let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        else { return nil }
        return Self(publicKey: data, used: base.appendingPathComponent("OWAWidget-Local/ReviewedMail", isDirectory: true))
    }

    static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    var keyID: String { Self.digest(publicKey) }

    /// The client signs serialized claims, not a reconstruction of user input.
    /// The verified fields are compared with the parsed, normalized request.
    func take(
        _ proof: String, at date: Date, account: UUID, kind: String, source: String, subject: String,
        body: String, to: [String], cc: [String], files: [MailOutgoingFile]
    ) throws -> Receipt {
        let parts = proof.split(separator: ".", omittingEmptySubsequences: false)
        guard proof.utf8.count <= 64 * 1024, parts.count == 2,
              let signature = Data(base64Encoded: String(parts[0])),
              let payload = Data(base64Encoded: String(parts[1])),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey),
              key.isValidSignature(signature, for: payload),
              let receipt = try? JSONDecoder().decode(Receipt.self, from: payload),
              receipt.valid(at: date), receipt.account == account, receipt.kind == kind,
              receipt.source == source, receipt.subject == subject,
              receipt.bodySHA256 == Self.digest(Data(body.utf8)),
              !to.isEmpty, receipt.to == to.map({ $0.lowercased() }), receipt.cc == cc.map({ $0.lowercased() }),
              Set(receipt.to + receipt.cc).count == to.count + cc.count,
              receipt.files == files.map({ File(name: $0.name, sha256: Self.digest($0.data), size: $0.data.count) })
        else { throw Refusal.invalid }
        try consume(receipt.nonce, at: date)
        return receipt
    }

    /// A valid proof cannot survive a replay, even across a widget restart.
    private func consume(_ id: UUID, at date: Date) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: used, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let attrs = try fm.attributesOfItem(atPath: used.path)
        guard (attrs[.type] as? FileAttributeType) == .typeDirectory else { throw Refusal.invalid }
        let path = used.appendingPathComponent(id.uuidString)
        try Data().write(to: path, options: .withoutOverwriting)
        if let entries = try? fm.contentsOfDirectory(at: used, includingPropertiesForKeys: [.contentModificationDateKey]) {
            for entry in entries where UUID(uuidString: entry.lastPathComponent) != nil && entry != path {
                if let stamp = try? entry.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate,
                   date.timeIntervalSince(stamp) > 86400 {
                    try? fm.removeItem(at: entry)
                }
            }
        }
    }

    enum Refusal: Error { case invalid }
}
