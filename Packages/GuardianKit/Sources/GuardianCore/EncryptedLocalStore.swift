import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

/// Protocol for local-only encrypted persistence. Zero external telemetry.
public protocol LocalSecureStore: Sendable {
    func save<T: Codable & Sendable>(_ value: T, forKey key: String) throws
    func load<T: Codable & Sendable>(_ type: T.Type, forKey key: String) throws -> T?
    func remove(forKey key: String) throws
}

public enum LocalSecureStoreError: Error, LocalizedError, Sendable {
    case encryptionUnavailable
    case corruptedCiphertext

    public var errorDescription: String? {
        switch self {
        case .encryptionUnavailable:
            return "On-device encryption is unavailable in this environment."
        case .corruptedCiphertext:
            return "Stored encrypted payload could not be authenticated or decrypted."
        }
    }
}

/// In-memory store suitable for unit tests and SwiftUI previews.
public final class InMemorySecureStore: LocalSecureStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]

    public init() {}

    public func save<T: Codable & Sendable>(_ value: T, forKey key: String) throws {
        let data = try JSONEncoder().encode(value)
        lock.lock()
        defer { lock.unlock() }
        storage[key] = data
    }

    public func load<T: Codable & Sendable>(_ type: T.Type, forKey key: String) throws -> T? {
        lock.lock()
        let data = storage[key]
        lock.unlock()
        guard let data else { return nil }
        return try JSONDecoder().decode(T.self, from: data)
    }

    public func remove(forKey key: String) throws {
        lock.lock()
        defer { lock.unlock() }
        storage.removeValue(forKey: key)
    }
}

#if canImport(CryptoKit)
/// AES-256-GCM encrypted file store writing into an App Group or Application Support directory.
public final class EncryptedFileStore: LocalSecureStore, @unchecked Sendable {
    private let directoryURL: URL
    private let symmetricKey: SymmetricKey
    private let fileManager: FileManager
    private let lock = NSLock()

    public init(
        directoryURL: URL,
        keyData: Data,
        fileManager: FileManager = .default
    ) throws {
        self.directoryURL = directoryURL
        self.symmetricKey = SymmetricKey(data: keyData)
        self.fileManager = fileManager
        try fileManager.createDirectory(at: directoryURL, withIntermediateDirectories: true)
    }

    /// Generates a fresh 256-bit key suitable for persisting in the iOS Keychain.
    public static func generateKeyData() -> Data {
        let key = SymmetricKey(size: .bits256)
        return key.withUnsafeBytes { Data($0) }
    }

    public func save<T: Codable & Sendable>(_ value: T, forKey key: String) throws {
        let plaintext = try JSONEncoder().encode(value)
        let sealedBox = try AES.GCM.seal(plaintext, using: symmetricKey)
        guard let combined = sealedBox.combined else {
            throw LocalSecureStoreError.corruptedCiphertext
        }
        let targetURL = fileURL(forKey: key)
        lock.lock()
        defer { lock.unlock() }
        #if os(iOS)
        try combined.write(to: targetURL, options: [.atomic, .completeFileProtection])
        #else
        try combined.write(to: targetURL, options: [.atomic])
        #endif
    }

    public func load<T: Codable & Sendable>(_ type: T.Type, forKey key: String) throws -> T? {
        let targetURL = fileURL(forKey: key)
        lock.lock()
        let exists = fileManager.fileExists(atPath: targetURL.path)
        let ciphertext = exists ? try Data(contentsOf: targetURL) : nil
        lock.unlock()

        guard let ciphertext else { return nil }
        let sealedBox = try AES.GCM.SealedBox(combined: ciphertext)
        let plaintext = try AES.GCM.open(sealedBox, using: symmetricKey)
        return try JSONDecoder().decode(T.self, from: plaintext)
    }

    public func remove(forKey key: String) throws {
        let targetURL = fileURL(forKey: key)
        lock.lock()
        defer { lock.unlock() }
        if fileManager.fileExists(atPath: targetURL.path) {
            try fileManager.removeItem(at: targetURL)
        }
    }

    private func fileURL(forKey key: String) -> URL {
        let safeName = key.replacingOccurrences(of: "/", with: "_")
        return directoryURL.appendingPathComponent("\(safeName).guardian.enc")
    }
}
#endif
