//
//  CodeSigner.swift
//  StosSign
//
//  Created by Stossy11 on 14/12/2026.
//

import Darwin
import Foundation
import Security

private typealias ObjectOut = UnsafeMutablePointer<Unmanaged<CFTypeRef>?>
private typealias CreateSigner = @convention(c) (CFDictionary, UInt32, ObjectOut) -> OSStatus
private typealias CreateCode = @convention(c) (CFURL, UInt32, CFDictionary, ObjectOut) -> OSStatus
private typealias Sign = @convention(c) (CFTypeRef, CFTypeRef, UInt32, UnsafeMutablePointer<Unmanaged<CFError>?>) -> OSStatus
private typealias CreateDecoder = @convention(c) (ObjectOut) -> OSStatus
private typealias UpdateDecoder = @convention(c) (CFTypeRef, UnsafeRawPointer?, Int) -> OSStatus
private typealias FinishDecoder = @convention(c) (CFTypeRef) -> OSStatus
private typealias CopyContent = @convention(c) (CFTypeRef, UnsafeMutablePointer<Unmanaged<CFData>?>) -> OSStatus

public enum NativeCodeSigner {
    private static func failure(_ operation: String, _ status: OSStatus = -1) -> NSError {
        NSError(domain: "NativeCodeSigner", code: Int(status), userInfo: [
            NSLocalizedDescriptionKey: "\(operation) (status \(status))"
        ])
    }

    private static func symbol(_ name: String) throws -> UnsafeMutableRawPointer {
        guard let pointer = dlsym(UnsafeMutableRawPointer(bitPattern: -2), name) else {
            throw failure("Missing Security symbol \(name)")
        }
        return pointer
    }

    private static func stringConstant(_ name: String) throws -> String {
        let storage = try symbol(name).assumingMemoryBound(to: Unmanaged<CFString>.self)
        return storage.pointee.takeUnretainedValue() as String
    }

    private static func check(_ status: OSStatus, _ operation: String) throws {
        guard status == errSecSuccess else { throw failure(operation, status) }
    }

    private static func profileEntitlements(_ data: Data) throws -> [String: Any] {
        let create = unsafeBitCast(try symbol("CMSDecoderCreate"), to: CreateDecoder.self)
        let update = unsafeBitCast(try symbol("CMSDecoderUpdateMessage"), to: UpdateDecoder.self)
        let finish = unsafeBitCast(try symbol("CMSDecoderFinalizeMessage"), to: FinishDecoder.self)
        let copy = unsafeBitCast(try symbol("CMSDecoderCopyContent"), to: CopyContent.self)
        var raw: Unmanaged<CFTypeRef>?
        try check(create(&raw), "CMSDecoderCreate")
        guard let decoder = raw?.takeRetainedValue() else { throw failure("Missing CMS decoder") }
        try data.withUnsafeBytes { try check(update(decoder, $0.baseAddress, $0.count), "CMSDecoderUpdateMessage") }
        try check(finish(decoder), "CMSDecoderFinalizeMessage")
        var content: Unmanaged<CFData>?
        try check(copy(decoder, &content), "CMSDecoderCopyContent")
        guard let plist = content?.takeRetainedValue() else { throw failure("Empty profile") }
        let object = try PropertyListSerialization.propertyList(from: plist as Data, format: nil)
        guard let values = (object as? [String: Any])?["Entitlements"] as? [String: Any] else {
            throw failure("Missing profile entitlements")
        }
        return values
    }

    private static func blob(_ entitlements: [String: Any]) throws -> Data {
        let xml = try PropertyListSerialization.data(fromPropertyList: entitlements, format: .xml, options: 0)
        guard let length = UInt32(exactly: xml.count + 8) else { throw failure("Entitlements too large") }
        var data = Data()
        for word in [UInt32(0xfade7171), length] {
            withUnsafeBytes(of: word.bigEndian) { data.append(contentsOf: $0) }
        }
        data.append(xml)
        return data
    }

    private static let packages: Set<String> = ["app", "appex", "framework"]
    private static func isApp(_ url: URL) -> Bool {
        ["app", "appex"].contains(url.pathExtension.lowercased())
    }

    private static func targets(_ root: URL) throws -> [URL] {
        var result = [root]
        let keys: Set<URLResourceKey> = [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]
        guard try root.resourceValues(forKeys: keys).isDirectory == true else { return result }
        var enumerationError: Error?
        guard let entries = FileManager.default.enumerator(at: root, includingPropertiesForKeys: Array(keys), options: [.skipsHiddenFiles], errorHandler: { _, error in
            enumerationError = error
            return false
        }) else { throw failure("Cannot enumerate \(root.path)") }
        let magic: Set<Data> = [
            [0xfe,0xed,0xfa,0xce], [0xce,0xfa,0xed,0xfe], // 32-bit
            [0xfe,0xed,0xfa,0xcf], [0xcf,0xfa,0xed,0xfe], // 64-bit
            [0xca,0xfe,0xba,0xbe], [0xbe,0xba,0xfe,0xca], [0xca,0xfe,0xba,0xbf], [0xbf,0xba,0xfe,0xca] // Universal/Fat
        ].map { Data($0) }.reduce(into: Set<Data>()) { $0.insert($1) }
        for case let url as URL in entries {
            let values = try url.resourceValues(forKeys: keys)
            if values.isSymbolicLink == true { continue }
            let ext = url.pathExtension.lowercased()
            if values.isDirectory == true {
                if packages.contains(ext) { result.append(url) }
            } else if values.isRegularFile == true {
                let handle = try FileHandle(forReadingFrom: url)
                defer { handle.closeFile() }
                if ext == "dylib" || magic.contains(handle.readData(ofLength: 4)) { result.append(url) }
            }
        }
        if let enumerationError { throw enumerationError }
        return result.sorted {
            let lhs = $0.pathComponents.count, rhs = $1.pathComponents.count
            return lhs == rhs ? $0.path < $1.path : lhs > rhs
        }
    }

    public static func sign(bundle: URL, p12: URL, password: String, profile: URL? = nil,
                            entitlements: [String: Any] = [:]) throws {
        _ = installCertificates
        let create = unsafeBitCast(try symbol("SecCodeSignerCreate"), to: CreateSigner.self)
        let code = unsafeBitCast(try symbol("SecStaticCodeCreateWithPathAndAttributes"), to: CreateCode.self)
        let sign = unsafeBitCast(try symbol("SecCodeSignerAddSignatureWithErrors"), to: Sign.self)
        let identityKey = try stringConstant("kSecCodeSignerIdentity")
        var items: CFArray?
        let options = [kSecImportExportPassphrase as String: password] as CFDictionary
        try check(SecPKCS12Import(try Data(contentsOf: p12) as CFData, options, &items), "SecPKCS12Import")
        guard let first = (items as? [[String: Any]])?.first,
              let identity = first[kSecImportItemIdentity as String] else { throw failure("Missing PKCS#12 identity") }
        let paths = try targets(bundle)
        let parameters = [identityKey: identity]
        var appParameters = parameters
        if let profile, paths.contains(where: isApp) {
            let bytes = try Data(contentsOf: profile)
            var values = try profileEntitlements(bytes)
            values.merge(entitlements) { _, override in override }
            appParameters[try stringConstant("kSecCodeSignerEntitlements")] = try blob(values)
            if isApp(bundle) {
                try bytes.write(to: bundle.appendingPathComponent("embedded.mobileprovision"), options: .atomic)
            }
        }
        for url in paths {
            try autoreleasepool {
                var s: Unmanaged<CFTypeRef>?, c: Unmanaged<CFTypeRef>?, error: Unmanaged<CFError>?
                // Pass the mobileprovision ONLY if the current item is an app or extension
                // Frameworks and dylibs should generally NOT have entitlements applied directly from a provision
                let params = isApp(url) ? appParameters : parameters
                try check(create(params as CFDictionary, 0, &s), "Create signer for \(url.path)")
                guard let signer = s?.takeRetainedValue() else { throw failure("Missing signer") }
                try check(code(url as CFURL, 0, [:] as CFDictionary, &c), "Open \(url.path)")
                guard let target = c?.takeRetainedValue() else { throw failure("Missing static code") }
                let status = sign(signer, target, 0, &error)
                if let detail = error?.takeRetainedValue() { throw detail }
                try check(status, "Sign \(url.path)")
            }
        }
    }

    private static let installCertificates: Void = {
        let certificates = [
            // root ca
            "MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBSb290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtfTjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySrMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM6BgD56KyKA==",
            // G3
            "MIIEUTCCAzmgAwIBAgIQfK9pCiW3Of57m0R6wXjF7jANBgkqhkiG9w0BAQsFADBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMjAwMjE5MTgxMzQ3WhcNMzAwMjIwMDAwMDAwWjB1MUQwQgYDVQQDDDtBcHBsZSBXb3JsZHdpZGUgRGV2ZWxvcGVyIFJlbGF0aW9ucyBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTELMAkGA1UECwwCRzMxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJBgNVBAYTAlVTMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2PWJ/KhZC4fHTJEuLVaQ03gdpDDppUjvC0O/LYT7JF1FG+XrWTYSXFRknmxiLbTGl8rMPPbWBpH85QKmHGq0edVny6zpPwcR4YS8Rx1mjjmi6LRJ7TrS4RBgeo6TjMrA2gzAg9Dj+ZHWp4zIwXPirkbRYp2SqJBgN31ols2N4Pyb+ni743uvLRfdW/6AWSN1F7gSwe0b5TTO/iK1nkmw5VW/j4SiPKi6xYaVFuQAyZ8D0MyzOhZ71gVcnetHrg21LYwOaU1A0EtMOwSejSGxrC5DVDDOwYqGlJhL32oNP/77HK6XF8J4CjDgXx9UO0m3JQAaN4LSVpelUkl8YDib7wIDAQABo4HvMIHsMBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0jBBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wRAYIKwYBBQUHAQEEODA2MDQGCCsGAQUFBzABhihodHRwOi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLWFwcGxlcm9vdGNhMC4GA1UdHwQnMCUwI6AhoB+GHWh0dHA6Ly9jcmwuYXBwbGUuY29tL3Jvb3QuY3JsMB0GA1UdDgQWBBQJ/sAVkPmvZAqSErkmKGMMl+ynsjAOBgNVHQ8BAf8EBAMCAQYwEAYKKoZIhvdjZAYCAQQCBQAwDQYJKoZIhvcNAQELBQADggEBAK1lE+j24IF3RAJHQr5fpTkg6mKp/cWQyXMT1Z6b0KoPjY3L7QHPbChAW8dVJEH4/M/BtSPp3Ozxb8qAHXfCxGFJJWevD8o5Ja3T43rMMygNDi6hV0Bz+uZcrgZRKe3jhQxPYdwyFot30ETKXXIDMUacrptAGvr04NM++i+MZp+XxFRZ79JI9AeZSWBZGcfdlNHAwWx/eCHvDOs7bJmCS1JgOLU5gm3sUjFTvg+RTElJdI+mUcuER04ddSduvfnSXPN/wmwLCTbiZOTCNwMUGdXqapSqqdv+9poIZ4vvK7iqF0mDr8/LvOnP6pVxsLRFoszlh6oKw0E6eVzaUDSdlTs=",
            "",
        ]
        for encoded in certificates {
            guard let der = Data(base64Encoded: encoded),
                  let cert = SecCertificateCreateWithData(nil, der as CFData) else { continue }
            let query: [String: Any] = [kSecClass as String: kSecClassCertificate,
                                        kSecValueRef as String: cert,
                                        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock]
            let status = SecItemAdd(query as CFDictionary, nil)
            if status != errSecSuccess && status != errSecDuplicateItem {
                NSLog("Certificate insertion failed (%d)", status)
            }
        }
    }()
}
