//
//  PKS12Creation.swift
//  StosSign
//
//  Created by Stossy11 on 01/12/2026.
//

import Foundation
import StosSign_Common
import SwiftASN1
#if canImport(X509)
import X509
#elseif canImport(Security) && canImport(CryptoKit)
import Security
import CryptoKit
#else
#error("PKCS12Writer requires X509 or Apple Security and CryptoKit.")
#endif

public enum PKCS12Writer {
    public enum Failure: Error { case malformedPEM, unsupportedKey, keyMismatch, invalidPassword }
    private typealias Bytes = [UInt8]

    
    public static func create(certificate: Data, privateKey: Data, password: String) throws -> Data {
        let cert = try decode(certificate, labels: ["CERTIFICATE"])
        let key = try decode(privateKey, labels: ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"])
        
        #if canImport(X509)
        let x509 = try X509Certificate(derEncoded: cert)
        let rsa = DERFields.seq(DERFields.oid([1,2,840,113549,1,1,1]), DERFields.field(5, []))
        
        // try PKCS#8 first, then wrap traditional PKCS#1 and SEC1 key encodings.
        var candidates = [key, DERFields.seq(DERFields.integer(0), rsa, DERFields.octets(key))]
        for curve in [[1,2,840,10045,3,1,7], [1,3,132,0,34], [1,3,132,0,35]] {
            let algorithm = DERFields.seq(DERFields.oid([1,2,840,10045,2,1]), DERFields.oid(curve))
            candidates.append(DERFields.seq(DERFields.integer(0), algorithm, DERFields.octets(key)))
        }
        var recognized = false
        for candidate in candidates {
            let pem = PEMDocument(type: "PRIVATE KEY", derBytes: candidate)
            guard let parsed = try? X509Certificate.PrivateKey(pemEncoded: pem.pemString) else { continue }
            recognized = true
            if parsed.publicKey == x509.publicKey {
                return try encode(cert, candidate, password)
            }
        }
        throw recognized ? Failure.keyMismatch : Failure.unsupportedKey
        #else
        guard let certificate = SecCertificateCreateWithData(nil, Data(cert) as CFData),
              let publicKey = SecCertificateCopyKey(certificate),
              let expected = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            throw Failure.unsupportedKey
        }
        let keyData = Data(key)
        let matchingKey: Data
        if let rsa = rsaKey(key) {
            guard let pub = SecKeyCopyPublicKey(rsa),
                  let actual = SecKeyCopyExternalRepresentation(pub, nil) as Data?,
                  let raw = SecKeyCopyExternalRepresentation(rsa, nil) as Data? else {
                throw Failure.unsupportedKey
            }
            guard actual == expected else { throw Failure.keyMismatch }
            let algorithm = DERFields.seq(DERFields.oid([1,2,840,113549,1,1,1]), DERFields.field(5, []))
            matchingKey = Data(DERFields.seq(DERFields.integer(0), algorithm, DERFields.octets(Array(raw))))
        } else if let ec = try? P256.Signing.PrivateKey(derRepresentation: keyData) {
            guard ec.publicKey.x963Representation == expected else { throw Failure.keyMismatch }
            matchingKey = ec.derRepresentation
        } else if let ec = try? P384.Signing.PrivateKey(derRepresentation: keyData) {
            guard ec.publicKey.x963Representation == expected else { throw Failure.keyMismatch }
            matchingKey = ec.derRepresentation
        } else if let ec = try? P521.Signing.PrivateKey(derRepresentation: keyData) {
            guard ec.publicKey.x963Representation == expected else { throw Failure.keyMismatch }
            matchingKey = ec.derRepresentation
        } else {
            throw Failure.unsupportedKey
        }
        return try encode(cert, Array(matchingKey), password)
        #endif
    }

    #if !canImport(X509) && canImport(Security) && canImport(CryptoKit)
    private static func rsaKey(_ bytes: Bytes) -> SecKey? {
        guard let root = try? DER.parse(bytes), root.identifier == .sequence,
              case .constructed(let children) = root.content else { return nil }
        let parts = Array(children)
        let raw: Data
        if parts.count == 9, parts.allSatisfy({ $0.identifier == .integer }) {
            raw = Data(bytes) // Two-prime PKCS#1 RSAPrivateKey
        } else {
            guard parts.count >= 3, parts[0].identifier == .integer,
                  parts[1].identifier == .sequence, case .constructed(let algorithm) = parts[1].content,
                  let id = algorithm.first(where: { _ in true }),
                  (try? ASN1ObjectIdentifier(derEncoded: id)) == [1,2,840,113549,1,1,1],
                  parts[2].identifier == .octetString, case .primitive(let inner) = parts[2].content
            else { return nil }
            raw = Data(inner)
        }
        let attributes = [kSecAttrKeyClass: kSecAttrKeyClassPrivate, kSecAttrKeyType: kSecAttrKeyTypeRSA]
        return SecKeyCreateWithData(raw as CFData, attributes as CFDictionary, nil)
    }
    #endif

    private static func encode(_ cert: Bytes, _ key: Bytes, _ password: String) throws -> Data {
        guard password.unicodeScalars.allSatisfy({ $0.value > 0 && $0.value <= 65535 }) else {
            throw Failure.invalidPassword
        }
        let rounds = 10000
        let salt = random(16), iv = random(16), macSalt = random(16)
        let wide: Bytes = password.utf16.flatMap { [UInt8($0 >> 8), UInt8(truncatingIfNeeded: $0)] } + [UInt8(0), 0]
        
        // HMAC pads short keys with zeros, so a single zero is equivalent to an empty key.
        let utf8 = Array(password.utf8)
        let aesKey = try SystemCrypto.pbkdf2(password: utf8.isEmpty ? [0] : utf8, salt: salt, iterations: rounds)
        
        let ciphertext = try SystemCrypto.encryptCBC(key, key: aesKey, iv: iv)
        let pkcs = [1,2,840,113549,1]
        let prf = DERFields.seq(DERFields.oid([1,2,840,113549,2,9]), DERFields.field(5, []))
        let kdf = DERFields.seq(DERFields.oid(pkcs + [5,12]), DERFields.seq(DERFields.octets(salt), DERFields.integer(rounds), prf))
        let aes = DERFields.seq(DERFields.oid([2,16,840,1,101,3,4,1,42]), DERFields.octets(iv))
        var encryptedKey = DERFields.seq(DERFields.seq(DERFields.oid(pkcs + [5,13]), DERFields.seq(kdf, aes)), DERFields.octets(ciphertext))
        #if canImport(CommonCrypto)
        if LegacyPKCS12.isNeeded {
            encryptedKey = try LegacyPKCS12.encrypt(key, password: wide, salt: salt, rounds: rounds)
        }
        #endif
        let attributes = DERFields.field(49, DERFields.seq(DERFields.oid(pkcs + [9,21]), DERFields.field(49, DERFields.octets(random(20)))))
        let bag = pkcs + [12,10,1]
        let certValue = DERFields.seq(DERFields.oid(pkcs + [9,22,1]), DERFields.field(160, DERFields.octets(cert)))
        let bags = DERFields.seq(DERFields.seq(DERFields.oid(bag + [3]), DERFields.field(160, certValue), attributes),
                       DERFields.seq(DERFields.oid(bag + [2]), DERFields.field(160, encryptedKey), attributes))
        func content(_ bytes: Bytes) -> Bytes { DERFields.seq(DERFields.oid(pkcs + [7,1]), DERFields.field(160, DERFields.octets(bytes))) }
        let safe = DERFields.seq(content(bags))

        // RFC 7292 Appendix B. A SHA-256 MAC key needs just the first KDF block.
        func expand(_ bytes: Bytes) -> Bytes {
            (0..<((bytes.count + 63) / 64 * 64)).map { bytes[$0 % bytes.count] }
        }
        var macKey = Bytes(repeating: 3, count: 64) + expand(macSalt) + expand(wide)
        for _ in 0..<rounds { macKey = SystemCrypto.sha256(macKey) }
        let mac = try SystemCrypto.hmac(safe, key: macKey)
        var digest = DERFields.seq(DERFields.seq(DERFields.oid([2,16,840,1,101,3,4,2,1]), DERFields.field(5, [])), DERFields.octets(mac))
        #if canImport(CommonCrypto)
        if LegacyPKCS12.isNeeded {
            digest = LegacyPKCS12.digest(safe, password: wide, salt: macSalt, rounds: rounds)
        }
        #endif
        
        return Data(DERFields.seq(DERFields.integer(3), content(safe), DERFields.seq(digest, DERFields.octets(macSalt), DERFields.integer(rounds))))
    }

    private static func decode(_ data: Data, labels: [String]) throws -> Bytes {
        if data.first == 0x30 { return Array(data) }
        guard let text = String(data: data, encoding: .utf8) else { throw Failure.malformedPEM }
        
        let doc = try PEMDocument(pemString: text)
        guard labels.contains(doc.discriminator) else { throw Failure.malformedPEM }
        return Array(doc.derBytes)
    }
    
    private static func random(_ count: Int) -> Bytes {
        (0..<count).map { _ in UInt8.random(in: .min ... .max) }
    }
    
}

