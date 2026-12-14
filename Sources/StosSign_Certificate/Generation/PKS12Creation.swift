//
//  PKS12Creation.swift
//  StosSign
//
//  Created by Stossy11 on 01/12/2026.
//

import Foundation
import CryptoSwift
import SwiftASN1
import X509

public enum PKCS12Writer {
    public enum Failure: Error { case malformedPEM, unsupportedKey, keyMismatch, invalidPassword }
    private typealias Bytes = [UInt8]

    
    public static func create(certificate: Data, privateKey: Data, password: String) throws -> Data {
        let cert = try decode(certificate, labels: ["CERTIFICATE"])
        let key = try decode(privateKey, labels: ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"])
        
        let x509 = try X509Certificate(derEncoded: cert)
        let rsa = seq(oid([1,2,840,113549,1,1,1]), field(5, []))
        
        // try PKCS#8 first, then wrap traditional PKCS#1 and SEC1 key encodings.
        var candidates = [key, seq(integer(0), rsa, octets(key))]
        for curve in [[1,2,840,10045,3,1,7], [1,3,132,0,34], [1,3,132,0,35]] {
            let algorithm = seq(oid([1,2,840,10045,2,1]), oid(curve))
            candidates.append(seq(integer(0), algorithm, octets(key)))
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
    }

    private static func encode(_ cert: Bytes, _ key: Bytes, _ password: String) throws -> Data {
        guard password.unicodeScalars.allSatisfy({ $0.value > 0 && $0.value <= 65535 }) else {
            throw Failure.invalidPassword
        }
        let rounds = 10000
        let salt = random(16), iv = random(16), macSalt = random(16)
        
        // HMAC pads short keys with zeros, so a single zero is equivalent to an empty key.
        let utf8 = Array(password.utf8)
        let aesKey = try PKCS5.PBKDF2(password: utf8.isEmpty ? [0] : utf8, salt: salt,
                                      iterations: rounds, keyLength: 32, variant: .sha2(.sha256)).calculate()
        
        let cipher = try AES(key: aesKey, blockMode: CBC(iv: iv), padding: .pkcs7)
        let ciphertext = try cipher.encrypt(key)
        let pkcs = [1,2,840,113549,1]
        let prf = seq(oid([1,2,840,113549,2,9]), field(5, []))
        let kdf = seq(oid(pkcs + [5,12]), seq(octets(salt), integer(rounds), prf))
        let aes = seq(oid([2,16,840,1,101,3,4,1,42]), octets(iv))
        let encryptedKey = seq(seq(oid(pkcs + [5,13]), seq(kdf, aes)), octets(ciphertext))
        let attributes = field(49, seq(oid(pkcs + [9,21]), field(49, octets(random(20)))))
        let bag = pkcs + [12,10,1]
        let certValue = seq(oid(pkcs + [9,22,1]), field(160, octets(cert)))
        let bags = seq(seq(oid(bag + [3]), field(160, certValue), attributes),
                       seq(oid(bag + [2]), field(160, encryptedKey), attributes))
        func content(_ bytes: Bytes) -> Bytes { seq(oid(pkcs + [7,1]), field(160, octets(bytes))) }
        let safe = seq(content(bags))

        // RFC 7292 Appendix B. A SHA-256 MAC key needs just the first KDF block.
        let wide = password.utf16.compactMap { [UInt8($0 >> 8), UInt8(truncatingIfNeeded: $0)] } + [0,0]
        func expand(_ bytes: Bytes) -> Bytes {
            (0..<((bytes.count + 63) / 64 * 64)).map { bytes[$0 % bytes.count] }
        }
        var macKey = Bytes(repeating: 3, count: 64) + expand(macSalt) + expand(wide as! PKCS12Writer.Bytes)
        for _ in 0..<rounds { macKey = macKey.sha256() }
        let mac = try HMAC(key: macKey, variant: .sha2(.sha256)).authenticate(safe)
        let digest = seq(seq(oid([2,16,840,1,101,3,4,2,1]), field(5, [])), octets(mac))
        
        return Data(seq(integer(3), content(safe), seq(digest, octets(macSalt), integer(rounds))))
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
    
    private static func digits(_ n: Int, base: Int) -> Bytes {
        var value = n, result = Bytes()
        
        repeat { result.append(UInt8(value % base)); value /= base } while value > 0
        
        return result.reversed()
    }
    
    private static func field(_ tag: UInt8, _ value: Bytes) -> Bytes {
        let length = digits(value.count, base: 256)
        
        return [tag] + (value.count < 128 ? length : [128 + UInt8(length.count)] + length) + value
    }
    
    private static func seq(_ parts: Bytes...) -> Bytes { field(48, parts.flatMap { $0 }) }
    
    private static func octets(_ b: Bytes) -> Bytes { field(4, b) }
    
    private static func integer(_ n: Int) -> Bytes {
        let b = digits(n, base: 256)
        return field(2, b[0] >= 128 ? [0] + b : b)
    }
    
    private static func oid(_ arcs: [Int]) -> Bytes {
        let values = [40 * arcs[0] + arcs[1]] + arcs.dropFirst(2)
        var encoded = Bytes()
        
        for value in values {
            var b = digits(value, base: 128)
            for i in 0..<(b.count - 1) { b[i] |= 128 }
            
            encoded += b
        }
        
        return field(6, encoded)
    }
}
