//
//  GSAContext.swift
//  StosSign
//
//  Created by Stossy11 on 18/03/2025.
//

import Foundation
import CryptoSwift
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public final class GSAContext {
    public let username: String
    public let password: String
    public var salt: Data?
    public var serverPublicKey: Data?
    public var sessionKey: Data?
    public var dsid: String?
    
    private(set) var publicKey: Data?
    private(set) var verificationMessage: Data?
    
    // RFC 5054, Appendix A: 2048-bit group with generator 2
    private static let modulus = BigUInteger("AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB694B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73", radix: 16)!
    private static let generator = BigUInteger(2)
    private var privateExponent: BigUInteger?
    private static func padded(_ value: BigUInteger) -> Data {
        let bytes = value.serialize()
        return Data(repeating: 0, count: 256 - bytes.count) + bytes
    }
    private static func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
    var isHexdecimal = false
    
    public init(username: String, password: String) {
        self.username = username
        self.password = password
    }
    
    public func start() -> Data? {
        guard publicKey == nil else { return nil }
        
        var exponent: BigUInteger
        repeat {
            exponent = BigUInteger(Data((0..<32).map { _ in UInt8.random(in: .min ... .max) }))
        } while exponent == 0
        privateExponent = exponent
        publicKey = Self.padded(Self.generator.power(exponent, modulus: Self.modulus))
        return publicKey
    }

    public func makeVerificationMessage(iterations: Int = 50_000, isHexadecimal: Bool) -> Data? {
        guard verificationMessage == nil, let a = privateExponent, let A = publicKey,
              let salt = salt, let wireB = serverPublicKey, iterations > 0 else { return nil }
        let n = Self.modulus
        let b = BigUInteger(wireB)
        guard b > 0, b < n else { return nil }
        isHexdecimal = isHexadecimal
        guard let passwordKey = makeAppleX(password: password, salt: salt, iterations: iterations)
        else { return nil }
        let hash = Self.hash
        let x = BigUInteger(hash(salt + hash(Data([0x3a]) + passwordKey)))
        
        // the scrambling parameter uses B exactly as received, the proof pads B.
        let u = BigUInteger(hash(A + wireB))
        guard u != 0 else { return nil }
        let group = Self.padded(n), generator = Self.padded(Self.generator)
        let k = BigUInteger(hash(group + generator))
        let verifier = Self.generator.power(x, modulus: n)
        let base = (b + n - ((k * verifier) % n)) % n
        guard base != 0 else { return nil }
        let secret = Self.padded(base.power(a + u * x, modulus: n))
        let groupProof = Data(zip(hash(group), hash(generator)).map { $0 ^ $1 })
        let identity = groupProof + hash(Data(username.utf8)) + salt
        let proof = hash(identity + A + Self.padded(b) + hash(secret))
        sessionKey = secret
        verificationMessage = proof
        privateExponent = nil
        return proof
    }

    public func verifyServerVerificationMessage(_ serverProof: Data) -> Bool {
        guard let A = publicKey, let proof = verificationMessage, let secret = sessionKey,
              serverProof.count == 32 else { return false }
        let expected = Self.hash(A + proof + Self.hash(secret))
        var difference: UInt8 = 0
        for (lhs, rhs) in zip(expected, serverProof) { difference |= lhs ^ rhs }
        return difference == 0
    }

    private func makeAppleX(password: String, salt: Data, iterations: Int) -> Data? {
        let passwordData = Data(password.utf8)
        let digest = SHA256.hash(data: passwordData)
        
        let inputForPBKDF2: [UInt8]
        if self.isHexdecimal {
            inputForPBKDF2 = Array(digest).toHexString().bytes
        } else {
            inputForPBKDF2 = Array(digest)
        }

        do {
            let kdf = try PKCS5.PBKDF2(
                password: inputForPBKDF2,
                salt: Array(salt),
                iterations: iterations,
                keyLength: 32,
                variant: .sha2(.sha256)
            )
            let derivedKey = try kdf.calculate()
            
            return Data(derivedKey)
        } catch {
            print("KDF Calculation failed: \(error)")
            return nil
        }
    }
    
    public func makeChecksum(appName: String) -> Data? {
        guard let sessionKey = sessionKey, let dsid = dsid else { return nil }
        
        let key = SymmetricKey(data: sessionKey)
        var hmac = CryptoKit.HMAC<SHA256>(key: key)
        
        for string in ["apptokens", dsid, appName] {
            hmac.update(data: Data(string.utf8))
        }
        
        return Data(hmac.finalize())
    }
    
    internal func makeHMACKey(_ string: String) -> Data {
        guard let sessionKey = sessionKey else { return Data() }
        let key = SymmetricKey(data: sessionKey)
        var hmac = CryptoKit.HMAC<SHA256>(key: key)
        hmac.update(data: Data(string.utf8))
        return Data(hmac.finalize())
    }
}

extension Data {
    func hexadecimal() -> String {
        map { String(format: "%02hhx", $0) }.joined()
    }
    
    public func decryptedCBC(context gsaContext: GSAContext) -> Data? {
         let sessionKey = gsaContext.makeHMACKey("extra data key:")
         var iv = gsaContext.makeHMACKey("extra data iv:")
         iv = iv.count >= 16 ? iv.prefix(16) : iv
         
        
         do {
             let aes = try CryptoSwift.AES(key: sessionKey.bytes, blockMode: CBC(iv: iv.bytes), padding: .pkcs7)
             let decrypted = try aes.decrypt(self.bytes)
             return Data(decrypted)
         } catch {
             print("AES-CBC decryption failed: \(error)")
             return nil
         }
     }
     
    
    public func decryptedGCM(context gsaContext: GSAContext) -> Data? {
        guard let sessionKey = gsaContext.sessionKey, count >= 35 else { return nil }
        
        let version = self[0..<3]
        let iv = self[3..<19]
        let ciphertext = self[19..<count-16]
        let tag = self.suffix(16)
        
        do {
            let nonce = try CryptoKit.AES.GCM.Nonce(data: iv)
            let sealedBox = try CryptoKit.AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            let key = SymmetricKey(data: sessionKey)
            return try CryptoKit.AES.GCM.open(sealedBox, using: key, authenticating: version)
        } catch {
            return nil
        }
    }
    
    var bytes: [UInt8] {
        return Array(self)
    }
}

extension CryptoKit.Digest {
    func hexadecimal() -> String {
        map { String(format: "%02hhx", $0) }.joined()
    }
}
