//
//  SystemCrypto.swift
//  StosSign
//
//  Created by alolaxd on 19/12/2026.
//

import Foundation
#if canImport(CommonCrypto)
import CommonCrypto
#else
import CryptoSwift
#endif

public enum SystemCrypto {
    public enum Failure: Error { case keyDerivation, cipher }
    
    #if canImport(CommonCrypto)
    public static func sha256(_ bytes: [UInt8]) -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        CC_SHA256(bytes, CC_LONG(bytes.count), &digest)
        
        return digest
    }
    
    public static func hmac(_ bytes: [UInt8], key: [UInt8]) throws -> [UInt8] {
        var mac = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA256), key, key.count, bytes, bytes.count, &mac)
        
        return mac
    }
    
    public static func pbkdf2(password: [UInt8], salt: [UInt8], iterations: Int) throws -> [UInt8] {
        let password = password.map { CChar(bitPattern: $0) }
        var key = [UInt8](repeating: 0, count: 32)
        
        let status = CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), password, password.count, salt, salt.count,
                                          CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations), &key, key.count)
        guard status == kCCSuccess else { throw Failure.keyDerivation }
        
        return key
    }
    
    public static func encryptCBC(_ bytes: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        try crypt(kCCEncrypt, bytes, key, iv)
    }
    
    public static func decryptCBC(_ bytes: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        try crypt(kCCDecrypt, bytes, key, iv)
    }
    
    private static func crypt(_ operation: Int, _ bytes: [UInt8], _ key: [UInt8], _ iv: [UInt8]) throws -> [UInt8] {
        guard iv.count == kCCBlockSizeAES128 else { throw Failure.cipher }
        let size = bytes.count + kCCBlockSizeAES128
        var output = [UInt8](repeating: 0, count: size), written = 0
        
        let status = CCCrypt(CCOperation(operation), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                             key, key.count, iv, bytes, bytes.count, &output, size, &written)
        guard status == kCCSuccess else { throw Failure.cipher }
        
        return Array(output.prefix(written))
    }
    #else
    public static func sha256(_ bytes: [UInt8]) -> [UInt8] { bytes.sha256() }
    
    public static func hmac(_ bytes: [UInt8], key: [UInt8]) throws -> [UInt8] {
        try HMAC(key: key, variant: .sha2(.sha256)).authenticate(bytes)
    }
    
    public static func pbkdf2(password: [UInt8], salt: [UInt8], iterations: Int) throws -> [UInt8] {
        try PKCS5.PBKDF2(password: password, salt: salt, iterations: iterations, keyLength: 32, variant: .sha2(.sha256)).calculate()
    }
    
    public static func encryptCBC(_ bytes: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        try AES(key: key, blockMode: CBC(iv: iv), padding: .pkcs7).encrypt(bytes)
    }
    
    public static func decryptCBC(_ bytes: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        try AES(key: key, blockMode: CBC(iv: iv), padding: .pkcs7).decrypt(bytes)
    }
    #endif
}
