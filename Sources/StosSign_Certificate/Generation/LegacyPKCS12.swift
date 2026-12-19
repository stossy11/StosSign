//
//  LegacyPKCS12.swift
//  StosSign
//
//  Created by alolaxd on 19/12/2026.
//

#if canImport(CommonCrypto)
import CommonCrypto
import Foundation

enum LegacyPKCS12 {
    static var isNeeded: Bool {
        if #available(iOS 18, macOS 15, *) { return false }
        return true
    }
    
    static func encrypt(_ key: [UInt8], password: [UInt8], salt: [UInt8], rounds: Int) throws -> [UInt8] {
        let desKey = derive(1, password, salt, rounds, count: kCCKeySize3DES)
        let iv = derive(2, password, salt, rounds, count: kCCBlockSize3DES)
        let size = key.count + kCCBlockSize3DES
        var output = [UInt8](repeating: 0, count: size), written = 0
        
        let status = CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithm3DES), CCOptions(kCCOptionPKCS7Padding),
                             desKey, desKey.count, iv, key, key.count, &output, size, &written)
        guard status == kCCSuccess else { throw PKCS12Writer.Failure.unsupportedKey }
        
        let parameters = DERFields.seq(DERFields.octets(salt), DERFields.integer(rounds))
        let algorithm = DERFields.seq(DERFields.oid([1,2,840,113549,1,12,1,3]), parameters)
        return DERFields.seq(algorithm, DERFields.octets(Array(output.prefix(written))))
    }
    
    static func digest(_ bytes: [UInt8], password: [UInt8], salt: [UInt8], rounds: Int) -> [UInt8] {
        let key = derive(3, password, salt, rounds, count: Int(CC_SHA1_DIGEST_LENGTH))
        var mac = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1), key, key.count, bytes, bytes.count, &mac)
        
        return DERFields.seq(DERFields.seq(DERFields.oid([1,3,14,3,2,26]), DERFields.field(5, [])), DERFields.octets(mac))
    }
    
    private static func derive(_ id: UInt8, _ password: [UInt8], _ salt: [UInt8], _ rounds: Int, count: Int) -> [UInt8] {
        func expand(_ bytes: [UInt8]) -> [UInt8] {
            (0..<((bytes.count + 63) / 64 * 64)).map { bytes[$0 % bytes.count] }
        }
        var input = expand(salt) + expand(password)
        var result = [UInt8]()
        
        while result.count < count {
            var block = [UInt8](repeating: id, count: 64) + input
            for _ in 0..<rounds { block = sha1(block) }
            result += block
            
            for start in stride(from: 0, to: input.count, by: 64) {
                var carry = 1
                for i in (0..<64).reversed() {
                    carry += Int(input[start + i]) + Int(block[i % block.count])
                    input[start + i] = UInt8(truncatingIfNeeded: carry)
                    carry >>= 8
                }
            }
        }
        return Array(result.prefix(count))
    }
    
    private static func sha1(_ bytes: [UInt8]) -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        CC_SHA1(bytes, CC_LONG(bytes.count), &digest)
        
        return digest
    }
}
#endif
