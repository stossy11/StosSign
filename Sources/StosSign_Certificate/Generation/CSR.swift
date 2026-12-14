//
//  CSR.swift
//  StosSign
//
//  Created by Stossy11 on 09/12/2025.
//

import Foundation
import SwiftASN1

#if canImport(X509) && canImport(_CryptoExtras)
import X509
import _CryptoExtras

public class CSR {
    public static func generateCSR() throws -> (data: Data?, pkey: Data?) {
        let subject = try DistinguishedName([
            .init(type: .NameAttributes.commonName, utf8String: "StosSign"),
            .init(type: .NameAttributes.organizationName, utf8String: "StosSign"),
            .init(type: .NameAttributes.countryName, printableString: "US"),
            .init(type: .NameAttributes.stateOrProvinceName, utf8String: "CA"),
            .init(type: .NameAttributes.localityName, utf8String: "Los Angeles"),
        ])
        
        let privateKey = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        
        let privateKeyCertificate = X509.Certificate.PrivateKey(privateKey)
        let extensions = try X509.Certificate.Extensions {
            //SubjectAlternativeNames([.dnsName("YOUR_DNS_NAME")])
        }
        let extensionRequest = ExtensionRequest(extensions: extensions)
        let attributes = try CertificateSigningRequest.Attributes(
            [.init(extensionRequest)]
        )
        let csr = try CertificateSigningRequest(version: .v1, subject: subject, privateKey: privateKeyCertificate, attributes: attributes, signatureAlgorithm: .sha256WithRSAEncryption)
        
        if !csr.publicKey.isValidSignature(csr.signature, for: csr) {
            throw NSError(domain: "StosSign_CSR", code: 1)
        }
        
        let csrBytex = try csr.serializeAsPEM(discriminator: CertificateSigningRequest.defaultPEMDiscriminator).pemString
        
        let csrData = csrBytex.data(using: .utf8)
        
        return (data: csrData, pkey: privateKey.pemRepresentation.data(using: .utf8))
    }
}
#elseif canImport(Security)
import Security

public class CSR {
    public static func generateCSR() throws -> (data: Data?, pkey: Data?) {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048]
        var error: Unmanaged<CFError>?
        func failure() -> Error {
            if let detail = error?.takeRetainedValue() { return detail }
            return NSError(domain: "StosSign_CSR", code: 1)
        }
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let publicKey = SecKeyCopyPublicKey(key),
              let publicDER = SecKeyCopyExternalRepresentation(publicKey, &error) as Data?,
              let privateDER = SecKeyCopyExternalRepresentation(key, &error) as Data? else { throw failure() }

        typealias D = DERFields
        func name(_ id: Int, _ text: String, printable: Bool = false) -> [UInt8] {
            D.field(0x31, D.seq(D.oid([2,5,4,id]), D.field(printable ? 0x13 : 0x0C, Array(text.utf8))))
        }
        let subject = D.seq(name(3, "StosSign"), name(10, "StosSign"), name(6, "US", printable: true),
                            name(8, "CA"), name(7, "Los Angeles"))
        let rsa = [1,2,840,113549,1,1]
        func algorithm(_ id: [Int]) -> [UInt8] { D.seq(D.oid(id), D.field(5, [])) }
        func bitString(_ data: Data) -> [UInt8] { D.field(3, [0] + data) }
        let spki = D.seq(algorithm(rsa + [1]), bitString(publicDER))
        // Preserve the original request's extensionRequest containing an empty Extensions sequence.
        let extensionRequest = D.seq(D.oid([1,2,840,113549,1,9,14]), D.field(0x31, D.seq()))
        let info = D.seq(D.integer(0), subject, spki, D.field(0xA0, extensionRequest))
        let message = Data(info) as CFData
        let signingAlgorithm = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256
        guard let signature = SecKeyCreateSignature(key, signingAlgorithm, message, &error),
              SecKeyVerifySignature(publicKey, signingAlgorithm, message, signature, &error) else { throw failure() }
        let request = D.seq(info, algorithm(rsa + [11]), bitString(signature as Data))
        func pem(_ type: String, _ der: [UInt8]) -> Data {
            Data(PEMDocument(type: type, derBytes: der).pemString.utf8)
        }
        return (pem("CERTIFICATE REQUEST", request), pem("RSA PRIVATE KEY", Array(privateDER)))
    }
}
#else
#error("CSR requires X509 and _CryptoExtras, or Apple Security.")
#endif
