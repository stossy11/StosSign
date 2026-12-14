//
//  CertificateParser.swift
//  StosSign
//
//  Created by Stossy11 on 09/12/2025.
//

import Foundation

#if canImport(X509)
import X509
typealias X509Certificate = X509.Certificate

public class CertificateParser {
    public static func parseCerts(_ cert: Data) -> (String, String)? {
        let bytes = [UInt8](cert)
        
        let certificate: X509.Certificate
        
        
        
        if let certDer = try? X509.Certificate(derEncoded: bytes) {
            certificate = certDer
        } else if let pemString = String(data: cert, encoding: .utf8),
                  let certPem = try? X509.Certificate(pemEncoded: pemString) {
            certificate = certPem
        } else {
            return nil
        }
        
        let serial = certificate.serialNumber.bytes
            .map { String(format: "%02X", $0) }
            .joined()
        
        let commonName = String(describing: certificate.subject[1])
        
        return (commonName, serial)
    }
}
#elseif canImport(Security)
import SwiftASN1
import Security

public class CertificateParser {
    public static func parseCerts(_ cert: Data) -> (String, String)? {
        let der: Data
        if cert.first == 0x30 {
            der = cert
        } else {
            guard let text = String(data: cert, encoding: .utf8),
                  let pem = try? PEMDocument(pemString: text),
                  pem.discriminator == "CERTIFICATE" else { return nil }
            der = Data(pem.derBytes)
        }
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData),
              let serial = SecCertificateCopySerialNumberData(certificate, nil) as Data? else { return nil }
        var name: CFString?
        guard SecCertificateCopyCommonName(certificate, &name) == errSecSuccess, let name else { return nil }
        return (name as String, serial.map { String(format: "%02X", $0) }.joined())
    }
}
#else
#error("CertificateParser requires X509 or Apple Security.")
#endif
