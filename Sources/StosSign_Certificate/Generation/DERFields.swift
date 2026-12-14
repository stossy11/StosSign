//
//  DERFields.swift
//  StosSign
//
//  Created by Stossy11 on 14/12/2026.
//


// DER encoding shared by the CSR and PKCS#12 writers.
enum DERFields {
    static func digits(_ n: Int, base: Int) -> [UInt8] {
        var value = n, result = [UInt8]()
        
        repeat { result.append(UInt8(value % base)); value /= base } while value > 0
        
        return result.reversed()
    }
    
    static func field(_ tag: UInt8, _ value: [UInt8]) -> [UInt8] {
        let length = digits(value.count, base: 256)
        
        return [tag] + (value.count < 128 ? length : [128 + UInt8(length.count)] + length) + value
    }
    
    static func seq(_ parts: [UInt8]...) -> [UInt8] { field(48, parts.flatMap { $0 }) }
    
    static func octets(_ b: [UInt8]) -> [UInt8] { field(4, b) }
    
    static func integer(_ n: Int) -> [UInt8] {
        let b = digits(n, base: 256)
        return field(2, b[0] >= 128 ? [0] + b : b)
    }
    
    static func oid(_ arcs: [Int]) -> [UInt8] {
        let values = [40 * arcs[0] + arcs[1]] + arcs.dropFirst(2)
        var encoded = [UInt8]()
        
        for value in values {
            var b = digits(value, base: 128)
            for i in 0..<(b.count - 1) { b[i] |= 128 }
            
            encoded += b
        }
        
        return field(6, encoded)
    }
}
