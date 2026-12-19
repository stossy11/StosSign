// swift-tools-version: 5.5
import PackageDescription

var packages: [Package.Dependency] = [
    .package(url: "https://github.com/apple/swift-asn1.git", from: "1.1.0"),
    .package(url: "https://github.com/attaswift/BigInt.git", from: "5.4.0"),
]

var commonDependencies: [Target.Dependency] = []
var certificateDependencies: [Target.Dependency] = [
    "StosSign_Common", "StosSign_API",
    .product(name: "SwiftASN1", package: "swift-asn1"),
]
var authDependencies: [Target.Dependency] = [
    "StosSign_API", "StosSign_Common",
    .product(name: "BigInt", package: "BigInt"),
]

#if !canImport(Security) || !canImport(CryptoKit) || !canImport(Darwin)
packages += [
    .package(url: "https://github.com/apple/swift-crypto.git", "1.0.0"..<"5.0.0"),
    .package(url: "https://github.com/apple/swift-certificates.git", from: "1.0.0"),
    .package(url: "https://github.com/krzyzanowskim/CryptoSwift.git", from: "1.9.0"),
]
let portableCrypto: [Target.Dependency] = [
    .product(name: "Crypto", package: "swift-crypto"),
    .product(name: "X509", package: "swift-certificates"),
]
certificateDependencies += portableCrypto + [
    .product(name: "_CryptoExtras", package: "swift-crypto"),
]
authDependencies += portableCrypto
commonDependencies += [.product(name: "CryptoSwift", package: "CryptoSwift")]
#endif

let package = Package(
    name: "StosSign",
    platforms: [.iOS(.v14), .macOS(.v11)],
    products: [
        .library(name: "StosSign", targets: ["StosSign"]),
        .library(name: "StosSign_API", targets: ["StosSign_API"]),
        .library(name: "StosSign_Certificate", targets: ["StosSign_Certificate"]),
        .library(name: "StosSign_Auth", targets: ["StosSign_Auth"]),
        .library(name: "StosSign_CodeSign", targets: ["StosSign_CodeSign"]),
        .library(name: "StosSign_Common", targets: ["StosSign_Common"]),
        .library(name: "StosSign_Anisette", targets: ["StosSign_Anisette"]),
    ],
    dependencies: packages,
    targets: [
        .target(name: "StosSign", dependencies: [
            "StosSign_Certificate", "StosSign_Auth", "StosSign_API",
            "StosSign_CodeSign", "StosSign_Common",
        ]),
        .target(name: "StosSign_Certificate", dependencies: certificateDependencies),
        .target(name: "StosSign_API", dependencies: ["StosSign_Common"]),
        .target(name: "StosSign_Auth", dependencies: authDependencies),
        .target(name: "StosSign_Anisette", dependencies: authDependencies),
        .target(name: "StosSign_CodeSign"),
        .target(name: "StosSign_Common", dependencies: commonDependencies),
    ]
)
