// Vérification CryptoKit des vecteurs partagés avec Rust.
// Exécution macOS : swift apps/mobile/ios/tests/verify_vectors.swift
// Ce script ne remplace pas un test sur iPhone ; il vérifie le format et la
// signature avec la même API P-256 que l'application.

import CryptoKit
import Foundation

func base64URL(_ value: String) throws -> Data {
  var text = value.replacingOccurrences(of: "-", with: "+")
    .replacingOccurrences(of: "_", with: "/")
  while text.count % 4 != 0 { text += "=" }
  guard let data = Data(base64Encoded: text) else {
    throw NSError(domain: "vectors", code: 1)
  }
  return data
}

func hex(_ data: Data) -> String {
  data.map { String(format: "%02x", $0) }.joined()
}

var root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
while !FileManager.default.fileExists(
  atPath: root.appendingPathComponent("vectors/protocol-v1.json").path
) {
  let parent = root.deletingLastPathComponent()
  if parent.path == root.path { fatalError("vectors introuvables") }
  root = parent
}

let file = root.appendingPathComponent("vectors/protocol-v1.json")
let object = try JSONSerialization.jsonObject(with: Data(contentsOf: file))
guard let vector = object as? [String: Any],
  let transcriptHex = vector["transcript_hex"] as? String,
  let publicKeyB64 = vector["public_key_b64"] as? String,
  let signatureB64 = vector["signature_b64"] as? String,
  let expectedDevice = vector["device_id"] as? String,
  let expectedHost = vector["host_id_hex"] as? String,
  let expectedTarget = vector["target"] as? String
else {
  fatalError("vecteur JSON incomplet")
}

guard transcriptHex.count % 2 == 0 else { fatalError("hex transcript invalide") }
var transcript = Data()
var index = transcriptHex.startIndex
while index < transcriptHex.endIndex {
  let next = transcriptHex.index(index, offsetBy: 2)
  guard let byte = UInt8(transcriptHex[index..<next], radix: 16) else {
    fatalError("hex transcript invalide")
  }
  transcript.append(byte)
  index = next
}

// 7 octets d'en-tête + 16 host_id + 1+20 device_id + 1+11 target
// + 32 nonce + 8+8 dates = 104 octets pour ce vecteur fixe.
guard transcript.count == 104 else { fatalError("taille transcript inattendue") }
guard transcript[0..<4] == Data([0x4c, 0x4d, 0x55, 0x00]) else {
  fatalError("magic invalide")
}
let host = transcript[7..<23]
guard hex(host) == expectedHost else { fatalError("host_id incohérent") }

let deviceLength = Int(transcript[23])
let deviceStart = 24
let device = String(
  data: transcript[deviceStart..<(deviceStart + deviceLength)],
  encoding: .utf8
)
guard device == expectedDevice else { fatalError("device_id incohérent") }

let targetLength = Int(transcript[24 + deviceLength])
let targetStart = 25 + deviceLength
let target = String(
  data: transcript[targetStart..<(targetStart + targetLength)],
  encoding: .utf8
)
guard target == expectedTarget else { fatalError("cible incohérente") }

let publicData = try base64URL(publicKeyB64)
guard publicData.count == 65, publicData.first == 0x04 else {
  fatalError("clé publique SEC1 non compressée attendue")
}
// Le format partagé est SEC1 non compressé (65 octets, préfixe 04).
// CryptoKit nomme ce format x9.63 ; rawRepresentation attend 64 octets x||y.
let publicKey = try P256.Signing.PublicKey(x963Representation: publicData)
let digest = SHA256.hash(data: publicData)
let derivedDevice = "dev_" + hex(Data(digest).prefix(8))
guard derivedDevice == expectedDevice else { fatalError("device_id dérivé faux") }

let signature = try P256.Signing.ECDSASignature(
  derRepresentation: try base64URL(signatureB64)
)
guard publicKey.isValidSignature(signature, for: transcript) else {
  fatalError("signature du vecteur invalide")
}
var tampered = transcript
tampered[30] ^= 0x01
guard !publicKey.isValidSignature(signature, for: tampered) else {
  fatalError("une signature valide ne doit pas couvrir un transcript modifié")
}

print("OK vecteurs P-256 : transcript, clé publique, device_id et signature")
