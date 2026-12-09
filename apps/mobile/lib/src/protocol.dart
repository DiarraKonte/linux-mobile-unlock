import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// Erreur de protocole. Une telle erreur arrête le parcours avant signature.
class ProtocolException implements Exception {
  const ProtocolException(this.message);

  final String message;

  @override
  String toString() => 'Protocole : $message';
}

const int protocolVersion = 1;
const int purposeUnlock = 1;
const String signatureAlgorithm = 'ECDSA_P256_SHA256_DER';
const List<int> transcriptMagic = <int>[0x4c, 0x4d, 0x55, 0x00];

class _Reader {
  _Reader(this.bytes);

  final Uint8List bytes;
  int offset = 0;

  int u8() {
    if (offset + 1 > bytes.length) {
      throw const ProtocolException('transcript tronqué');
    }
    return bytes[offset++];
  }

  int u16() {
    if (offset + 2 > bytes.length) {
      throw const ProtocolException('transcript tronqué');
    }
    final value = (bytes[offset] << 8) | bytes[offset + 1];
    offset += 2;
    return value;
  }

  int u64() {
    if (offset + 8 > bytes.length) {
      throw const ProtocolException('transcript tronqué');
    }
    var value = 0;
    for (var index = 0; index < 8; index++) {
      value = (value << 8) | bytes[offset + index];
    }
    offset += 8;
    return value;
  }

  Uint8List take(int length) {
    if (length < 0 || offset + length > bytes.length) {
      throw const ProtocolException('transcript tronqué');
    }
    final result = Uint8List.sublistView(bytes, offset, offset + length);
    offset += length;
    return result;
  }

  String readAscii(int length) {
    try {
      return ascii.decode(take(length), allowInvalid: false);
    } on FormatException {
      throw const ProtocolException('champ ASCII invalide');
    }
  }
}

/// Le transcript binaire du jalon 1, décodé sans réinterprétation du JSON.
class Transcript {
  const Transcript({
    required this.version,
    required this.purpose,
    required this.hostId,
    required this.deviceId,
    required this.target,
    required this.nonce,
    required this.issuedAt,
    required this.expiresAt,
  });

  final int version;
  final int purpose;
  final Uint8List hostId;
  final String deviceId;
  final String target;
  final Uint8List nonce;
  final int issuedAt;
  final int expiresAt;

  String get hostIdHex => hexEncode(hostId);

  factory Transcript.decode(Uint8List bytes) {
    final reader = _Reader(bytes);
    final magic = reader.take(4);
    if (!_sameBytes(magic, transcriptMagic)) {
      throw const ProtocolException('magic transcript invalide');
    }
    final version = reader.u16();
    final purpose = reader.u8();
    if (version != protocolVersion) {
      throw ProtocolException('version non supportée : $version');
    }
    if (purpose != purposeUnlock) {
      throw ProtocolException('opération non supportée : $purpose');
    }
    final hostId = Uint8List.fromList(reader.take(16));
    final deviceId = reader.readAscii(reader.u8());
    final target = reader.readAscii(reader.u8());
    final nonce = Uint8List.fromList(reader.take(32));
    final issuedAt = reader.u64();
    final expiresAt = reader.u64();
    if (reader.offset != bytes.length) {
      throw const ProtocolException('octets en trop dans le transcript');
    }
    if (deviceId.isEmpty || deviceId.length > 64) {
      throw const ProtocolException('device_id hors bornes');
    }
    if (target.isEmpty || target.length > 64) {
      throw const ProtocolException('cible hors bornes');
    }
    if (issuedAt == 0 || expiresAt <= issuedAt) {
      throw const ProtocolException('validité temporelle incohérente');
    }
    return Transcript(
      version: version,
      purpose: purpose,
      hostId: hostId,
      deviceId: deviceId,
      target: target,
      nonce: nonce,
      issuedAt: issuedAt,
      expiresAt: expiresAt,
    );
  }
}

/// Réponse JSON du service, avant validation du transcript.
class ChallengeData {
  const ChallengeData({
    required this.protocolVersion,
    required this.challengeId,
    required this.transcriptB64,
    required this.hostId,
    required this.deviceId,
    required this.purpose,
    required this.target,
    required this.issuedAt,
    required this.expiresAt,
    required this.signatureAlgorithm,
  });

  final int protocolVersion;
  final String challengeId;
  final String transcriptB64;
  final String hostId;
  final String deviceId;
  final String purpose;
  final String target;
  final int issuedAt;
  final int expiresAt;
  final String signatureAlgorithm;

  factory ChallengeData.fromJson(Map<String, dynamic> json) {
    int integer(String key) {
      final value = json[key];
      if (value is int) return value;
      if (value is num) return value.toInt();
      throw ProtocolException('champ $key manquant ou invalide');
    }

    String text(String key) {
      final value = json[key];
      if (value is String && value.isNotEmpty) return value;
      throw ProtocolException('champ $key manquant ou invalide');
    }

    return ChallengeData(
      protocolVersion: integer('protocol_version'),
      challengeId: text('challenge_id'),
      transcriptB64: text('transcript_b64'),
      hostId: text('host_id'),
      deviceId: text('device_id'),
      purpose: text('purpose'),
      target: text('target'),
      issuedAt: integer('issued_at'),
      expiresAt: integer('expires_at'),
      signatureAlgorithm: text('signature_algorithm'),
    );
  }
}

class ValidatedChallenge {
  const ValidatedChallenge({
    required this.data,
    required this.transcript,
    required this.transcriptBytes,
  });

  final ChallengeData data;
  final Transcript transcript;
  final Uint8List transcriptBytes;
}

/// Vérifie tous les liens avant toute signature. Le JSON ne fait que
/// transporter les métadonnées ; la vérité est dans les octets du transcript.
ValidatedChallenge validateChallenge(
  ChallengeData data, {
  required String expectedHostId,
  required String expectedDeviceId,
  required String expectedTarget,
  required int nowSeconds,
}) {
  if (data.protocolVersion != protocolVersion) {
    throw const ProtocolException('version JSON incohérente');
  }
  if (data.purpose != 'unlock') {
    throw const ProtocolException('opération différente de unlock');
  }
  if (data.signatureAlgorithm != signatureAlgorithm) {
    throw const ProtocolException('algorithme de signature inattendu');
  }
  if (normalizeHex(data.hostId) != normalizeHex(expectedHostId)) {
    throw const ProtocolException('PC différent de celui configuré');
  }
  if (data.deviceId != expectedDeviceId) {
    throw const ProtocolException('challenge destiné à un autre téléphone');
  }
  if (data.target != expectedTarget) {
    throw const ProtocolException('cible différente de celle demandée');
  }

  final transcriptBytes = decodeBase64Url(data.transcriptB64);
  final transcript = Transcript.decode(transcriptBytes);
  if (transcript.hostIdHex != normalizeHex(expectedHostId)) {
    throw const ProtocolException('host_id du transcript incohérent');
  }
  if (transcript.deviceId != expectedDeviceId) {
    throw const ProtocolException('device_id du transcript incohérent');
  }
  if (transcript.target != expectedTarget) {
    throw const ProtocolException('cible du transcript incohérente');
  }
  if (transcript.issuedAt != data.issuedAt ||
      transcript.expiresAt != data.expiresAt) {
    throw const ProtocolException('dates JSON différentes du transcript');
  }
  if (data.challengeId != encodeBase64Url(transcript.nonce)) {
    throw const ProtocolException('challenge_id différent du nonce');
  }
  if (data.expiresAt <= nowSeconds) {
    throw const ProtocolException('challenge expiré');
  }
  if (data.issuedAt > nowSeconds + 60) {
    throw const ProtocolException('challenge émis dans le futur');
  }
  if (data.expiresAt - data.issuedAt > 300) {
    throw const ProtocolException('durée de challenge anormale');
  }
  return ValidatedChallenge(
    data: data,
    transcript: transcript,
    transcriptBytes: transcriptBytes,
  );
}

String deviceIdForPublicKey(Uint8List publicKey) {
  if (publicKey.length != 65 || publicKey[0] != 0x04) {
    throw const ProtocolException('clé publique SEC1 non compressée attendue');
  }
  final digest = sha256.convert(publicKey).bytes;
  return 'dev_${hexEncode(digest.sublist(0, 8))}';
}

Uint8List decodeBase64Url(String value) {
  try {
    return base64Url.decode(base64Url.normalize(value));
  } on FormatException {
    throw const ProtocolException('base64url invalide');
  }
}

String encodeBase64Url(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

String hexEncode(List<int> bytes) =>
    bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

String normalizeHex(String value) => value.toLowerCase().replaceAll(':', '');

Uint8List parseFingerprint(String value) {
  final compact = value.replaceAll(RegExp(r'[:\- ]'), '');
  if (compact.length != 64 || !RegExp(r'^[0-9a-fA-F]+$').hasMatch(compact)) {
    throw const ProtocolException(
      'empreinte attendue : 64 caractères hexadécimaux',
    );
  }
  final result = Uint8List(32);
  for (var index = 0; index < 32; index++) {
    result[index] = int.parse(compact.substring(index * 2, index * 2 + 2), radix: 16);
  }
  return result;
}

bool _sameBytes(List<int> left, List<int> right) {
  if (left.length != right.length) return false;
  for (var index = 0; index < left.length; index++) {
    if (left[index] != right[index]) return false;
  }
  return true;
}
