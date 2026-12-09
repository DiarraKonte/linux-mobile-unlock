import 'dart:typed_data';

import 'protocol.dart';

const int unlockVersion = 2;
const int unlockPurpose = 1;

class UnlockChallengeData {
  const UnlockChallengeData({
    required this.protocolVersion,
    required this.challengeId,
    required this.transcriptB64,
    required this.hostId,
    required this.hostName,
    required this.deviceId,
    required this.user,
    required this.lockId,
    required this.bootId,
    required this.issuedAt,
    required this.expiresAt,
    required this.signatureAlgorithm,
  });

  final int protocolVersion;
  final String challengeId;
  final String transcriptB64;
  final String hostId;
  final String hostName;
  final String deviceId;
  final String user;
  final String lockId;
  final String bootId;
  final int issuedAt;
  final int expiresAt;
  final String signatureAlgorithm;

  factory UnlockChallengeData.fromJson(Map<String, dynamic> json) {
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

    return UnlockChallengeData(
      protocolVersion: integer('protocol_version'),
      challengeId: text('challenge_id'),
      transcriptB64: text('transcript_b64'),
      hostId: text('host_id'),
      hostName: text('host_name'),
      deviceId: text('device_id'),
      user: text('user'),
      lockId: text('lock_id'),
      bootId: text('boot_id'),
      issuedAt: integer('issued_at'),
      expiresAt: integer('expires_at'),
      signatureAlgorithm: text('signature_algorithm'),
    );
  }
}

class UnlockTranscript {
  const UnlockTranscript({
    required this.hostId,
    required this.deviceId,
    required this.user,
    required this.lockId,
    required this.bootId,
    required this.nonce,
    required this.issuedAt,
    required this.expiresAt,
  });

  final Uint8List hostId;
  final String deviceId;
  final String user;
  final String lockId;
  final String bootId;
  final Uint8List nonce;
  final int issuedAt;
  final int expiresAt;

  String get hostIdHex => hexEncode(hostId);

  factory UnlockTranscript.decode(Uint8List bytes) {
    final reader = _Reader(bytes);
    final magic = reader.take(4);
    if (!_sameBytes(magic, transcriptMagic)) {
      throw const ProtocolException('magic du transcript de déverrouillage invalide');
    }
    final version = reader.u16();
    if (version != unlockVersion) {
      throw ProtocolException('version de déverrouillage non supportée : $version');
    }
    if (reader.u8() != unlockPurpose) {
      throw const ProtocolException('opération de déverrouillage invalide');
    }
    final hostId = Uint8List.fromList(reader.take(16));
    final deviceId = reader.string();
    final user = reader.string();
    final lockId = reader.string();
    final bootId = reader.string();
    final nonce = Uint8List.fromList(reader.take(32));
    final issuedAt = reader.u64();
    final expiresAt = reader.u64();
    if (reader.offset != bytes.length) {
      throw const ProtocolException('octets en trop dans le transcript de déverrouillage');
    }
    if (!RegExp(r'^[0-9a-z._-]{1,64}$').hasMatch(deviceId)) {
      throw const ProtocolException('device_id invalide dans le transcript');
    }
    if (!RegExp(r'^[0-9A-Za-z._-]{1,32}$').hasMatch(user)) {
      throw const ProtocolException('utilisateur invalide dans le transcript');
    }
    if (!RegExp(r'^[0-9a-f]{32}$').hasMatch(lockId)) {
      throw const ProtocolException('instance de verrouillage invalide');
    }
    if (!RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
        .hasMatch(bootId)) {
      throw const ProtocolException('boot_id invalide dans le transcript');
    }
    if (issuedAt == 0 || expiresAt <= issuedAt) {
      throw const ProtocolException('validité du déverrouillage incohérente');
    }
    return UnlockTranscript(
      hostId: hostId,
      deviceId: deviceId,
      user: user,
      lockId: lockId,
      bootId: bootId,
      nonce: nonce,
      issuedAt: issuedAt,
      expiresAt: expiresAt,
    );
  }
}

class ValidatedUnlock {
  const ValidatedUnlock({
    required this.data,
    required this.transcript,
    required this.transcriptBytes,
  });

  final UnlockChallengeData data;
  final UnlockTranscript transcript;
  final Uint8List transcriptBytes;
}

ValidatedUnlock validateUnlockChallenge(
  UnlockChallengeData data, {
  required String expectedHostId,
  required String expectedDeviceId,
  required int nowSeconds,
}) {
  if (data.protocolVersion != unlockVersion) {
    throw const ProtocolException('version JSON de déverrouillage incohérente');
  }
  if (data.signatureAlgorithm != signatureAlgorithm) {
    throw const ProtocolException('algorithme de signature inattendu');
  }
  if (normalizeHex(data.hostId) != normalizeHex(expectedHostId)) {
    throw const ProtocolException('PC différent de celui mémorisé');
  }
  if (data.deviceId != expectedDeviceId) {
    throw const ProtocolException('challenge destiné à un autre téléphone');
  }
  final transcriptBytes = decodeBase64Url(data.transcriptB64);
  final transcript = UnlockTranscript.decode(transcriptBytes);
  if (transcript.hostIdHex != normalizeHex(expectedHostId)) {
    throw const ProtocolException('host_id du transcript incohérent');
  }
  if (transcript.deviceId != expectedDeviceId) {
    throw const ProtocolException('device_id du transcript incohérent');
  }
  if (transcript.user != data.user ||
      transcript.lockId != data.lockId ||
      transcript.bootId != data.bootId) {
    throw const ProtocolException('contexte de verrouillage incohérent');
  }
  if (transcript.issuedAt != data.issuedAt ||
      transcript.expiresAt != data.expiresAt) {
    throw const ProtocolException('dates JSON différentes du transcript');
  }
  if (data.challengeId != encodeBase64Url(transcript.nonce)) {
    throw const ProtocolException('challenge_id différent du nonce');
  }
  if (data.expiresAt <= nowSeconds) {
    throw const ProtocolException('challenge de déverrouillage expiré');
  }
  if (data.issuedAt > nowSeconds + 60) {
    throw const ProtocolException('challenge émis dans le futur');
  }
  if (data.expiresAt - data.issuedAt > 300) {
    throw const ProtocolException('durée de challenge anormale');
  }
  return ValidatedUnlock(
    data: data,
    transcript: transcript,
    transcriptBytes: transcriptBytes,
  );
}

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

  String string() {
    final length = u8();
    try {
      return String.fromCharCodes(take(length));
    } on FormatException {
      throw const ProtocolException('champ texte invalide');
    }
  }
}

bool _sameBytes(List<int> left, List<int> right) {
  if (left.length != right.length) return false;
  for (var index = 0; index < left.length; index++) {
    if (left[index] != right[index]) return false;
  }
  return true;
}
