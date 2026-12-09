import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'protocol.dart';

const int pairingVersion = 1;
const int pairingPurpose = 2;
const List<int> pairingMagic = <int>[0x4c, 0x4d, 0x55, 0x50];

/// Contenu du QR. Le secret ne doit jamais être journalisé.
class PairingQr {
  const PairingQr({
    required this.host,
    required this.port,
    required this.hostId,
    required this.fingerprint,
    required this.name,
    required this.pairingId,
    required this.secret,
  });

  final String host;
  final int port;
  final String hostId;
  final String fingerprint;
  final String name;
  final String pairingId;
  final String secret;

  static PairingQr parse(String raw) {
    final uri = Uri.tryParse(raw.trim());
    if (uri == null || uri.scheme != 'lmu' || uri.host != 'pair') {
      throw const ProtocolException('QR d\'association Linux Mobile Unlock attendu');
    }
    final query = uri.queryParameters;
    if (query['v'] != '1') {
      throw const ProtocolException('version d\'association non supportée');
    }
    final host = query['host']?.trim() ?? '';
    final port = int.tryParse(query['port'] ?? '');
    final hostId = normalizeHex(query['host_id'] ?? '');
    final fingerprint = normalizeHex(query['fp'] ?? '');
    final name = query['name']?.trim() ?? '';
    final pairingId = query['pairing_id'] ?? '';
    final secret = query['secret'] ?? '';

    if (host.isEmpty || host.contains('://')) {
      throw const ProtocolException('adresse du PC invalide dans le QR');
    }
    if (port == null || port < 1 || port > 65535) {
      throw const ProtocolException('port invalide dans le QR');
    }
    if (!RegExp(r'^[0-9a-f]{32}$').hasMatch(hostId)) {
      throw const ProtocolException('host_id invalide dans le QR');
    }
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(fingerprint)) {
      throw const ProtocolException('empreinte TLS invalide dans le QR');
    }
    if (name.isEmpty || utf8.encode(name).length > 64) {
      throw const ProtocolException('nom du PC invalide dans le QR');
    }
    if (decodeBase64Url(pairingId).length != 16) {
      throw const ProtocolException('identifiant d\'association invalide');
    }
    if (decodeBase64Url(secret).length != 32) {
      throw const ProtocolException('secret d\'association invalide');
    }
    return PairingQr(
      host: host,
      port: port,
      hostId: hostId,
      fingerprint: fingerprint,
      name: name,
      pairingId: pairingId,
      secret: secret,
    );
  }

  Uint8List get secretBytes => decodeBase64Url(secret);
  Uint8List get pairingIdBytes => decodeBase64Url(pairingId);
  Uint8List get fingerprintBytes => parseFingerprint(fingerprint);
}

/// Message signé par la Secure Enclave pendant l'association.
class PairingTranscript {
  const PairingTranscript({
    required this.hostId,
    required this.pairingId,
    required this.secretHash,
    required this.publicKey,
    required this.deviceName,
    required this.issuedAt,
    required this.expiresAt,
  });

  final Uint8List hostId;
  final Uint8List pairingId;
  final Uint8List secretHash;
  final Uint8List publicKey;
  final String deviceName;
  final int issuedAt;
  final int expiresAt;

  Uint8List encode() {
    if (hostId.length != 16 ||
        pairingId.length != 16 ||
        secretHash.length != 32 ||
        publicKey.length != 65 ||
        publicKey[0] != 0x04) {
      throw const ProtocolException('champs d\'association invalides');
    }
    final name = utf8.encode(deviceName);
    if (name.isEmpty || name.length > 64) {
      throw const ProtocolException('nom de l\'iPhone invalide');
    }
    final out = BytesBuilder(copy: false);
    out.add(pairingMagic);
    out.add(<int>[(pairingVersion >> 8) & 0xff, pairingVersion & 0xff]);
    out.addByte(pairingPurpose);
    out.add(hostId);
    out.add(pairingId);
    out.add(secretHash);
    out.add(publicKey);
    out.addByte(name.length);
    out.add(name);
    out.add(_u64(issuedAt));
    out.add(_u64(expiresAt));
    return out.toBytes();
  }
}

Uint8List pairingSecretHash(Uint8List secret) =>
    Uint8List.fromList(sha256.convert(secret).bytes);

Uint8List _u64(int value) {
  final data = ByteData(8);
  data.setUint64(0, value, Endian.big);
  return data.buffer.asUint8List();
}

/// PC mémorisé localement. Aucun secret d'association n'est conservé.
class PairedPc {
  const PairedPc({
    required this.name,
    required this.host,
    required this.port,
    required this.hostId,
    required this.fingerprint,
    required this.pairedAt,
  });

  final String name;
  final String host;
  final int port;
  final String hostId;
  final String fingerprint;
  final int pairedAt;

  String get address => '$host:$port';

  Map<String, dynamic> toJson() => <String, dynamic>{
        'name': name,
        'host': host,
        'port': port,
        'host_id': hostId,
        'fingerprint': fingerprint,
        'paired_at': pairedAt,
      };

  static PairedPc fromJson(Map<String, dynamic> json) {
    final name = json['name'];
    final host = json['host'];
    final port = json['port'];
    final hostId = json['host_id'];
    final fingerprint = json['fingerprint'];
    final pairedAt = json['paired_at'];
    if (name is! String ||
        host is! String ||
        port is! int ||
        hostId is! String ||
        fingerprint is! String ||
        pairedAt is! int) {
      throw const ProtocolException('PC mémorisé invalide');
    }
    final normalizedHost = host.trim();
    final normalizedHostId = normalizeHex(hostId);
    final normalizedFingerprint = normalizeHex(fingerprint);
    if (name.isEmpty ||
        utf8.encode(name).length > 64 ||
        normalizedHost.isEmpty ||
        normalizedHost.contains('://') ||
        port < 1 ||
        port > 65535 ||
        !RegExp(r'^[0-9a-f]{32}$').hasMatch(normalizedHostId) ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(normalizedFingerprint)) {
      throw const ProtocolException('PC mémorisé invalide');
    }
    return PairedPc(
      name: name,
      host: normalizedHost,
      port: port,
      hostId: normalizedHostId,
      fingerprint: normalizedFingerprint,
      pairedAt: pairedAt,
    );
  }
}

class PairedPcStore {
  static const _key = 'paired_pcs_v1';

  Future<List<PairedPc>> load() async {
    final preferences = await SharedPreferences.getInstance();
    final raw = preferences.getString(_key);
    if (raw == null || raw.isEmpty) return <PairedPc>[];
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! List) return <PairedPc>[];
      final pcs = <PairedPc>[];
      for (final item in decoded) {
        if (item is! Map<String, dynamic>) continue;
        try {
          pcs.add(PairedPc.fromJson(item));
        } on ProtocolException {
          // Ignore une entrée corrompue, sans perdre les autres PC.
        }
      }
      return pcs;
    } on FormatException {
      return <PairedPc>[];
    }
  }

  Future<void> save(List<PairedPc> pcs) async {
    final preferences = await SharedPreferences.getInstance();
    await preferences.setString(
      _key,
      jsonEncode(pcs.map((pc) => pc.toJson()).toList(growable: false)),
    );
  }

  Future<List<PairedPc>> add(PairedPc pc) async {
    final pcs = await load();
    final withoutSame = pcs
        .where((existing) =>
            existing.hostId != pc.hostId ||
            existing.fingerprint != pc.fingerprint)
        .toList(growable: true);
    withoutSame.add(pc);
    await save(withoutSame);
    return withoutSame;
  }

  Future<List<PairedPc>> remove(PairedPc pc) async {
    final pcs = await load();
    final remaining = pcs
        .where((existing) =>
            existing.hostId != pc.hostId ||
            existing.fingerprint != pc.fingerprint)
        .toList(growable: false);
    await save(remaining);
    return remaining;
  }
}
