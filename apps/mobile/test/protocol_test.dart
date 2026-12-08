import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:lmu_mobile/src/protocol.dart';

Map<String, dynamic> loadVector() {
  final file = File('../../vectors/protocol-v1.json');
  return jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
}

ChallengeData altered(
  ChallengeData base, {
  String? challengeId,
  String? deviceId,
  int? issuedAt,
}) {
  return ChallengeData(
    protocolVersion: base.protocolVersion,
    challengeId: challengeId ?? base.challengeId,
    transcriptB64: base.transcriptB64,
    hostId: base.hostId,
    deviceId: deviceId ?? base.deviceId,
    purpose: base.purpose,
    target: base.target,
    issuedAt: issuedAt ?? base.issuedAt,
    expiresAt: base.expiresAt,
    signatureAlgorithm: base.signatureAlgorithm,
  );
}

void main() {
  test('decodes the shared transcript and derives the device id', () {
    final vector = loadVector();
    final bytes = Uint8List.fromList(
      <int>[
        for (var index = 0; index < vector['transcript_hex'].length; index += 2)
          int.parse(
            vector['transcript_hex'].substring(index, index + 2),
            radix: 16,
          ),
      ],
    );
    final transcript = Transcript.decode(bytes);
    expect(transcript.version, 1);
    expect(transcript.deviceId, vector['device_id']);
    expect(transcript.target, vector['target']);
    expect(transcript.issuedAt, vector['issued_at']);
    expect(transcript.expiresAt, vector['expires_at']);
    expect(transcript.hostIdHex, vector['host_id_hex']);
    expect(hexEncode(transcript.nonce), vector['nonce_hex']);
    expect(deviceIdForPublicKey(decodeBase64Url(vector['public_key_b64'])),
        vector['device_id']);
  });

  test('validates every link before signing', () {
    final vector = loadVector();
    final transcript = Uint8List.fromList(<int>[
      for (var index = 0; index < vector['transcript_hex'].length; index += 2)
        int.parse(vector['transcript_hex'].substring(index, index + 2), radix: 16),
    ]);
    final nonce = Transcript.decode(transcript).nonce;
    final data = ChallengeData(
      protocolVersion: 1,
      challengeId: encodeBase64Url(nonce),
      transcriptB64: encodeBase64Url(transcript),
      hostId: vector['host_id_hex'],
      deviceId: vector['device_id'],
      purpose: 'unlock',
      target: vector['target'],
      issuedAt: vector['issued_at'],
      expiresAt: vector['expires_at'],
      signatureAlgorithm: signatureAlgorithm,
    );
    final validated = validateChallenge(
      data,
      expectedHostId: vector['host_id_hex'],
      expectedDeviceId: vector['device_id'],
      expectedTarget: vector['target'],
      nowSeconds: 1700000010,
    );
    expect(validated.transcriptBytes, transcript);

    expect(
      () => validateChallenge(
        data,
        expectedHostId: List.filled(16, '00').join(),
        expectedDeviceId: vector['device_id'],
        expectedTarget: vector['target'],
        nowSeconds: 1700000010,
      ),
      throwsA(isA<ProtocolException>()),
    );
    expect(
      () => validateChallenge(
        data,
        expectedHostId: vector['host_id_hex'],
        expectedDeviceId: vector['device_id'],
        expectedTarget: 'autre-cible',
        nowSeconds: 1700000010,
      ),
      throwsA(isA<ProtocolException>()),
    );
    expect(
      () => validateChallenge(
        data,
        expectedHostId: vector['host_id_hex'],
        expectedDeviceId: vector['device_id'],
        expectedTarget: vector['target'],
        nowSeconds: 1700000031,
      ),
      throwsA(isA<ProtocolException>()),
    );
    expect(
      () => validateChallenge(
        altered(data, deviceId: 'dev_autre'),
        expectedHostId: vector['host_id_hex'],
        expectedDeviceId: vector['device_id'],
        expectedTarget: vector['target'],
        nowSeconds: 1700000010,
      ),
      throwsA(isA<ProtocolException>()),
    );
    expect(
      () => validateChallenge(
        altered(data, issuedAt: data.issuedAt + 1),
        expectedHostId: vector['host_id_hex'],
        expectedDeviceId: vector['device_id'],
        expectedTarget: vector['target'],
        nowSeconds: 1700000010,
      ),
      throwsA(isA<ProtocolException>()),
    );
    expect(
      () => validateChallenge(
        altered(data, challengeId: encodeBase64Url(Uint8List(32))),
        expectedHostId: vector['host_id_hex'],
        expectedDeviceId: vector['device_id'],
        expectedTarget: vector['target'],
        nowSeconds: 1700000010,
      ),
      throwsA(isA<ProtocolException>()),
    );
  });

  test('rejects malformed transcripts and fingerprints', () {
    expect(
      () => Transcript.decode(Uint8List.fromList(<int>[1, 2, 3])),
      throwsA(isA<ProtocolException>()),
    );
    expect(parseFingerprint('ab' * 32).length, 32);
    expect(
      () => parseFingerprint('pas une empreinte'),
      throwsA(isA<ProtocolException>()),
    );
  });
}
