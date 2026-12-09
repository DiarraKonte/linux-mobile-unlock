import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:lmu_mobile/src/protocol.dart';
import 'package:lmu_mobile/src/unlock.dart';

const hostId = '00112233445566778899aabbccddeeff';
const deviceId = 'dev_0011223344556677';
const user = 'alice';
const lockId = '0123456789abcdef0123456789abcdef';
const bootId = '12345678-1234-1234-1234-123456789abc';

Uint8List u64(int value) {
  final data = ByteData(8);
  data.setUint64(0, value, Endian.big);
  return data.buffer.asUint8List();
}

Uint8List transcript({
  String host = hostId,
  String device = deviceId,
  String username = user,
  String lock = lockId,
  String boot = bootId,
  int issuedAt = 1000,
  int expiresAt = 1060,
  List<int>? nonce,
}) {
  final out = BytesBuilder(copy: false);
  out.add(transcriptMagic);
  out.add(<int>[0, 2]);
  out.addByte(1);
  out.add(hexDecode(host));
  out.addByte(device.length);
  out.add(utf8.encode(device));
  out.addByte(username.length);
  out.add(utf8.encode(username));
  out.addByte(lock.length);
  out.add(utf8.encode(lock));
  out.addByte(boot.length);
  out.add(utf8.encode(boot));
  out.add(nonce ?? List<int>.filled(32, 5));
  out.add(u64(issuedAt));
  out.add(u64(expiresAt));
  return out.toBytes();
}

UnlockChallengeData dataFor(
  Uint8List bytes, {
  String? challengeId,
  String host = hostId,
  String device = deviceId,
  String username = user,
  String lock = lockId,
  String boot = bootId,
  int issuedAt = 1000,
  int expiresAt = 1060,
}) {
  return UnlockChallengeData(
    protocolVersion: 2,
    challengeId: challengeId ?? encodeBase64Url(List<int>.filled(32, 5)),
    transcriptB64: encodeBase64Url(bytes),
    hostId: host,
    hostName: 'PC de test',
    deviceId: device,
    user: username,
    lockId: lock,
    bootId: boot,
    issuedAt: issuedAt,
    expiresAt: expiresAt,
    signatureAlgorithm: signatureAlgorithm,
  );
}

void main() {
  test('accepts a v2 transcript bound to host, device, user and lock', () {
    final bytes = transcript();
    final validated = validateUnlockChallenge(
      dataFor(bytes),
      expectedHostId: hostId,
      expectedDeviceId: deviceId,
      nowSeconds: 1010,
    );
    expect(validated.transcript.hostIdHex, hostId);
    expect(validated.transcript.user, user);
    expect(validated.transcript.lockId, lockId);
    expect(validated.transcript.bootId, bootId);
    expect(validated.transcriptBytes, bytes);
  });

  test('refuses a different PC, device, user, lock or expired challenge', () {
    final bytes = transcript();
    final data = dataFor(bytes);
    expect(
      () => validateUnlockChallenge(
        data,
        expectedHostId: 'ffffffffffffffffffffffffffffffff',
        expectedDeviceId: deviceId,
        nowSeconds: 1010,
      ),
      throwsA(isA<ProtocolException>()),
    );
    expect(
      () => validateUnlockChallenge(
        data,
        expectedHostId: hostId,
        expectedDeviceId: 'dev_ffffffffffffffff',
        nowSeconds: 1010,
      ),
      throwsA(isA<ProtocolException>()),
    );
    expect(
      () => validateUnlockChallenge(
        data,
        expectedHostId: hostId,
        expectedDeviceId: deviceId,
        nowSeconds: 1061,
      ),
      throwsA(isA<ProtocolException>()),
    );

    final wrongUserJson = dataFor(bytes, username: 'bob');
    expect(
      () => validateUnlockChallenge(
        wrongUserJson,
        expectedHostId: hostId,
        expectedDeviceId: deviceId,
        nowSeconds: 1010,
      ),
      throwsA(isA<ProtocolException>()),
    );

    final wrongNonce = dataFor(bytes, challengeId: encodeBase64Url(List<int>.filled(32, 6)));
    expect(
      () => validateUnlockChallenge(
        wrongNonce,
        expectedHostId: hostId,
        expectedDeviceId: deviceId,
        nowSeconds: 1010,
      ),
      throwsA(isA<ProtocolException>()),
    );
  });

  test('rejects truncated or altered binary transcripts', () {
    expect(
      () => UnlockTranscript.decode(Uint8List.fromList(<int>[1, 2, 3])),
      throwsA(isA<ProtocolException>()),
    );
    final bytes = transcript();
    expect(
      () => UnlockTranscript.decode(
        Uint8List.sublistView(bytes, 0, bytes.length - 1),
      ),
      throwsA(isA<ProtocolException>()),
    );
    final wrongVersion = Uint8List.fromList(bytes)..[5] = 3;
    expect(
      () => UnlockTranscript.decode(wrongVersion),
      throwsA(isA<ProtocolException>()),
    );
  });
}

Uint8List hexDecode(String value) {
  final result = Uint8List(value.length ~/ 2);
  for (var index = 0; index < result.length; index++) {
    result[index] = int.parse(
      value.substring(index * 2, index * 2 + 2),
      radix: 16,
    );
  }
  return result;
}
