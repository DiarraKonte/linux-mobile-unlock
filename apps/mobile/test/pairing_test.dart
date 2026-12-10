import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:lmu_mobile/src/pairing.dart';
import 'package:lmu_mobile/src/protocol.dart';
import 'package:shared_preferences/shared_preferences.dart';

String b64(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

Map<String, String> qrQuery({String version = '1'}) => <String, String>{
      'v': version,
      'host': '192.168.1.42',
      'port': '7878',
      'host_id': List.filled(32, 'a').join(),
      'fp': List.filled(64, 'b').join(),
      'name': 'Portable de test',
      'pairing_id': b64(List.filled(16, 7)),
      'secret': b64(List.filled(32, 9)),
    };

String qrUri(Map<String, String> query) =>
    Uri(scheme: 'lmu', host: 'pair', queryParameters: query).toString();

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('parses a valid pairing QR and keeps the TLS pin', () {
    final qr = PairingQr.parse(qrUri(qrQuery()));
    expect(qr.host, '192.168.1.42');
    expect(qr.port, 7878);
    expect(qr.name, 'Portable de test');
    expect(qr.fingerprint, List.filled(64, 'b').join());
    expect(qr.secretBytes.length, 32);
    expect(qr.pairingIdBytes.length, 16);
    expect(qr.fingerprintBytes.length, 32);
  });

  test('rejects invalid, expired-format or incomplete QR payloads', () {
    expect(
      () => PairingQr.parse('https://example.test/pair'),
      throwsA(isA<ProtocolException>()),
    );
    expect(
      () => PairingQr.parse(qrUri(qrQuery(version: '2'))),
      throwsA(isA<ProtocolException>()),
    );
    final badPin = qrQuery()..['fp'] = 'zz';
    expect(
      () => PairingQr.parse(qrUri(badPin)),
      throwsA(isA<ProtocolException>()),
    );
    final shortSecret = qrQuery()..['secret'] = b64(List.filled(8, 1));
    expect(
      () => PairingQr.parse(qrUri(shortSecret)),
      throwsA(isA<ProtocolException>()),
    );
    final badHost = qrQuery()..['host'] = '';
    expect(
      () => PairingQr.parse(qrUri(badHost)),
      throwsA(isA<ProtocolException>()),
    );
  });

  test('encodes the signed pairing transcript with a one-time secret hash', () {
    final qr = PairingQr.parse(qrUri(qrQuery()));
    final publicKey = Uint8List(65)..[0] = 0x04;
    final transcript = PairingTranscript(
      hostId: qr.fingerprintBytes.sublist(0, 16),
      pairingId: qr.pairingIdBytes,
      secretHash: pairingSecretHash(qr.secretBytes),
      publicKey: publicKey,
      deviceName: 'iPhone',
      issuedAt: 100,
      expiresAt: 220,
    );
    final bytes = transcript.encode();
    expect(bytes.sublist(0, 4), pairingMagic);
    expect(bytes[4], 0);
    expect(bytes[5], 1);
    expect(bytes[6], 2);
    expect(bytes.length, greaterThan(65));
    expect(pairingSecretHash(qr.secretBytes).length, 32);
    expect(
      pairingSecretHash(Uint8List.fromList(List.filled(32, 9))),
      isNot(pairingSecretHash(Uint8List.fromList(List.filled(32, 8)))),
    );
  });

  test('persists PCs across app restarts and replaces only the same pin', () async {
    SharedPreferences.setMockInitialValues(<String, Object>{});
    final store = PairedPcStore();
    const first = PairedPc(
      name: 'Bureau',
      host: '192.168.1.10',
      port: 7878,
      hostId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      fingerprint:
          'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      pairedAt: 100,
    );
    const second = PairedPc(
      name: 'Portable',
      host: '192.168.1.11',
      port: 7878,
      hostId: 'cccccccccccccccccccccccccccccccc',
      fingerprint:
          'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
      pairedAt: 200,
    );
    await store.add(first);
    await store.add(second);
    expect((await store.load()).length, 2);

    const renamed = PairedPc(
      name: 'Bureau rénové',
      host: '192.168.1.10',
      port: 7878,
      hostId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      fingerprint:
          'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      pairedAt: 300,
    );
    await store.add(renamed);
    final loaded = await store.load();
    expect(loaded.length, 2);
    expect(loaded.where((pc) => pc.name == 'Bureau rénové').length, 1);

    await store.remove(renamed);
    final remaining = await store.load();
    expect(remaining.length, 1);
    expect(remaining.single.name, 'Portable');
  });

  test('keeps the old pin when a PC presents another TLS fingerprint',
      () async {
    SharedPreferences.setMockInitialValues(<String, Object>{});
    final store = PairedPcStore();
    const oldEntry = PairedPc(
      name: 'Bureau',
      host: '192.168.1.10',
      port: 7878,
      hostId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      fingerprint:
          'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      pairedAt: 100,
    );
    const changedCertificate = PairedPc(
      name: 'Bureau',
      host: '192.168.1.10',
      port: 7878,
      hostId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      fingerprint:
          'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
      pairedAt: 200,
    );
    await store.add(oldEntry);
    final entries = await store.add(changedCertificate);
    expect(entries.length, 2);
    expect(
      entries.where((pc) => pc.fingerprint == oldEntry.fingerprint).length,
      1,
    );
    expect(
      entries
          .where((pc) => pc.fingerprint == changedCertificate.fingerprint)
          .length,
      1,
    );
  });

  test('ignores a corrupt stored PC and keeps valid entries', () async {
    SharedPreferences.setMockInitialValues(<String, Object>{
      'paired_pcs_v1': jsonEncode(<Object>[
        <String, Object>{
          'name': 'Bureau',
          'host': '192.168.1.10',
          'port': 7878,
          'host_id': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          'fingerprint':
              'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
          'paired_at': 100,
        },
        <String, Object>{'name': 'entrée incomplète'},
      ]),
    });
    final loaded = await PairedPcStore().load();
    expect(loaded.length, 1);
    expect(loaded.single.name, 'Bureau');
  });
}
