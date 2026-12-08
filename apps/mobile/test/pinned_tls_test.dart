import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:lmu_mobile/src/api.dart';

/// Certificat et clé jetables, uniquement pour ce test TLS local.
/// Ils ne sont ni embarqués dans l'application ni utilisés par le service.
Uint8List certificatePin() {
  final pem = File('test/fixtures/test_tls_cert.pem').readAsStringSync();
  final der = base64.decode(
    pem
        .replaceAll(RegExp(r'-----BEGIN CERTIFICATE-----'), '')
        .replaceAll(RegExp(r'-----END CERTIFICATE-----'), '')
        .replaceAll(RegExp(r'\s'), ''),
  );
  return Uint8List.fromList(sha256.convert(der).bytes);
}

Future<HttpServer> startTestServer() async {
  final context = SecurityContext()
    ..useCertificateChain('test/fixtures/test_tls_cert.pem')
    ..usePrivateKey('test/fixtures/test_tls_key.pem');
  final server = await HttpServer.bindSecure(
    InternetAddress.loopbackIPv4,
    0,
    context,
  );
  server.listen((request) async {
    request.response.headers.contentType = ContentType.json;
    request.response.write('{"ok":true}');
    await request.response.close();
  });
  return server;
}

void main() {
  test('accepts only the pinned certificate and refuses another one', () async {
    final server = await startTestServer();
    final good = PinnedHttpClient(
      host: '127.0.0.1',
      port: server.port,
      certificatePin: certificatePin(),
    );
    final bad = PinnedHttpClient(
      host: '127.0.0.1',
      port: server.port,
      certificatePin: Uint8List(32),
    );
    try {
      expect(await good.get('/v1/identity'), containsPair('ok', true));
      await expectLater(
        bad.get('/v1/identity'),
        throwsA(isA<HandshakeException>()),
      );
    } finally {
      good.close();
      bad.close();
      await server.close(force: true);
    }
  });
}
