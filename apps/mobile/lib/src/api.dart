import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

class ApiException implements Exception {
  const ApiException({
    required this.message,
    this.status,
    this.code,
  });

  final String message;
  final int? status;
  final String? code;

  bool get isRefusal => status != null && status! < 500;

  @override
  String toString() => message;
}

/// Client HTTPS qui n'accepte que le certificat dont le SHA-256 DER est
/// épinglé. Aucun HTTP, aucun certificat système, aucun repli.
class PinnedHttpClient {
  PinnedHttpClient({
    required this.host,
    required this.port,
    required Uint8List certificatePin,
  }) : _pin = certificatePin {
    final context = SecurityContext(withTrustedRoots: false);
    _client = HttpClient(context: context)
      ..connectionTimeout = const Duration(seconds: 8)
      ..badCertificateCallback = (X509Certificate certificate, host, port) {
        final digest = sha256.convert(certificate.der).bytes;
        return _sameBytes(digest, _pin);
      };
  }

  final String host;
  final int port;
  final Uint8List _pin;
  late final HttpClient _client;

  Future<Map<String, dynamic>> post(
    String path,
    Map<String, dynamic> body,
  ) async {
    final request = await _client
        .postUrl(_uri(path))
        .timeout(const Duration(seconds: 10));
    request.followRedirects = false;
    request.headers.contentType = ContentType.json;
    request.write(jsonEncode(body));
    return _finish(await request.close().timeout(const Duration(seconds: 15)));
  }

  Future<Map<String, dynamic>> get(String path) async {
    final request =
        await _client.getUrl(_uri(path)).timeout(const Duration(seconds: 10));
    request.followRedirects = false;
    return _finish(await request.close().timeout(const Duration(seconds: 15)));
  }

  Uri _uri(String path) => Uri(scheme: 'https', host: host, port: port, path: path);

  Future<Map<String, dynamic>> _finish(HttpClientResponse response) async {
    final text = await response.transform(utf8.decoder).join();
    Map<String, dynamic>? decoded;
    try {
      final value = jsonDecode(text);
      if (value is Map<String, dynamic>) decoded = value;
    } on FormatException {
      decoded = null;
    }
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw ApiException(
        status: response.statusCode,
        code: decoded?['error'] as String?,
        message: decoded?['message'] as String? ??
            'Le service a refusé la requête (HTTP ${response.statusCode}).',
      );
    }
    if (decoded == null) {
      throw const ApiException(
        message: 'Réponse du service illisible.',
      );
    }
    return decoded;
  }

  void close() => _client.close(force: true);
}



/// Échange complet, utile pour les tests et pour garder le client ouvert
/// pendant le Face ID.
class ServiceSession {
  ServiceSession({
    required String host,
    required int port,
    required Uint8List certificatePin,
  }) : _client = PinnedHttpClient(
          host: host,
          port: port,
          certificatePin: certificatePin,
        );

  final PinnedHttpClient _client;

  Future<Map<String, dynamic>> challenge(
    String deviceId,
    String target,
  ) =>
      _post('/v1/challenges', {
        'device_id': deviceId,
        'target': target,
      });

  Future<Map<String, dynamic>> verify(
    String challengeId,
    String signature,
  ) =>
      _post('/v1/verifications', {
        'challenge_id': challengeId,
        'signature': signature,
      });

  Future<Map<String, dynamic>> proposePairing({
    required String pairingId,
    required String secret,
    required String deviceName,
    required String publicKey,
    required String transcriptB64,
    required String signature,
  }) =>
      _post('/v1/pairing/propose', {
        'pairing_id': pairingId,
        'secret': secret,
        'device_name': deviceName,
        'public_key': publicKey,
        'transcript_b64': transcriptB64,
        'signature': signature,
      });

  Future<Map<String, dynamic>> pairingStatus({
    required String pairingId,
    required String secret,
  }) =>
      _post('/v1/pairing/status', {
        'pairing_id': pairingId,
        'secret': secret,
      });

  Future<Map<String, dynamic>> requestUnlock(String deviceId) =>
      _post('/v1/unlock/request', {'device_id': deviceId});

  Future<Map<String, dynamic>> verifyUnlock(
    String challengeId,
    String signature,
  ) =>
      _post('/v1/unlock/verify', {
        'challenge_id': challengeId,
        'signature': signature,
      });

  Future<Map<String, dynamic>> unlockStatus(String unlockId) =>
      _post('/v1/unlock/status', {'unlock_id': unlockId});

  Future<Map<String, dynamic>> _post(
    String path,
    Map<String, dynamic> body,
  ) async {
    try {
      return await _client.post(path, body);
    } on HandshakeException {
      throw const ApiException(
        message: 'Certificat TLS refusé : empreinte différente du PC.',
      );
    } on SocketException catch (error) {
      throw ApiException(message: 'PC injoignable : ${error.message}');
    } on TimeoutException {
      throw const ApiException(
        message: 'PC ne répond pas : délai réseau dépassé.',
      );
    }
  }

  void close() => _client.close();
}

/// Comparaison sans arrêt anticipé : un attaquant ne doit pas apprendre le
/// préfixe correct de l'empreinte par le temps de réponse.
bool _sameBytes(List<int> left, List<int> right) {
  if (left.length != right.length) return false;
  var difference = 0;
  for (var index = 0; index < left.length; index++) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}
