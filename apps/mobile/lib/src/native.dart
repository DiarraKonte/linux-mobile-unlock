import 'package:flutter/services.dart';

class SecureKeyException implements Exception {
  const SecureKeyException(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => message;
}

class BiometryCancelledException extends SecureKeyException {
  const BiometryCancelledException(String message)
      : super('biometry_cancelled', message);
}

/// Pont vers la Secure Enclave. Aucun repli logiciel n'existe dans ce pont.
class SecureKey {
  static const MethodChannel _channel =
      MethodChannel('io.linuxmobileunlock/secure_key');

  static Future<bool> hasKey() async {
    final value = await _channel.invokeMethod<bool>('hasKey');
    return value ?? false;
  }

  static Future<String> generateKey() async {
    final value = await _channel.invokeMethod<String>('generateKey');
    return _requirePublicKey(value);
  }

  static Future<String?> publicKey() async {
    final value = await _channel.invokeMethod<String>('publicKey');
    if (value == null || value.isEmpty) return null;
    return value;
  }

  static Future<String> sign(Uint8List transcript, {required String reason}) async {
    try {
      final value = await _channel.invokeMethod<String>('sign', <String, dynamic>{
        'transcript': transcript,
        'reason': reason,
      });
      if (value == null || value.isEmpty) {
        throw const SecureKeyException(
          'empty_signature',
          'La Secure Enclave a renvoyé une signature vide.',
        );
      }
      return value;
    } on PlatformException catch (error) {
      if (error.code == 'biometry_cancelled') {
        throw BiometryCancelledException(
          error.message ?? 'Authentification biométrique annulée.',
        );
      }
      throw SecureKeyException(
        error.code,
        error.message ?? 'Échec de la signature protégée par Face ID.',
      );
    }
  }

  static Future<void> deleteKey() async {
    await _channel.invokeMethod<void>('deleteKey');
  }

  static String _requirePublicKey(String? value) {
    if (value == null || value.isEmpty) {
      throw const SecureKeyException(
        'empty_public_key',
        'La Secure Enclave n\'a pas renvoyé de clé publique.',
      );
    }
    return value;
  }
}
