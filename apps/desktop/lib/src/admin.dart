import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';

class AdminException implements Exception {
  AdminException(this.message, {this.code});

  final String message;
  final String? code;

  @override
  String toString() => message;
}

class DeviceInfo {
  const DeviceInfo({
    required this.deviceId,
    required this.publicKey,
    required this.fingerprint,
    required this.enrolledAt,
    this.label,
    this.revokedAt,
    this.user,
  });

  final String deviceId;
  final String publicKey;
  final String fingerprint;
  final int enrolledAt;
  final String? label;
  final int? revokedAt;
  final String? user;

  bool get revoked => revokedAt != null;
  bool get hasUser => user != null && user!.trim().isNotEmpty;
  bool get canRequestUnlock => !revoked && hasUser;

  String get displayName {
    final value = label?.trim();
    return (value == null || value.isEmpty) ? 'Téléphone associé' : value;
  }

  DeviceInfo withUser(String? value) => DeviceInfo(
    deviceId: deviceId,
    publicKey: publicKey,
    fingerprint: fingerprint,
    enrolledAt: enrolledAt,
    label: label,
    revokedAt: revokedAt,
    user: value,
  );

  factory DeviceInfo.fromJson(Map<String, dynamic> json) {
    String text(String key) {
      final value = json[key];
      if (value is String && value.isNotEmpty) return value;
      throw AdminException(
        'Champ « $key » manquant dans la réponse du service.',
      );
    }

    int integer(String key) {
      final value = json[key];
      if (value is int) return value;
      if (value is num) return value.toInt();
      throw AdminException(
        'Champ « $key » invalide dans la réponse du service.',
      );
    }

    final revoked = json['revoked_at'];
    final user = json['user'];
    return DeviceInfo(
      deviceId: text('device_id'),
      publicKey: text('public_key'),
      label: json['label'] is String ? json['label'] as String : null,
      fingerprint: text('fingerprint'),
      enrolledAt: integer('enrolled_at'),
      revokedAt: revoked is num ? revoked.toInt() : null,
      user: user is String && user.trim().isNotEmpty ? user.trim() : null,
    );
  }
}

class PairingStart {
  const PairingStart({
    required this.pairingId,
    required this.secret,
    required this.host,
    required this.port,
    required this.hostName,
    required this.hostId,
    required this.fingerprint,
    required this.expiresAt,
  });

  final String pairingId;
  final String secret;
  final String host;
  final int port;
  final String hostName;
  final String hostId;
  final String fingerprint;
  final int expiresAt;

  factory PairingStart.fromJson(Map<String, dynamic> json) {
    String text(String key) {
      final value = json[key];
      if (value is String && value.isNotEmpty) return value;
      throw AdminException(
        'Champ « $key » manquant dans la session d’association.',
      );
    }

    int integer(String key) {
      final value = json[key];
      if (value is int) return value;
      if (value is num) return value.toInt();
      throw AdminException(
        'Champ « $key » invalide dans la session d’association.',
      );
    }

    return PairingStart(
      pairingId: text('pairing_id'),
      secret: text('secret'),
      host: text('host'),
      port: integer('port'),
      hostName: text('host_name'),
      hostId: text('host_id'),
      fingerprint: text('fingerprint'),
      expiresAt: integer('expires_at'),
    );
  }

  Uri get qrUri => Uri(
    scheme: 'lmu',
    host: 'pair',
    queryParameters: <String, String>{
      'v': '1',
      'host': host,
      'port': port.toString(),
      'host_id': hostId,
      'fp': fingerprint,
      'name': hostName,
      'pairing_id': pairingId,
      'secret': secret,
    },
  );
}

class PairingProposal {
  const PairingProposal({
    required this.deviceId,
    required this.deviceName,
    required this.fingerprint,
    required this.publicKey,
    required this.expiresAt,
  });

  final String deviceId;
  final String deviceName;
  final String fingerprint;
  final String publicKey;
  final int expiresAt;

  factory PairingProposal.fromJson(Map<String, dynamic> json) {
    String text(String key) {
      final value = json[key];
      if (value is String && value.isNotEmpty) return value;
      throw AdminException(
        'Proposition d’association incomplète (champ « $key »).',
      );
    }

    final expires = json['expires_at'];
    return PairingProposal(
      deviceId: text('device_id'),
      deviceName: text('device_name'),
      fingerprint: text('fingerprint'),
      publicKey: text('public_key'),
      expiresAt: expires is num ? expires.toInt() : 0,
    );
  }
}

class PairingStatus {
  const PairingStatus({
    required this.state,
    required this.expiresAt,
    this.proposal,
    this.device,
  });

  final String state;
  final int expiresAt;
  final PairingProposal? proposal;
  final DeviceInfo? device;

  bool get waiting => state == 'waiting';
  bool get pending => state == 'pending_confirmation';
  bool get confirmed => state == 'confirmed';
  bool get refused => state == 'refused';
  bool get expired => state == 'expired';

  factory PairingStatus.fromJson(Map<String, dynamic> json) {
    final state = json['state'];
    final expires = json['expires_at'];
    final proposal = json['proposal'];
    final device = json['device'];
    if (state is! String) {
      throw AdminException('État d’association absent.');
    }
    return PairingStatus(
      state: state,
      expiresAt: expires is num ? expires.toInt() : 0,
      proposal: proposal is Map<String, dynamic>
          ? PairingProposal.fromJson(proposal)
          : null,
      device: device is Map<String, dynamic>
          ? DeviceInfo.fromJson(device)
          : null,
    );
  }
}

/// Client du socket Unix local. Le socket admin est réservé au même UID :
/// aucune route HTTP ne permet d’ajouter une clé de confiance.
class AdminClient {
  AdminClient({required this.runtimeDir});

  final String runtimeDir;

  String get socketPath => '$runtimeDir/admin.sock';

  Future<List<DeviceInfo>> listDevices() async {
    final response = await _call(<String, dynamic>{'op': 'list'});
    final raw = response['devices'];
    if (raw is! List) return const <DeviceInfo>[];
    return raw
        .whereType<Map<String, dynamic>>()
        .map(DeviceInfo.fromJson)
        .toList(growable: false);
  }

  Future<PairingStart> startPairing() async {
    final response = await _call(<String, dynamic>{'op': 'pairing_start'});
    final raw = response['pairing'];
    if (raw is! Map<String, dynamic>) {
      throw AdminException(
        'Le service n’a pas renvoyé de session d’association.',
      );
    }
    return PairingStart.fromJson(raw);
  }

  Future<PairingStatus> pollPairing(String pairingId) async {
    final response = await _call(<String, dynamic>{
      'op': 'pairing_poll',
      'pairing_id': pairingId,
    });
    final raw = response['pairing_status'];
    if (raw is! Map<String, dynamic>) {
      throw AdminException(
        'Le service n’a pas renvoyé l’état de l’association.',
      );
    }
    return PairingStatus.fromJson(raw);
  }

  Future<DeviceInfo> confirmPairing({
    required String pairingId,
    required String deviceId,
    required String fingerprint,
  }) async {
    final response = await _call(<String, dynamic>{
      'op': 'pairing_confirm',
      'pairing_id': pairingId,
      'device_id': deviceId,
      'fingerprint': fingerprint,
    });
    final raw = response['device'];
    if (raw is! Map<String, dynamic>) {
      throw AdminException('Le service n’a pas renvoyé l’appareil confirmé.');
    }
    return DeviceInfo.fromJson(raw);
  }

  Future<void> denyPairing(String pairingId) async {
    await _call(<String, dynamic>{
      'op': 'pairing_deny',
      'pairing_id': pairingId,
    });
  }

  Future<DeviceInfo> revoke(String deviceId) async {
    final response = await _call(<String, dynamic>{
      'op': 'revoke',
      'device_id': deviceId,
    });
    final raw = response['device'];
    if (raw is! Map<String, dynamic>) {
      throw AdminException('Le service n’a pas renvoyé l’appareil révoqué.');
    }
    return DeviceInfo.fromJson(raw);
  }

  Future<Map<String, dynamic>> _call(Map<String, dynamic> request) async {
    Socket? socket;
    try {
      socket = await Socket.connect(
        InternetAddress(socketPath, type: InternetAddressType.unix),
        0,
      ).timeout(const Duration(seconds: 4));
      socket.write('${jsonEncode(request)}\n');
      await socket.flush();
      final text = await utf8.decoder
          .bind(socket)
          .join()
          .timeout(const Duration(seconds: 8));
      final line = text.trim();
      if (line.isEmpty) {
        throw AdminException('Le service a renvoyé une réponse vide.');
      }
      final value = jsonDecode(line);
      if (value is! Map<String, dynamic>) {
        throw AdminException('Réponse du service illisible.');
      }
      if (value['ok'] != true) {
        throw AdminException(
          value['message'] as String? ?? 'Le service a refusé la commande.',
          code: value['error'] as String?,
        );
      }
      return value;
    } on SocketException catch (error) {
      final detail = error.osError?.message ?? error.message;
      throw AdminException(
        'Service injoignable sur $socketPath. '
        'Vérifiez que le service est démarré. ($detail)',
      );
    } on TimeoutException {
      throw AdminException(
        'Le service ne répond pas. Vérifiez qu’il est démarré.',
      );
    } on FormatException {
      throw AdminException('Réponse du service illisible.');
    } finally {
      socket?.destroy();
    }
  }
}

class AppController extends ChangeNotifier {
  AppController({AdminClient? admin, String? stateDir, String? hostName})
    : admin = admin ?? AdminClient(runtimeDir: defaultRuntimeDir()),
      stateDir = stateDir ?? defaultStateDir(),
      hostName = hostName ?? Platform.localHostname;

  final AdminClient admin;
  final String stateDir;
  final String hostName;

  bool loading = true;
  bool serviceUp = false;
  bool pamConfigured = false;
  String? error;
  List<DeviceInfo> devices = const <DeviceInfo>[];
  String? hostId;
  DateTime? refreshedAt;

  int _refreshGeneration = 0;
  bool _disposed = false;

  int get linkedCount =>
      devices.where((device) => device.canRequestUnlock).length;
  int get unlinkedCount =>
      devices.where((device) => !device.revoked && !device.hasUser).length;
  int get revokedCount => devices.where((device) => device.revoked).length;

  Future<void> refresh() async {
    final generation = ++_refreshGeneration;
    loading = true;
    error = null;
    pamConfigured = _detectPam();
    _notify();
    try {
      final loaded = await admin.listDevices();
      final users = _loadDeviceUsers();
      if (generation != _refreshGeneration || _disposed) return;
      devices = loaded
          .map(
            (device) => device.withUser(device.user ?? users[device.deviceId]),
          )
          .toList(growable: false);
      serviceUp = true;
      hostId = _readHostId();
    } on AdminException catch (exception) {
      if (generation != _refreshGeneration || _disposed) return;
      serviceUp = false;
      error = exception.message;
      devices = const <DeviceInfo>[];
    } finally {
      if (generation == _refreshGeneration && !_disposed) {
        loading = false;
        refreshedAt = DateTime.now();
        _notify();
      }
    }
  }

  Future<DeviceInfo> revoke(DeviceInfo device) async {
    final revoked = await admin.revoke(device.deviceId);
    await refresh();
    return revoked;
  }

  String? _readHostId() {
    try {
      final file = File('$stateDir/host_id');
      if (!file.existsSync()) return null;
      final value = file.readAsStringSync().trim();
      return value.isEmpty ? null : value;
    } on FileSystemException {
      return null;
    }
  }

  Map<String, String?> _loadDeviceUsers() {
    try {
      final file = File('$stateDir/devices.json');
      if (!file.existsSync()) return const <String, String?>{};
      final decoded = jsonDecode(file.readAsStringSync());
      if (decoded is! Map<String, dynamic>) {
        return const <String, String?>{};
      }
      final rawDevices = decoded['devices'];
      if (rawDevices is! Map<String, dynamic>) {
        return const <String, String?>{};
      }
      final users = <String, String?>{};
      rawDevices.forEach((deviceId, value) {
        if (value is Map<String, dynamic>) {
          final user = value['user'];
          users[deviceId] = user is String && user.trim().isNotEmpty
              ? user.trim()
              : null;
        }
      });
      return users;
    } on FileSystemException {
      return const <String, String?>{};
    } on FormatException {
      return const <String, String?>{};
    }
  }

  bool _detectPam() {
    const moduleDirectories = <String>[
      '/usr/lib/security',
      '/usr/lib64/security',
      '/lib/security',
      '/lib64/security',
      '/usr/local/lib/security',
    ];
    final moduleInstalled = moduleDirectories.any(
      (directory) => File('$directory/pam_mobileunlock.so').existsSync(),
    );
    if (!moduleInstalled) return false;

    final pamDirectory = Directory('/etc/pam.d');
    if (!pamDirectory.existsSync()) return false;
    try {
      for (final entity in pamDirectory.listSync(followLinks: false)) {
        if (entity is! File) continue;
        try {
          if (entity.readAsStringSync().contains('pam_mobileunlock.so')) {
            return true;
          }
        } on FileSystemException {
          continue;
        }
      }
    } on FileSystemException {
      return false;
    }
    return false;
  }

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}

String defaultRuntimeDir() {
  final environment = Platform.environment;
  final explicit = environment['LMU_RUNTIME_DIR'];
  if (explicit != null && explicit.isNotEmpty) return explicit;
  final runtime = environment['XDG_RUNTIME_DIR'];
  if (runtime != null && runtime.isNotEmpty) {
    return '$runtime/linux-mobile-unlock';
  }
  return '${Directory.systemTemp.path}/linux-mobile-unlock';
}

String defaultStateDir() {
  final environment = Platform.environment;
  final explicit = environment['LMU_STATE_DIR'];
  if (explicit != null && explicit.isNotEmpty) return explicit;
  final state = environment['XDG_STATE_HOME'];
  if (state != null && state.isNotEmpty) {
    return '$state/linux-mobile-unlock';
  }
  final home = environment['HOME'];
  if (home != null && home.isNotEmpty) {
    return '$home/.local/state/linux-mobile-unlock';
  }
  return '.lmu-state';
}
