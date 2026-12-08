import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';

import 'src/api.dart';
import 'src/native.dart';
import 'src/protocol.dart';

void main() {
  runApp(const LmuApp());
}

class LmuApp extends StatelessWidget {
  const LmuApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Linux Mobile Unlock',
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xff2c6e49)),
        useMaterial3: true,
      ),
      home: const ApprovalPage(),
    );
  }
}

enum Phase {
  idle,
  connecting,
  awaitingBiometrics,
  verifying,
  accepted,
  refused,
  cancelled,
  error,
}

class ApprovalPage extends StatefulWidget {
  const ApprovalPage({super.key});

  @override
  State<ApprovalPage> createState() => _ApprovalPageState();
}

class _ApprovalPageState extends State<ApprovalPage> {
  final _host = TextEditingController();
  final _port = TextEditingController(text: '7878');
  final _hostId = TextEditingController();
  final _fingerprint = TextEditingController();
  final _target = TextEditingController(text: 'demo-lock-1');

  String? _publicKey;
  String? _deviceId;
  String? _identityError;
  bool _fingerprintConfirmed = false;
  Phase _phase = Phase.idle;
  String _message =
      'Associez ce téléphone au PC, puis approuvez un challenge avec Face ID.';

  bool get _busy =>
      _phase == Phase.connecting ||
      _phase == Phase.awaitingBiometrics ||
      _phase == Phase.verifying;

  @override
  void initState() {
    super.initState();
    _loadIdentity();
  }

  @override
  void dispose() {
    _host.dispose();
    _port.dispose();
    _hostId.dispose();
    _fingerprint.dispose();
    _target.dispose();
    super.dispose();
  }

  Future<void> _loadIdentity() async {
    try {
      final exists = await SecureKey.hasKey();
      if (!exists) return;
      final key = await SecureKey.publicKey();
      if (key != null && mounted) {
        _showPublicKey(key);
      }
    } catch (error) {
      if (mounted) {
        setState(() => _identityError =
            'Secure Enclave indisponible sur ce lancement : $error');
      }
    }
  }

  Future<void> _createIdentity() async {
    setState(() {
      _identityError = null;
      _publicKey = null;
      _deviceId = null;
    });
    try {
      final key = await SecureKey.generateKey();
      if (!mounted) return;
      _showPublicKey(key);
    } catch (error) {
      if (!mounted) return;
      setState(() => _identityError = error.toString());
    }
  }

  /// Après un changement de biométries, l'ancienne clé `.biometryCurrentSet`
  /// peut encore exister mais refuser toute signature. La suppression
  /// explicite permet de repartir sur une nouvelle identité à ré-enrôler.
  Future<void> _resetIdentity() async {
    setState(() {
      _identityError = null;
      _publicKey = null;
      _deviceId = null;
    });
    try {
      await SecureKey.deleteKey();
      final key = await SecureKey.generateKey();
      if (!mounted) return;
      _showPublicKey(key);
    } catch (error) {
      if (!mounted) return;
      setState(() => _identityError = error.toString());
    }
  }

  void _showPublicKey(String key) {
    final bytes = decodeBase64Url(key);
    if (bytes.length != 65 || bytes[0] != 0x04) {
      setState(() => _identityError = 'Clé publique iOS non conforme (SEC1).');
      return;
    }
    setState(() {
      _publicKey = key;
      _deviceId = deviceIdForPublicKey(bytes);
    });
  }

  String? get _phoneFingerprint {
    if (_publicKey == null) return null;
    final digest = sha256.convert(decodeBase64Url(_publicKey!)).bytes;
    return digest
        .sublist(0, 16)
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join(':');
  }

  Future<void> _approve() async {
    final host = _host.text.trim();
    final hostId = _hostId.text.trim().toLowerCase().replaceAll(':', '');
    final target = _target.text.trim();
    final port = int.tryParse(_port.text.trim());
    final key = _publicKey;
    final deviceId = _deviceId;

    if (host.isEmpty || host.contains('://')) {
      _fail('Adresse du PC invalide : indiquer seulement l\'IP.');
      return;
    }
    if (port == null || port < 1 || port > 65535) {
      _fail('Port invalide.');
      return;
    }
    if (!RegExp(r'^[0-9a-f]{32}$').hasMatch(hostId)) {
      _fail('host_id du PC invalide : 32 caractères hexadécimaux.');
      return;
    }
    if (key == null || deviceId == null) {
      _fail('Créez d\'abord l\'identité du téléphone.');
      return;
    }
    if (target.isEmpty || target.length > 64) {
      _fail('Cible de test invalide (1 à 64 caractères).');
      return;
    }

    late final Uint8List pin;
    try {
      pin = parseFingerprint(_fingerprint.text);
    } on ProtocolException catch (error) {
      _fail(error.message);
      return;
    }
    if (!_fingerprintConfirmed) {
      _fail('Cochez la confirmation après avoir comparé l\'empreinte avec tls-show.');
      return;
    }

    setState(() {
      _fingerprintConfirmed = false;
      _phase = Phase.connecting;
      _message = 'Connexion TLS au PC…';
    });

    final session = ServiceSession(host: host, port: port, certificatePin: pin);
    try {
      final challengeJson = await session.challenge(deviceId, target);
      final data = ChallengeData.fromJson(challengeJson);
      final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final validated = validateChallenge(
        data,
        expectedHostId: hostId,
        expectedDeviceId: deviceId,
        expectedTarget: target,
        nowSeconds: now,
      );

      if (!mounted) return;
      setState(() {
        _phase = Phase.awaitingBiometrics;
        _message = 'Challenge validé. Confirmez avec Face ID…';
      });

      final signature = await SecureKey.sign(
        validated.transcriptBytes,
        reason: 'Approuver le déverrouillage de test',
      );

      if (!mounted) return;
      setState(() {
        _phase = Phase.verifying;
        _message = 'Preuve signée. Vérification par le PC…';
      });

      final result = await session.verify(data.challengeId, signature);
      if (!mounted) return;
      setState(() {
        if (result['authorized'] == true) {
          _phase = Phase.accepted;
          _message =
              'Autorisation de TEST accordée. Aucune session n\'a été déverrouillée.';
        } else {
          _phase = Phase.refused;
          _message = 'Le PC a refusé la preuve.';
        }
      });
    } on BiometryCancelledException {
      if (!mounted) return;
      setState(() {
        _phase = Phase.cancelled;
        _message = 'Face ID annulé. Aucune preuve n\'a été envoyée.';
      });
    } on ProtocolException catch (error) {
      _fail(error.message);
    } on ApiException catch (error) {
      if (!mounted) return;
      setState(() {
        _phase = error.isRefusal ? Phase.refused : Phase.error;
        _message = error.message;
      });
    } on SecureKeyException catch (error) {
      _fail(error.message);
    } catch (error) {
      _fail('Erreur inattendue : $error');
    } finally {
      session.close();
    }
  }

  void _fail(String message) {
    if (!mounted) return;
    setState(() {
      _phase = Phase.error;
      _message = message;
    });
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(title: const Text('Linux Mobile Unlock — test')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          _StatusCard(phase: _phase, message: _message),
          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('1. Identité du téléphone',
                      style: TextStyle(fontWeight: FontWeight.bold)),
                  const SizedBox(height: 8),
                  const Text(
                    'La clé P-256 est créée dans la Secure Enclave. Sa clé privée ne peut pas être exportée.',
                  ),
                  const SizedBox(height: 8),
                  if (_publicKey == null)
                    FilledButton.tonal(
                      onPressed: _busy ? null : _createIdentity,
                      child: const Text('Créer l\'identité du téléphone'),
                    )
                  else ...[
                    SelectableText('device_id : $_deviceId'),
                    const SizedBox(height: 4),
                    SelectableText('empreinte : ${_phoneFingerprint ?? ''}'),
                    const SizedBox(height: 8),
                    const Text('Clé publique (base64url, à copier sur Linux) :'),
                    SelectableText(_publicKey!),
                    TextButton(
                      onPressed: _busy ? null : _resetIdentity,
                      child: const Text('Supprimer et recréer l\'identité'),
                    ),
                    const Text(
                      'Une nouvelle identité doit être ré-enregistrée sur le PC.',
                      style: TextStyle(fontSize: 12),
                    ),
                  ],
                  if (_identityError != null) ...[
                    const SizedBox(height: 8),
                    Text(_identityError!, style: TextStyle(color: colors.error)),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('2. PC attendu',
                      style: TextStyle(fontWeight: FontWeight.bold)),
                  const SizedBox(height: 8),
                  _field(_host, 'Adresse IP du PC', keyboardType: TextInputType.url),
                  _field(_port, 'Port', keyboardType: TextInputType.number),
                  _field(_hostId, 'host_id affiché par lmu-cli tls-show'),
                  _field(
                    _fingerprint,
                    'Empreinte TLS SHA-256 (certificat)',
                    onChanged: (_) {
                      if (_fingerprintConfirmed) {
                        setState(() => _fingerprintConfirmed = false);
                      }
                    },
                  ),
                  _field(_target, 'Cible de test'),
                  CheckboxListTile(
                    value: _fingerprintConfirmed,
                    onChanged: _busy
                        ? null
                        : (value) => setState(
                              () => _fingerprintConfirmed = value ?? false,
                            ),
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                    title: const Text(
                      'J\'ai comparé cette empreinte avec celle affichée par tls-show',
                    ),
                  ),
                  const Text(
                    'L\'empreinte et le host_id doivent être transférés hors bande et comparés par vous.',
                    style: TextStyle(fontSize: 12),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          FilledButton.icon(
            onPressed: _busy ? null : _approve,
            icon: const Icon(Icons.face),
            label: const Text('Approuver avec Face ID'),
          ),
          const SizedBox(height: 12),
          Text(
            'Aucun déverrouillage réel. Aucun accès PAM. Aucune clé privée ne quitte le téléphone.',
            style: TextStyle(color: colors.outline),
            textAlign: TextAlign.center,
          ),
        ],
      ),
    );
  }

  Widget _field(
    TextEditingController controller,
    String label, {
    TextInputType? keyboardType,
    ValueChanged<String>? onChanged,
  }) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: TextField(
        controller: controller,
        keyboardType: keyboardType,
        onChanged: onChanged,
        decoration: InputDecoration(labelText: label, border: const OutlineInputBorder()),
      ),
    );
  }
}

class _StatusCard extends StatelessWidget {
  const _StatusCard({required this.phase, required this.message});

  final Phase phase;
  final String message;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final (icon, color) = switch (phase) {
      Phase.accepted => (Icons.check_circle, Colors.green),
      Phase.refused => (Icons.cancel, colors.error),
      Phase.cancelled => (Icons.face_retouching_off, colors.tertiary),
      Phase.error => (Icons.error, colors.error),
      Phase.awaitingBiometrics => (Icons.face, colors.primary),
      Phase.connecting || Phase.verifying => (Icons.sync, colors.primary),
      Phase.idle => (Icons.lock_outline, colors.outline),
    };
    return Card(
      color: color.withValues(alpha: 0.08),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (phase == Phase.connecting || phase == Phase.verifying)
              const Padding(
                padding: EdgeInsets.only(right: 12),
                child: SizedBox(
                  width: 20,
                  height: 20,
                  child: CircularProgressIndicator(strokeWidth: 2),
                ),
              )
            else
              Padding(
                padding: const EdgeInsets.only(right: 12),
                child: Icon(icon, color: color),
              ),
            Expanded(child: Text(message)),
          ],
        ),
      ),
    );
  }
}
