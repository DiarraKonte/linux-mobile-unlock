import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import 'api.dart';
import 'native.dart';
import 'pairing.dart';
import 'protocol.dart';

class PairingPage extends StatefulWidget {
  const PairingPage({
    super.key,
    required this.publicKey,
    required this.deviceId,
  });

  final String publicKey;
  final String deviceId;

  @override
  State<PairingPage> createState() => _PairingPageState();
}

class _PairingPageState extends State<PairingPage> {
  final MobileScannerController _controller = MobileScannerController(
    formats: const <BarcodeFormat>[BarcodeFormat.qrCode],
    detectionSpeed: DetectionSpeed.noDuplicates,
  );

  PairingQr? _qr;
  String? _error;
  String _status = 'Placez le QR affiché par lmu-cli pair dans le cadre.';
  bool _busy = false;
  bool _handlingScan = false;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _onDetect(BarcodeCapture capture) async {
    if (_busy || _qr != null || _handlingScan) return;
    _handlingScan = true;
    String? raw;
    for (final barcode in capture.barcodes) {
      final value = barcode.rawValue;
      if (value != null && value.isNotEmpty) {
        raw = value;
        break;
      }
    }
    if (raw == null) return;
    try {
      final qr = PairingQr.parse(raw);
      await _controller.stop();
      if (!mounted) return;
      setState(() {
        _qr = qr;
        _error = null;
        _status = 'QR lu. Vérifiez le PC avant d\'associer.';
      });
    } on ProtocolException catch (error) {
      if (!mounted) return;
      setState(() => _error = error.message);
    } catch (error) {
      if (!mounted) return;
      setState(() => _error = 'Lecture du QR impossible : $error');
    } finally {
      _handlingScan = false;
    }
  }

  Future<void> _scanAgain() async {
    setState(() {
      _qr = null;
      _error = null;
      _status = 'Placez le QR affiché par lmu-cli pair dans le cadre.';
    });
    try {
      await _controller.start();
    } catch (error) {
      if (!mounted) return;
      setState(() => _error = 'Caméra indisponible : $error');
    }
  }

  Future<void> _pair() async {
    final qr = _qr;
    if (qr == null) return;
    setState(() {
      _busy = true;
      _error = null;
      _status = 'Préparation de la preuve de possession…';
    });

    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final transcript = PairingTranscript(
      hostId: Uint8List.fromList(hexDecode(qr.hostId)),
      pairingId: qr.pairingIdBytes,
      secretHash: pairingSecretHash(qr.secretBytes),
      publicKey: decodeBase64Url(widget.publicKey),
      deviceName: 'iPhone',
      issuedAt: now,
      expiresAt: now + 120,
    );
    final bytes = transcript.encode();
    final session = ServiceSession(
      host: qr.host,
      port: qr.port,
      certificatePin: qr.fingerprintBytes,
    );
    try {
      final signature = await SecureKey.sign(
        bytes,
        reason: 'Associer ${qr.name}',
      );
      if (!mounted) return;
      setState(() => _status = 'Envoi de la proposition au PC…');
      await session.proposePairing(
        pairingId: qr.pairingId,
        secret: qr.secret,
        deviceName: 'iPhone',
        publicKey: widget.publicKey,
        transcriptB64: encodeBase64Url(bytes),
        signature: signature,
      );
      if (!mounted) return;
      setState(() {
        _status =
            'Proposition envoyée. Sur le PC, vérifiez le nom et l\'empreinte, puis confirmez.';
      });

      for (var attempt = 0; attempt < 120; attempt++) {
        await Future<void>.delayed(const Duration(seconds: 1));
        if (!mounted) return;
        final status = await session.pairingStatus(
          pairingId: qr.pairingId,
          secret: qr.secret,
        );
        final state = status['state'];
        if (state == 'confirmed') {
          final pc = PairedPc(
            name: qr.name,
            host: qr.host,
            port: qr.port,
            hostId: qr.hostId,
            fingerprint: qr.fingerprint,
            pairedAt: DateTime.now().millisecondsSinceEpoch ~/ 1000,
          );
          if (!mounted) return;
          Navigator.of(context).pop(pc);
          return;
        }
        if (state == 'refused') {
          throw const ApiException(
            message: 'Association refusée sur le PC. Aucun appareil enregistré.',
          );
        }
        if (state == 'expired') {
          throw const ApiException(
            message: 'Association expirée. Relancez lmu-cli pair.',
          );
        }
      }
      throw const ApiException(
        message: 'Délai dépassé. Vérifiez la confirmation sur le PC.',
      );
    } on BiometryCancelledException {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _status = 'Face ID annulé. Aucune proposition envoyée.';
      });
    } on ProtocolException catch (error) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _error = error.message;
      });
    } on ApiException catch (error) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _error = error.message;
      });
    } on SecureKeyException catch (error) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _error = error.message;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _error = 'Erreur inattendue : $error';
      });
    } finally {
      session.close();
    }
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(title: const Text('Associer un PC')),
      body: _qr == null ? _scanner(colors) : _confirmation(colors),
    );
  }

  Widget _scanner(ColorScheme colors) {
    return Stack(
      fit: StackFit.expand,
      children: [
        MobileScanner(
          controller: _controller,
          onDetect: _onDetect,
          errorBuilder: (context, error) => Center(
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: Text(
                'Caméra indisponible : ${error.errorCode.name}.\n'
                'Autorisez la caméra dans Réglages > Linux Mobile Unlock.',
                textAlign: TextAlign.center,
              ),
            ),
          ),
        ),
        SafeArea(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                Card(
                  color: colors.surface.withValues(alpha: 0.92),
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      children: [
                        Text(_status, textAlign: TextAlign.center),
                        if (_error != null) ...[
                          const SizedBox(height: 8),
                          Text(
                            _error!,
                            style: TextStyle(color: colors.error),
                            textAlign: TextAlign.center,
                          ),
                        ],
                        const SizedBox(height: 8),
                        const Text(
                          'La caméra sert uniquement à lire le QR d\'association. '
                          'Aucune image n\'est enregistrée.',
                          style: TextStyle(fontSize: 12),
                          textAlign: TextAlign.center,
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _confirmation(ColorScheme colors) {
    final qr = _qr!;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  qr.name,
                  style: Theme.of(context).textTheme.titleLarge,
                ),
                const SizedBox(height: 8),
                Text('Adresse : ${qr.host}:${qr.port}'),
                const SizedBox(height: 4),
                SelectableText('host_id : ${qr.hostId}'),
                const SizedBox(height: 4),
                SelectableText('empreinte TLS : ${qr.fingerprint}'),
                const SizedBox(height: 8),
                Text(
                  'L\'application n\'accepte que ce certificat TLS. '
                  'Une empreinte différente fait échouer la connexion.',
                  style: TextStyle(color: colors.outline, fontSize: 12),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          color: colors.primaryContainer.withValues(alpha: 0.35),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Text(_status),
          ),
        ),
        if (_error != null) ...[
          const SizedBox(height: 12),
          Text(_error!, style: TextStyle(color: colors.error)),
        ],
        const SizedBox(height: 16),
        FilledButton.icon(
          onPressed: _busy ? null : _pair,
          icon: const Icon(Icons.link),
          label: const Text('Associer ce PC'),
        ),
        const SizedBox(height: 8),
        OutlinedButton(
          onPressed: _busy ? null : _scanAgain,
          child: const Text('Scanner un autre QR'),
        ),
        const SizedBox(height: 16),
        Text(
          'Après l\'envoi, le PC affiche le nom et l\'empreinte de la clé. '
          'La confirmation sur le clavier du PC est obligatoire.',
          style: TextStyle(color: colors.outline),
          textAlign: TextAlign.center,
        ),
      ],
    );
  }
}

/// Décode le hex minuscule déjà validé par PairingQr.
Uint8List hexDecode(String value) {
  final result = Uint8List(value.length ~/ 2);
  for (var index = 0; index < result.length; index++) {
    result[index] = int.parse(value.substring(index * 2, index * 2 + 2), radix: 16);
  }
  return result;
}
