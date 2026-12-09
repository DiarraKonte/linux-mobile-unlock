import 'package:flutter/material.dart';

import 'api.dart';
import 'native.dart';
import 'pairing.dart';
import 'protocol.dart';
import 'unlock.dart';

enum UnlockPhase {
  idle,
  requesting,
  awaitingBiometrics,
  waitingPc,
  consumed,
  refused,
  cancelled,
  error,
}

class UnlockPage extends StatefulWidget {
  const UnlockPage({
    super.key,
    required this.pc,
    required this.deviceId,
  });

  final PairedPc pc;
  final String deviceId;

  @override
  State<UnlockPage> createState() => _UnlockPageState();
}

class _UnlockPageState extends State<UnlockPage> {
  UnlockPhase _phase = UnlockPhase.idle;
  String _message =
      'Le PC doit être verrouillé par Hyprlock. Lancez la demande, puis '
      'confirmez sur le clavier du PC.';

  bool get _busy =>
      _phase == UnlockPhase.requesting ||
      _phase == UnlockPhase.awaitingBiometrics ||
      _phase == UnlockPhase.waitingPc;

  Future<void> _unlock() async {
    setState(() {
      _phase = UnlockPhase.requesting;
      _message = 'Connexion TLS au PC et demande de challenge…';
    });

    final session = ServiceSession(
      host: widget.pc.host,
      port: widget.pc.port,
      certificatePin: parseFingerprint(widget.pc.fingerprint),
    );
    try {
      final json = await session.requestUnlock(widget.deviceId);
      final data = UnlockChallengeData.fromJson(json);
      final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final validated = validateUnlockChallenge(
        data,
        expectedHostId: widget.pc.hostId,
        expectedDeviceId: widget.deviceId,
        nowSeconds: now,
      );

      if (!mounted) return;
      setState(() {
        _phase = UnlockPhase.awaitingBiometrics;
        _message =
            'Challenge lié à l\'utilisateur ${data.user} et à la session '
            '${data.lockId.substring(0, 8)}… Confirmez avec Face ID.';
      });

      final signature = await SecureKey.sign(
        validated.transcriptBytes,
        reason: 'Déverrouiller ${widget.pc.name}',
      );

      if (!mounted) return;
      setState(() {
        _phase = UnlockPhase.waitingPc;
        _message =
            'Preuve acceptée. Sur le PC, appuyez sur Entrée dans la fenêtre '
            'Hyprlock. Le mot de passe reste disponible.';
      });

      final result = await session.verifyUnlock(data.challengeId, signature);
      if (result['accepted'] != true) {
        throw const ApiException(message: 'Le PC n\'a pas accepté la preuve.');
      }
      final unlockId = result['unlock_id'];
      if (unlockId is! String || unlockId.isEmpty) {
        throw const ApiException(message: 'Réponse du PC sans identifiant.');
      }

      for (var attempt = 0; attempt < 60; attempt++) {
        await Future<void>.delayed(const Duration(seconds: 1));
        if (!mounted) return;
        final status = await session.unlockStatus(unlockId);
        final state = status['state'];
        if (state == 'grant_consumed') {
          setState(() {
            _phase = UnlockPhase.consumed;
            _message =
                'Le PC a consommé l\'autorisation. Hyprlock devrait déverrouiller '
                'la session. L\'application ne peut pas confirmer l\'état de '
                'l\'écran sans retour fiable.';
          });
          return;
        }
        if (state == 'revoked') {
          throw const ApiException(
            message: 'Appareil révoqué : le PC refuse cette autorisation.',
          );
        }
        if (state == 'lock_gone') {
          throw const ApiException(
            message: 'La session verrouillée n\'existe plus sur le PC.',
          );
        }
        if (state == 'expired') {
          throw const ApiException(
            message: 'Autorisation expirée avant la confirmation sur le PC.',
          );
        }
      }
      throw const ApiException(
        message: 'Délai dépassé. Vérifiez la fenêtre Hyprlock sur le PC.',
      );
    } on BiometryCancelledException {
      if (!mounted) return;
      setState(() {
        _phase = UnlockPhase.cancelled;
        _message = 'Face ID annulé. Aucune preuve n\'a été envoyée.';
      });
    } on ProtocolException catch (error) {
      _fail(error.message);
    } on ApiException catch (error) {
      if (!mounted) return;
      setState(() {
        _phase = error.isRefusal ? UnlockPhase.refused : UnlockPhase.error;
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
      _phase = UnlockPhase.error;
      _message = message;
    });
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(title: Text(widget.pc.name)),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    widget.pc.name,
                    style: Theme.of(context).textTheme.titleLarge,
                  ),
                  const SizedBox(height: 4),
                  Text(widget.pc.address),
                  const SizedBox(height: 4),
                  SelectableText('host_id : ${widget.pc.hostId}'),
                  const SizedBox(height: 4),
                  SelectableText('empreinte TLS : ${widget.pc.fingerprint}'),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          _StatusCard(phase: _phase, message: _message),
          const SizedBox(height: 16),
          FilledButton.icon(
            onPressed: _busy ? null : _unlock,
            icon: const Icon(Icons.face),
            label: const Text('Déverrouiller avec Face ID'),
          ),
          const SizedBox(height: 16),
          Text(
            'Le téléphone ne connaît pas l\'état de l\'écran. Il sait seulement '
            'que le PC a consommé l\'autorisation. La confirmation sur le '
            'clavier du PC est donc obligatoire.',
            style: TextStyle(color: colors.outline),
            textAlign: TextAlign.center,
          ),
        ],
      ),
    );
  }
}

class _StatusCard extends StatelessWidget {
  const _StatusCard({required this.phase, required this.message});

  final UnlockPhase phase;
  final String message;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final (icon, color) = switch (phase) {
      UnlockPhase.consumed => (Icons.check_circle, Colors.green),
      UnlockPhase.refused => (Icons.cancel, colors.error),
      UnlockPhase.cancelled => (Icons.face_retouching_off, colors.tertiary),
      UnlockPhase.error => (Icons.error, colors.error),
      UnlockPhase.awaitingBiometrics => (Icons.face, colors.primary),
      UnlockPhase.requesting || UnlockPhase.waitingPc => (Icons.sync, colors.primary),
      UnlockPhase.idle => (Icons.lock_outline, colors.outline),
    };
    return Card(
      color: color.withValues(alpha: 0.08),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (phase == UnlockPhase.requesting ||
                phase == UnlockPhase.waitingPc)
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
