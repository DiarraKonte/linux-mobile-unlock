import 'dart:async';

import 'package:flutter/material.dart';
import 'package:qr_flutter/qr_flutter.dart';

import 'admin.dart';
import 'ui.dart';

class OverviewPage extends StatelessWidget {
  const OverviewPage({
    super.key,
    required this.controller,
    required this.onPair,
    required this.onDevices,
  });

  final AppController controller;
  final VoidCallback onPair;
  final VoidCallback onDevices;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(32),
      children: [
        PageHeader(
          title: 'Vue d’ensemble',
          subtitle: 'Votre PC et les téléphones associés.',
          actions: [
            OutlinedButton.icon(
              onPressed: controller.loading ? null : controller.refresh,
              icon: const Icon(Icons.refresh, size: 18),
              label: const Text('Actualiser'),
            ),
            FilledButton.icon(
              onPressed: onPair,
              icon: const Icon(Icons.add_link, size: 18),
              label: const Text('Associer un téléphone'),
            ),
          ],
        ),
        const SizedBox(height: 24),
        if (controller.loading) const LinearProgressIndicator(minHeight: 2),
        if (!controller.serviceUp && !controller.loading) ...[
          _ServiceDownCard(controller: controller),
          const SizedBox(height: 20),
        ],
        if (!controller.loading && !controller.pamConfigured) ...[
          const _PamWarningCard(),
          const SizedBox(height: 20),
        ],
        if (controller.serviceUp) ...[
          _HeroCard(controller: controller),
          const SizedBox(height: 20),
        ],
        _StatsRow(controller: controller),
        const SizedBox(height: 10),
        Align(
          alignment: Alignment.centerRight,
          child: Text(
            'Dernière actualisation : ${formatTime(controller.refreshedAt)}',
            style: Theme.of(context).textTheme.bodySmall?.copyWith(
              color: Theme.of(context).colorScheme.onSurfaceVariant,
            ),
          ),
        ),
        const SizedBox(height: 20),
        SectionCard(
          title: 'Comment ça marche',
          subtitle: 'Trois étapes, sans compte ni serveur distant.',
          child: Column(
            children: [
              StepItem(
                number: 1,
                title: 'Associez votre téléphone',
                text:
                    'Affichez un QR code, scannez-le avec l’application, puis confirmez sur ce PC.',
              ),
              SizedBox(height: 18),
              StepItem(
                number: 2,
                title: 'Verrouillez la session',
                text: controller.pamConfigured
                    ? 'Hyprlock demande le mot de passe. Votre téléphone est la seconde option.'
                    : 'Quand Hyprlock/PAM sera configuré, le téléphone sera la seconde option après le mot de passe.',
              ),
              SizedBox(height: 18),
              StepItem(
                number: 3,
                title: 'Déverrouillez avec Face ID',
                text: controller.pamConfigured
                    ? 'Le téléphone signe un challenge temporaire. Le PC vérifie la preuve et ouvre la session.'
                    : 'Après configuration de Hyprlock/PAM, le téléphone signe un challenge temporaire et le PC ouvre la session.',
              ),
            ],
          ),
        ),
        const SizedBox(height: 20),
        const SectionCard(
          title: 'Sécurité',
          subtitle: 'Le mot de passe Linux reste toujours disponible.',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              BulletLine(
                text:
                    'La clé privée reste sur le téléphone, protégée par la biométrie.',
              ),
              BulletLine(
                text:
                    'Le PC ne reçoit qu’une signature sur un challenge à usage unique.',
              ),
              BulletLine(
                text:
                    'La confirmation sur le PC est obligatoire : un téléphone seul ne suffit pas.',
              ),
              BulletLine(
                text:
                    'Aucune donnée biométrique ni aucun mot de passe ne quitte l’appareil.',
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _ServiceDownCard extends StatelessWidget {
  const _ServiceDownCard({required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Card(
      color: const Color(0xfffff8ec),
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Container(
              width: 48,
              height: 48,
              decoration: BoxDecoration(
                color: const Color(0xffffb74d).withValues(alpha: 0.2),
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Icon(
                Icons.power_settings_new,
                color: Color(0xff9a5b00),
              ),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Le service local ne répond pas',
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    controller.error ??
                        'Lancez lmu-service, puis actualisez cette page.',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                      height: 1.4,
                    ),
                  ),
                  const SizedBox(height: 10),
                  SelectableText(
                    controller.admin.socketPath,
                    style: TextStyle(
                      fontFamily: 'DejaVu Sans Mono',
                      fontSize: 11.5,
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 16),
            OutlinedButton.icon(
              onPressed: controller.refresh,
              icon: const Icon(Icons.refresh, size: 17),
              label: const Text('Réessayer'),
            ),
          ],
        ),
      ),
    );
  }
}

class _PamWarningCard extends StatelessWidget {
  const _PamWarningCard();

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Card(
      color: const Color(0xfffff8ec),
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Container(
              width: 48,
              height: 48,
              decoration: BoxDecoration(
                color: const Color(0xffffb74d).withValues(alpha: 0.2),
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Icon(
                Icons.admin_panel_settings_outlined,
                color: Color(0xff9a5b00),
              ),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Hyprlock/PAM n’est pas encore configuré sur ce PC',
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'Le service et l’association fonctionnent, mais le déverrouillage '
                    'de la session n’est pas actif. Le mot de passe Linux reste la seule option.',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                      height: 1.4,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    'Le module PAM et la configuration Hyprlock demandent les droits root.',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: const Color(0xff9a5b00),
                      height: 1.4,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _HeroCard extends StatelessWidget {
  const _HeroCard({required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    return Container(
      decoration: BoxDecoration(
        gradient: const LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [Color(0xff102c20), Color(0xff2c6e49)],
        ),
        borderRadius: BorderRadius.circular(24),
      ),
      child: LayoutBuilder(
        builder: (context, constraints) {
          final narrow = constraints.maxWidth < 560;
          final icon = Container(
            width: narrow ? 48 : 112,
            height: narrow ? 48 : 112,
            decoration: BoxDecoration(
              color: Colors.white.withValues(alpha: 0.07),
              shape: BoxShape.circle,
              border: Border.all(color: Colors.white.withValues(alpha: 0.08)),
            ),
            child: Icon(
              Icons.shield_outlined,
              size: narrow ? 26 : 54,
              color: kMint,
            ),
          );
          final body = Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (!narrow) ...[
                const StatusPill(
                  label: 'Service actif',
                  color: kMint,
                  icon: Icons.check_circle,
                ),
                const SizedBox(height: 18),
              ],
              Text(
                controller.hostName,
                style: TextStyle(
                  color: Colors.white,
                  fontSize: narrow ? 24 : 28,
                  fontWeight: FontWeight.w700,
                  letterSpacing: -0.8,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                controller.pamConfigured
                    ? 'Ce PC attend une preuve signée par un téléphone associé.'
                    : 'Service et association actifs. Le déverrouillage PAM n’est pas configuré.',
                style: const TextStyle(
                  color: Colors.white70,
                  fontSize: 14,
                  height: 1.4,
                ),
              ),
              const SizedBox(height: 20),
              Wrap(
                spacing: 24,
                runSpacing: 14,
                children: [
                  _HeroDatum(label: 'HOST_ID', value: controller.hostId ?? '—'),
                  _HeroDatum(
                    label: 'SOCKET',
                    value: controller.admin.socketPath,
                  ),
                ],
              ),
            ],
          );
          return Padding(
            padding: EdgeInsets.all(narrow ? 20 : 28),
            child: narrow
                ? Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          const StatusPill(
                            label: 'Service actif',
                            color: kMint,
                            icon: Icons.check_circle,
                          ),
                          const Spacer(),
                          icon,
                        ],
                      ),
                      const SizedBox(height: 16),
                      body,
                    ],
                  )
                : Row(
                    children: [
                      Expanded(child: body),
                      const SizedBox(width: 24),
                      icon,
                    ],
                  ),
          );
        },
      ),
    );
  }
}

class _HeroDatum extends StatelessWidget {
  const _HeroDatum({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 380),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            label,
            style: const TextStyle(
              color: Colors.white54,
              fontSize: 9.5,
              letterSpacing: 1.4,
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 4),
          SelectableText(
            value,
            style: const TextStyle(
              color: Colors.white,
              fontFamily: 'DejaVu Sans Mono',
              fontSize: 12,
              height: 1.4,
            ),
          ),
        ],
      ),
    );
  }
}

class _StatsRow extends StatelessWidget {
  const _StatsRow({required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final width = constraints.maxWidth < 760
            ? constraints.maxWidth
            : (constraints.maxWidth - 32) / 3;
        return Wrap(
          spacing: 16,
          runSpacing: 16,
          children: [
            SizedBox(
              width: width,
              child: _StatCard(
                icon: Icons.verified_user_outlined,
                label: 'Téléphones liés',
                value: '${controller.linkedCount}',
                hint: controller.pamConfigured
                    ? 'Peuvent demander un déverrouillage'
                    : 'Liés à un utilisateur local',
                color: kAccent,
              ),
            ),
            SizedBox(
              width: width,
              child: _StatCard(
                icon: Icons.person_off_outlined,
                label: 'Sans utilisateur',
                value: '${controller.unlinkedCount}',
                hint: 'Ne peuvent pas demander de déverrouillage',
                color: const Color(0xff9a5b00),
              ),
            ),
            SizedBox(
              width: width,
              child: _StatCard(
                icon: Icons.block_outlined,
                label: 'Révoqués',
                value: '${controller.revokedCount}',
                hint: 'Refusés à la vérification',
                color: const Color(0xffb3261e),
              ),
            ),
          ],
        );
      },
    );
  }
}

class _StatCard extends StatelessWidget {
  const _StatCard({
    required this.icon,
    required this.label,
    required this.value,
    required this.hint,
    required this.color,
  });

  final IconData icon;
  final String label;
  final String value;
  final String hint;
  final Color color;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Container(
              width: 44,
              height: 44,
              decoration: BoxDecoration(
                color: color.withValues(alpha: 0.1),
                borderRadius: BorderRadius.circular(13),
              ),
              child: Icon(icon, color: color, size: 22),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    label,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    value,
                    style: theme.textTheme.headlineSmall?.copyWith(
                      fontWeight: FontWeight.w700,
                      letterSpacing: -0.5,
                    ),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    hint,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                      fontSize: 11,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class PairingPage extends StatefulWidget {
  const PairingPage({
    super.key,
    required this.controller,
    required this.onDevices,
  });

  final AppController controller;
  final VoidCallback onDevices;

  @override
  State<PairingPage> createState() => _PairingPageState();
}

class _PairingPageState extends State<PairingPage> {
  PairingStart? _session;
  PairingStatus? _status;
  DeviceInfo? _confirmed;
  Timer? _timer;
  bool _starting = false;
  bool _confirming = false;
  bool _polling = false;
  String? _error;
  String? _notice;

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  int get _secondsLeft {
    final session = _session;
    if (session == null) return 0;
    final remaining =
        session.expiresAt - DateTime.now().millisecondsSinceEpoch ~/ 1000;
    return remaining < 0 ? 0 : remaining;
  }

  Future<void> _start() async {
    _timer?.cancel();
    setState(() {
      _starting = true;
      _error = null;
      _notice = null;
      _confirmed = null;
      _status = null;
      _session = null;
      _polling = false;
    });
    try {
      final session = await widget.controller.admin.startPairing();
      if (!mounted) return;
      setState(() {
        _session = session;
        _starting = false;
      });
      _timer = Timer.periodic(const Duration(seconds: 1), (_) => _poll());
      await _poll();
    } on AdminException catch (error) {
      if (!mounted) return;
      setState(() {
        _starting = false;
        _error = error.code == 'pairing_unavailable'
            ? 'Le service doit tourner en mode LAN avec TLS. '
                  'Redémarrez-le avec LMU_LAN=1 et une adresse LAN, puis réessayez.'
            : error.message;
      });
    }
  }

  Future<void> _poll() async {
    if (_polling) return;
    final session = _session;
    if (session == null) return;
    _polling = true;
    try {
      final status = await widget.controller.admin.pollPairing(
        session.pairingId,
      );
      if (!mounted || _session?.pairingId != session.pairingId) return;
      setState(() => _status = status);
      if (status.confirmed) {
        _timer?.cancel();
        setState(() => _confirmed = status.device);
        await widget.controller.refresh();
      } else if (status.refused || status.expired) {
        _timer?.cancel();
      }
    } on AdminException catch (error) {
      if (!mounted || _session?.pairingId != session.pairingId) return;
      _timer?.cancel();
      setState(() => _error = error.message);
    } finally {
      _polling = false;
    }
  }

  Future<void> _confirm() async {
    final session = _session;
    final proposal = _status?.proposal;
    if (session == null || proposal == null) return;
    setState(() {
      _confirming = true;
      _error = null;
    });
    try {
      final device = await widget.controller.admin.confirmPairing(
        pairingId: session.pairingId,
        deviceId: proposal.deviceId,
        fingerprint: proposal.fingerprint,
      );
      _timer?.cancel();
      if (!mounted) return;
      setState(() {
        _confirmed = device;
        _confirming = false;
        _status = null;
      });
      await widget.controller.refresh();
    } on AdminException catch (error) {
      if (!mounted) return;
      setState(() {
        _confirming = false;
        _error = error.message;
      });
    }
  }

  Future<void> _deny() async {
    final session = _session;
    if (session == null) return;
    setState(() {
      _confirming = true;
      _error = null;
    });
    try {
      await widget.controller.admin.denyPairing(session.pairingId);
      _timer?.cancel();
      if (!mounted) return;
      setState(() {
        _confirming = false;
        _session = null;
        _status = null;
        _notice = 'Association refusée. Aucun appareil n’a été enregistré.';
      });
    } on AdminException catch (error) {
      if (!mounted) return;
      setState(() {
        _confirming = false;
        _error = error.message;
      });
    }
  }

  void _close() {
    _timer?.cancel();
    setState(() {
      _session = null;
      _status = null;
      _error = null;
      _notice = null;
      _confirmed = null;
    });
  }

  @override
  Widget build(BuildContext context) {
    if (_confirmed != null) return _confirmedView(context, _confirmed!);
    if (_session == null) return _idleView(context);
    return _sessionView(context, _session!);
  }

  Widget _idleView(BuildContext context) {
    final theme = Theme.of(context);
    return ListView(
      padding: const EdgeInsets.all(32),
      children: [
        const PageHeader(
          title: 'Associer un téléphone',
          subtitle: 'Une association temporaire, confirmée sur ce PC.',
        ),
        if (_error != null) ...[
          const SizedBox(height: 20),
          ErrorBanner(
            message: _error!,
            title: 'Association impossible',
            onRetry: _start,
          ),
        ],
        if (_notice != null) ...[
          const SizedBox(height: 20),
          _NoticeBanner(message: _notice!),
        ],
        EmptyState(
          icon: Icons.qr_code_2_rounded,
          title: 'Prêt à associer un téléphone',
          message:
              'Affichez un QR code temporaire. Sur le téléphone, ouvrez '
              'l’application, scannez le code, puis confirmez l’association sur ce PC.',
          action: FilledButton.icon(
            onPressed: _starting ? null : _start,
            icon: _starting
                ? const SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.qr_code_2),
            label: Text(_starting ? 'Préparation…' : 'Afficher un QR code'),
          ),
        ),
        Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 560),
            child: Card(
              color: const Color(0xfff0f5f1),
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(Icons.info_outline, color: theme.colorScheme.primary),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'Le service doit être lancé en mode LAN TLS. '
                        'Le QR contient l’empreinte du certificat : '
                        'l’application refuse tout autre certificat.',
                        style: theme.textTheme.bodySmall?.copyWith(height: 1.4),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ],
    );
  }

  Widget _sessionView(BuildContext context, PairingStart session) {
    return ListView(
      padding: const EdgeInsets.all(32),
      children: [
        PageHeader(
          title: 'Associer un téléphone',
          subtitle:
              'Scannez le QR avec l’application, puis confirmez sur ce PC.',
          actions: [
            OutlinedButton.icon(
              onPressed: _close,
              icon: const Icon(Icons.close, size: 18),
              label: const Text('Masquer le QR'),
            ),
          ],
        ),
        const SizedBox(height: 20),
        LayoutBuilder(
          builder: (context, constraints) {
            final qr = _QrCard(session: session, secondsLeft: _secondsLeft);
            final panel = _sessionPanel(context, session);
            if (constraints.maxWidth < 820) {
              return Column(children: [qr, const SizedBox(height: 20), panel]);
            }
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(flex: 5, child: qr),
                const SizedBox(width: 20),
                Expanded(flex: 4, child: panel),
              ],
            );
          },
        ),
      ],
    );
  }

  Widget _sessionPanel(BuildContext context, PairingStart session) {
    final status = _status;
    if (_error != null) {
      return Column(
        children: [
          ErrorBanner(
            message: _error!,
            title: 'Association interrompue',
            onRetry: _start,
          ),
          const SizedBox(height: 16),
          _waitingCard(context, session),
        ],
      );
    }
    if (status?.pending == true && status?.proposal != null) {
      return _proposalCard(context, status!.proposal!);
    }
    if (status?.expired == true) {
      return _expiredCard(context);
    }
    if (status?.refused == true) {
      return _refusedCard(context);
    }
    return _waitingCard(context, session);
  }

  Widget _waitingCard(BuildContext context, PairingStart session) {
    final theme = Theme.of(context);
    final seconds = _secondsLeft;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    'En attente du téléphone',
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
                StatusPill(
                  label: '$seconds s',
                  color: seconds < 30
                      ? theme.colorScheme.error
                      : theme.colorScheme.primary,
                  icon: Icons.timer_outlined,
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              'Le QR est valable jusqu’à expiration. Le PC affichera les '
              'informations du téléphone avant de confirmer.',
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
                height: 1.4,
              ),
            ),
            const SizedBox(height: 20),
            const LinearProgressIndicator(
              minHeight: 4,
              borderRadius: BorderRadius.all(Radius.circular(4)),
            ),
            const SizedBox(height: 22),
            const StepItem(
              number: 1,
              title: 'Scannez le QR',
              text:
                  'Sur le téléphone, ouvrez l’application et scannez le code affiché.',
            ),
            const SizedBox(height: 16),
            const StepItem(
              number: 2,
              title: 'Vérifiez le PC',
              text:
                  'L’application affiche le nom, l’adresse et l’empreinte TLS de ce PC.',
            ),
            const SizedBox(height: 16),
            const StepItem(
              number: 3,
              title: 'Confirmez ici',
              text:
                  'Le téléphone envoie sa clé publique. Vérifiez le nom, puis confirmez sur ce PC.',
            ),
          ],
        ),
      ),
    );
  }

  Widget _proposalCard(BuildContext context, PairingProposal proposal) {
    final theme = Theme.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Container(
                  width: 48,
                  height: 48,
                  decoration: BoxDecoration(
                    color: theme.colorScheme.primaryContainer,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Icon(
                    Icons.smartphone,
                    color: theme.colorScheme.primary,
                  ),
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Un téléphone demande à s’associer',
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        'Vérifiez les informations avant d’autoriser l’accès.',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 20),
            Container(
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: theme.colorScheme.surfaceContainerHighest.withValues(
                  alpha: 0.35,
                ),
                borderRadius: BorderRadius.circular(14),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    proposal.deviceName,
                    style: theme.textTheme.titleLarge?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'Nouvel appareil',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: 14),
                  CopyValue(
                    label: 'device_id',
                    value: proposal.deviceId,
                    mono: true,
                  ),
                  const SizedBox(height: 10),
                  CopyValue(
                    label: 'empreinte de la clé',
                    value: proposal.fingerprint,
                    mono: true,
                  ),
                  const SizedBox(height: 10),
                  CopyValue(
                    label: 'clé publique (préfixe)',
                    value: shortValue(proposal.publicKey, max: 42),
                    mono: true,
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
            Text(
              'Cette confirmation est la seule preuve locale. Si vous n’êtes '
              'pas à l’origine de cette demande, refusez.',
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
                height: 1.4,
              ),
            ),
            const SizedBox(height: 18),
            if (_confirming) const LinearProgressIndicator(minHeight: 3),
            const SizedBox(height: 14),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton(
                    onPressed: _confirming ? null : _deny,
                    child: const Text('Refuser'),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: FilledButton.icon(
                    onPressed: _confirming ? null : _confirm,
                    icon: _confirming
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Icon(Icons.verified_user, size: 18),
                    label: const Text('Confirmer'),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _expiredCard(BuildContext context) {
    return SectionCard(
      title: 'QR expiré',
      subtitle: 'Aucun appareil n’a été enregistré.',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'La session d’association a expiré. Créez une nouvelle session pour réessayer.',
          ),
          const SizedBox(height: 16),
          FilledButton.icon(
            onPressed: _start,
            icon: const Icon(Icons.refresh),
            label: const Text('Nouvelle session'),
          ),
        ],
      ),
    );
  }

  Widget _refusedCard(BuildContext context) {
    return SectionCard(
      title: 'Association refusée',
      subtitle: 'Aucun appareil n’a été enregistré.',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text('La demande a été refusée sur ce PC.'),
          const SizedBox(height: 16),
          FilledButton.icon(
            onPressed: _start,
            icon: const Icon(Icons.refresh),
            label: const Text('Nouvelle session'),
          ),
        ],
      ),
    );
  }

  Widget _confirmedView(BuildContext context, DeviceInfo device) {
    final theme = Theme.of(context);
    return ListView(
      padding: const EdgeInsets.all(32),
      children: [
        PageHeader(
          title: 'Téléphone associé',
          subtitle: widget.controller.pamConfigured
              ? 'L’appareil peut maintenant demander un déverrouillage.'
              : 'L’appareil est associé. Le déverrouillage sera actif après configuration de Hyprlock/PAM.',
          actions: [
            OutlinedButton.icon(
              onPressed: widget.onDevices,
              icon: const Icon(Icons.smartphone, size: 18),
              label: const Text('Voir les appareils'),
            ),
          ],
        ),
        const SizedBox(height: 24),
        Card(
          color: const Color(0xffeef8f1),
          child: Padding(
            padding: const EdgeInsets.all(28),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Container(
                  width: 64,
                  height: 64,
                  decoration: BoxDecoration(
                    color: theme.colorScheme.primary,
                    shape: BoxShape.circle,
                  ),
                  child: Icon(
                    Icons.check_rounded,
                    color: theme.colorScheme.onPrimary,
                    size: 32,
                  ),
                ),
                const SizedBox(width: 20),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        device.displayName,
                        style: theme.textTheme.headlineSmall?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        'Association confirmée localement.',
                        style: theme.textTheme.bodyMedium?.copyWith(
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                      const SizedBox(height: 16),
                      CopyValue(
                        label: 'device_id',
                        value: device.deviceId,
                        mono: true,
                      ),
                      const SizedBox(height: 10),
                      CopyValue(
                        label: 'empreinte',
                        value: device.fingerprint,
                        mono: true,
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 20),
        const SectionCard(
          title: 'Prochaine étape',
          subtitle: 'Le téléphone est prêt.',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              BulletLine(text: 'Verrouillez votre session avec Hyprlock.'),
              BulletLine(
                text:
                    'Ouvrez l’application sur le téléphone et choisissez ce PC.',
              ),
              BulletLine(
                text:
                    'Confirmez avec Face ID. Le PC consomme l’autorisation une seule fois.',
              ),
            ],
          ),
        ),
        const SizedBox(height: 20),
        Wrap(
          spacing: 10,
          runSpacing: 10,
          children: [
            FilledButton.icon(
              onPressed: _start,
              icon: const Icon(Icons.add_link),
              label: const Text('Associer un autre téléphone'),
            ),
            OutlinedButton.icon(
              onPressed: widget.onDevices,
              icon: const Icon(Icons.smartphone),
              label: const Text('Gérer les appareils'),
            ),
          ],
        ),
      ],
    );
  }
}

class _QrCard extends StatelessWidget {
  const _QrCard({required this.session, required this.secondsLeft});

  final PairingStart session;
  final int secondsLeft;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    'QR d’association',
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
                StatusPill(
                  label: '$secondsLeft s',
                  color: theme.colorScheme.primary,
                  icon: Icons.timer_outlined,
                ),
              ],
            ),
            const SizedBox(height: 16),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(16),
                border: Border.all(color: theme.colorScheme.outlineVariant),
              ),
              child: QrImageView(
                data: session.qrUri.toString(),
                size: 250,
                backgroundColor: Colors.white,
                padding: EdgeInsets.zero,
              ),
            ),
            const SizedBox(height: 16),
            Text(
              session.hostName,
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
              ),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 3),
            Text(
              '${session.host}:${session.port}',
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 10),
            SelectableText(
              'TLS ${shortFingerprint(session.fingerprint)}',
              style: TextStyle(
                fontFamily: 'DejaVu Sans Mono',
                fontSize: 11.5,
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 8),
            Text(
              'L’application n’accepte que ce certificat.',
              textAlign: TextAlign.center,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _NoticeBanner extends StatelessWidget {
  const _NoticeBanner({required this.message});

  final String message;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: theme.colorScheme.secondaryContainer.withValues(alpha: 0.5),
        borderRadius: BorderRadius.circular(14),
      ),
      child: Row(
        children: [
          Icon(Icons.info_outline, color: theme.colorScheme.primary),
          const SizedBox(width: 10),
          Expanded(child: Text(message)),
        ],
      ),
    );
  }
}

class DevicesPage extends StatelessWidget {
  const DevicesPage({
    super.key,
    required this.controller,
    required this.onPair,
  });

  final AppController controller;
  final VoidCallback onPair;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final linked = controller.devices
        .where((device) => device.canRequestUnlock)
        .toList(growable: false);
    final unlinked = controller.devices
        .where((device) => !device.revoked && !device.hasUser)
        .toList(growable: false);
    final revoked = controller.devices
        .where((device) => device.revoked)
        .toList(growable: false);
    final sectionStyle = theme.textTheme.titleSmall?.copyWith(
      fontWeight: FontWeight.w700,
      color: theme.colorScheme.onSurfaceVariant,
      letterSpacing: 0.2,
    );
    return ListView(
      padding: const EdgeInsets.all(32),
      children: [
        PageHeader(
          title: 'Appareils',
          subtitle: 'Les téléphones associés à ce PC et leur état.',
          actions: [
            OutlinedButton.icon(
              onPressed: controller.loading ? null : controller.refresh,
              icon: const Icon(Icons.refresh, size: 18),
              label: const Text('Actualiser'),
            ),
            FilledButton.icon(
              onPressed: onPair,
              icon: const Icon(Icons.add_link, size: 18),
              label: const Text('Associer un téléphone'),
            ),
          ],
        ),
        const SizedBox(height: 24),
        if (controller.loading) const LinearProgressIndicator(minHeight: 2),
        if (!controller.serviceUp && !controller.loading) ...[
          ErrorBanner(
            message: controller.error ?? 'Le service local ne répond pas.',
            title: 'Liste indisponible',
            onRetry: controller.refresh,
          ),
          const SizedBox(height: 20),
        ],
        if (!controller.loading && !controller.pamConfigured) ...[
          const _PamWarningCard(),
          const SizedBox(height: 20),
        ],
        if (controller.devices.isEmpty &&
            !controller.loading &&
            controller.serviceUp)
          EmptyState(
            icon: Icons.smartphone,
            title: 'Aucun téléphone associé',
            message:
                'Associez votre premier téléphone avec un QR code. '
                'Le mot de passe Linux reste utilisable.',
            action: FilledButton.icon(
              onPressed: onPair,
              icon: const Icon(Icons.qr_code_2),
              label: const Text('Associer un téléphone'),
            ),
          ),
        if (linked.isNotEmpty) ...[
          Text('LIÉS À UN UTILISATEUR', style: sectionStyle),
          const SizedBox(height: 10),
          ...linked.map(
            (device) => Padding(
              padding: const EdgeInsets.only(bottom: 12),
              child: _DeviceCard(
                device: device,
                onRevoke: () => _revoke(context, device),
              ),
            ),
          ),
        ],
        if (unlinked.isNotEmpty) ...[
          const SizedBox(height: 18),
          Text('SANS UTILISATEUR LOCAL', style: sectionStyle),
          const SizedBox(height: 6),
          Text(
            'Ces téléphones ne peuvent pas demander de déverrouillage. '
            'Révoquez-les s’ils ne sont plus utilisés.',
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
              height: 1.4,
            ),
          ),
          const SizedBox(height: 10),
          ...unlinked.map(
            (device) => Padding(
              padding: const EdgeInsets.only(bottom: 12),
              child: _DeviceCard(
                device: device,
                onRevoke: () => _revoke(context, device),
              ),
            ),
          ),
        ],
        if (revoked.isNotEmpty) ...[
          const SizedBox(height: 18),
          Text('RÉVOQUÉS', style: sectionStyle),
          const SizedBox(height: 10),
          ...revoked.map(
            (device) => Padding(
              padding: const EdgeInsets.only(bottom: 12),
              child: _DeviceCard(device: device),
            ),
          ),
        ],
      ],
    );
  }

  Future<void> _revoke(BuildContext context, DeviceInfo device) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text('Révoquer ${device.displayName} ?'),
        content: const Text(
          'Le téléphone ne pourra plus demander de déverrouillage. '
          'Toute autorisation en cours sera refusée. '
          'Le mot de passe Linux reste disponible.\n\n'
          'Cette action est immédiate.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: const Text('Annuler'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(dialogContext).colorScheme.error,
            ),
            onPressed: () => Navigator.pop(dialogContext, true),
            child: const Text('Révoquer'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await controller.revoke(device);
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('${device.displayName} révoqué.')),
        );
      }
    } on AdminException catch (error) {
      if (context.mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text(error.message)));
      }
    }
  }
}

class _DeviceCard extends StatelessWidget {
  const _DeviceCard({required this.device, this.onRevoke});

  final DeviceInfo device;
  final VoidCallback? onRevoke;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final revoked = device.revoked;
    final linked = !revoked && device.hasUser;
    final unlinked = !revoked && !device.hasUser;
    final statusColor = revoked
        ? theme.colorScheme.error
        : linked
        ? kAccent
        : const Color(0xff9a5b00);
    final statusIcon = revoked
        ? Icons.block
        : linked
        ? Icons.check_circle
        : Icons.person_off_outlined;
    final iconColor = revoked
        ? theme.colorScheme.outline
        : linked
        ? theme.colorScheme.primary
        : const Color(0xff9a5b00);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Container(
              width: 48,
              height: 48,
              decoration: BoxDecoration(
                color: iconColor.withValues(alpha: 0.1),
                borderRadius: BorderRadius.circular(14),
              ),
              child: Icon(Icons.smartphone, color: iconColor),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Wrap(
                    crossAxisAlignment: WrapCrossAlignment.center,
                    spacing: 10,
                    runSpacing: 6,
                    children: [
                      Text(
                        device.displayName,
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      StatusPill(
                        label: revoked
                            ? 'Révoqué'
                            : linked
                            ? 'Lié'
                            : 'Non lié',
                        color: statusColor,
                        icon: statusIcon,
                      ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  SelectableText(
                    device.deviceId,
                    style: TextStyle(
                      fontFamily: 'DejaVu Sans Mono',
                      fontSize: 11.5,
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 24,
                    runSpacing: 8,
                    children: [
                      _Meta(
                        label: 'Empreinte',
                        value: shortFingerprint(device.fingerprint),
                      ),
                      _Meta(
                        label: 'Associé le',
                        value: formatDate(device.enrolledAt),
                      ),
                      _Meta(
                        label: 'Utilisateur',
                        value: device.user ?? 'Aucun',
                      ),
                      if (device.revokedAt != null)
                        _Meta(
                          label: 'Révoqué le',
                          value: formatDate(device.revokedAt!),
                        ),
                    ],
                  ),
                  if (unlinked) ...[
                    const SizedBox(height: 10),
                    Text(
                      'Aucun utilisateur local lié : ce téléphone ne peut pas '
                      'demander de déverrouillage.',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: const Color(0xff9a5b00),
                        height: 1.4,
                      ),
                    ),
                  ],
                ],
              ),
            ),
            if (!revoked && onRevoke != null) ...[
              const SizedBox(width: 16),
              OutlinedButton.icon(
                onPressed: onRevoke,
                icon: const Icon(Icons.link_off, size: 17),
                label: const Text('Révoquer'),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _Meta extends StatelessWidget {
  const _Meta({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          label.toUpperCase(),
          style: TextStyle(
            fontSize: 9.5,
            letterSpacing: 1.1,
            fontWeight: FontWeight.w700,
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 2),
        Text(
          value,
          style: theme.textTheme.bodySmall?.copyWith(
            fontFamily: 'DejaVu Sans Mono',
            fontSize: 11.5,
          ),
        ),
      ],
    );
  }
}
