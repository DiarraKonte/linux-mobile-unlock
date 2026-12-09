import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';

import 'manual_page.dart';
import 'native.dart';
import 'pairing.dart';
import 'pairing_page.dart';
import 'protocol.dart';
import 'unlock_page.dart';

class HomePage extends StatefulWidget {
  const HomePage({super.key});

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  final PairedPcStore _store = PairedPcStore();

  List<PairedPc> _pcs = <PairedPc>[];
  String? _publicKey;
  String? _deviceId;
  String? _error;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final pcs = await _store.load();
      final exists = await SecureKey.hasKey();
      String? key;
      String? deviceId;
      if (exists) {
        key = await SecureKey.publicKey();
        if (key != null) {
          deviceId = deviceIdForPublicKey(decodeBase64Url(key));
        }
      }
      if (!mounted) return;
      setState(() {
        _pcs = pcs;
        _publicKey = key;
        _deviceId = deviceId;
        _loading = false;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _error = 'Identité indisponible : $error';
        _loading = false;
      });
    }
  }

  Future<void> _createIdentity() async {
    setState(() => _error = null);
    try {
      final key = await SecureKey.generateKey();
      final deviceId = deviceIdForPublicKey(decodeBase64Url(key));
      if (!mounted) return;
      setState(() {
        _publicKey = key;
        _deviceId = deviceId;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() => _error = error.toString());
    }
  }

  Future<void> _resetIdentity() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Recréer l\'identité ?'),
        content: const Text(
          'L\'ancienne clé sera supprimée de la Secure Enclave. '
          'Les PC mémorisés sur cet iPhone seront aussi supprimés, car ils '
          'sont liés à cette clé. Le PC garde l\'ancien appareil actif : '
          'révoquez-le avec lmu-cli revoke.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Annuler'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Recréer'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await SecureKey.deleteKey();
      await _store.save(<PairedPc>[]);
      final key = await SecureKey.generateKey();
      final deviceId = deviceIdForPublicKey(decodeBase64Url(key));
      if (!mounted) return;
      setState(() {
        _publicKey = key;
        _deviceId = deviceId;
        _pcs = <PairedPc>[];
      });
    } catch (error) {
      if (!mounted) return;
      setState(() => _error = error.toString());
    }
  }

  Future<void> _openPairing() async {
    final key = _publicKey;
    final deviceId = _deviceId;
    if (key == null || deviceId == null) {
      _showMessage('Créez d\'abord l\'identité du téléphone.');
      return;
    }
    final pc = await Navigator.of(context).push<PairedPc>(
      MaterialPageRoute(
        builder: (_) => PairingPage(publicKey: key, deviceId: deviceId),
      ),
    );
    if (pc == null || !mounted) return;
    final conflict = _pcs.any(
      (existing) =>
          existing.hostId == pc.hostId && existing.fingerprint != pc.fingerprint,
    );
    final updated = await _store.add(pc);
    if (!mounted) return;
    setState(() => _pcs = updated);
    if (conflict) {
      await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          title: const Text('Identité TLS différente'),
          content: const Text(
            'Ce PC avait déjà une autre empreinte TLS. L\'ancienne entrée est '
            'conservée : l\'application ne remplace jamais automatiquement une '
            'identité TLS. Vérifiez la nouvelle empreinte sur le PC, puis '
            'supprimez l\'ancienne entrée si elle est fausse.',
          ),
          actions: [
            FilledButton(
              onPressed: () => Navigator.pop(context),
              child: const Text('Compris'),
            ),
          ],
        ),
      );
    }
  }

  Future<void> _openUnlock(PairedPc pc) async {
    final deviceId = _deviceId;
    if (deviceId == null) {
      _showMessage('Identité du téléphone absente.');
      return;
    }
    await Navigator.of(context).push<void>(
      MaterialPageRoute(
        builder: (_) => UnlockPage(pc: pc, deviceId: deviceId),
      ),
    );
  }

  Future<void> _delete(PairedPc pc) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text('Supprimer ${pc.name} de cet iPhone ?'),
        content: const Text(
          'Cette suppression est locale. Elle n\'envoie aucune commande au PC '
          'et ne révoque pas le téléphone côté Linux. Pour révoquer l\'appareil '
          'sur le PC, utilisez :\n\n'
          'lmu-cli list\n'
          'lmu-cli revoke --device-id <id>',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Annuler'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Supprimer localement'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    final remaining = await _store.remove(pc);
    if (!mounted) return;
    setState(() => _pcs = remaining);
  }

  void _showMessage(String message) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(message)));
  }

  String? get _phoneFingerprint {
    final key = _publicKey;
    if (key == null) return null;
    final digest = sha256.convert(decodeBase64Url(key)).bytes;
    return digest
        .sublist(0, 16)
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join(':');
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(title: const Text('Linux Mobile Unlock')),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                _identityCard(colors),
                const SizedBox(height: 12),
                _pcsCard(colors),
                const SizedBox(height: 12),
                FilledButton.icon(
                  onPressed: _publicKey == null ? null : _openPairing,
                  icon: const Icon(Icons.qr_code_scanner),
                  label: const Text('Ajouter un PC par QR code'),
                ),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  onPressed: () => Navigator.of(context).push<void>(
                    MaterialPageRoute(builder: (_) => const ManualTestPage()),
                  ),
                  icon: const Icon(Icons.science),
                  label: const Text('Test manuel (jalon 2)'),
                ),
                const SizedBox(height: 16),
                Text(
                  'Le QR ouvre une association temporaire. La confirmation sur '
                  'le PC reste obligatoire. Le mot de passe du PC reste la '
                  'solution de secours.',
                  style: TextStyle(color: colors.outline),
                  textAlign: TextAlign.center,
                ),
              ],
            ),
    );
  }

  Widget _identityCard(ColorScheme colors) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Identité de l\'iPhone',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 8),
            if (_publicKey == null)
              FilledButton.tonal(
                onPressed: _createIdentity,
                child: const Text('Créer l\'identité du téléphone'),
              )
            else ...[
              SelectableText('device_id : $_deviceId'),
              const SizedBox(height: 4),
              SelectableText('empreinte : ${_phoneFingerprint ?? ''}'),
              const SizedBox(height: 8),
              TextButton(
                onPressed: _resetIdentity,
                child: const Text('Supprimer et recréer l\'identité'),
              ),
            ],
            if (_error != null) ...[
              const SizedBox(height: 8),
              Text(_error!, style: TextStyle(color: colors.error)),
            ],
          ],
        ),
      ),
    );
  }

  Widget _pcsCard(ColorScheme colors) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'PC associés',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 8),
            if (_pcs.isEmpty)
              const Text(
                'Aucun PC. Sur le PC, lancez lmu-cli pair puis scannez le QR.',
              )
            else
              ..._pcs.map(
                (pc) => ListTile(
                  contentPadding: EdgeInsets.zero,
                  leading: const Icon(Icons.computer),
                  title: Text(pc.name),
                  subtitle: Text(
                    '${pc.address}\nTLS ${pc.fingerprint.substring(0, 16)}…',
                  ),
                  isThreeLine: true,
                  onTap: () => _openUnlock(pc),
                  trailing: PopupMenuButton<String>(
                    onSelected: (value) {
                      if (value == 'delete') _delete(pc);
                    },
                    itemBuilder: (context) => const [
                      PopupMenuItem(
                        value: 'delete',
                        child: Text('Supprimer de l\'iPhone'),
                      ),
                    ],
                  ),
                ),
              ),
            if (_pcs.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(
                'Touchez un PC pour demander un déverrouillage. '
                'La suppression locale ne révoque pas l\'appareil sur Linux.',
                style: TextStyle(color: colors.outline, fontSize: 12),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
