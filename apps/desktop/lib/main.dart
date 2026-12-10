import 'package:flutter/material.dart';

import 'src/admin.dart';
import 'src/pages.dart';
import 'src/ui.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const LmuDesktopApp());
}

class LmuDesktopApp extends StatefulWidget {
  const LmuDesktopApp({super.key});

  @override
  State<LmuDesktopApp> createState() => _LmuDesktopAppState();
}

class _LmuDesktopAppState extends State<LmuDesktopApp> {
  late final AppController _controller = AppController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Linux Mobile Unlock',
      debugShowCheckedModeBanner: false,
      theme: _buildTheme(),
      home: AppShell(controller: _controller),
    );
  }
}

ThemeData _buildTheme() {
  final scheme = ColorScheme.fromSeed(seedColor: kAccent);
  final base = ThemeData(colorScheme: scheme, useMaterial3: true);
  return base.copyWith(
    scaffoldBackgroundColor: const Color(0xfff4f6f2),
    cardTheme: CardThemeData(
      color: Colors.white,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: BorderSide(color: scheme.outlineVariant.withValues(alpha: 0.55)),
      ),
    ),
    dividerTheme: DividerThemeData(
      color: scheme.outlineVariant.withValues(alpha: 0.55),
      space: 1,
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 17),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
        textStyle: const TextStyle(fontWeight: FontWeight.w600),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 16),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
        textStyle: const TextStyle(fontWeight: FontWeight.w600),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: Colors.white,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(22)),
    ),
    snackBarTheme: SnackBarThemeData(
      behavior: SnackBarBehavior.floating,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
    ),
    chipTheme: base.chipTheme.copyWith(
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(999)),
      side: BorderSide.none,
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: Colors.white,
      elevation: 0,
      height: 68,
      indicatorColor: kMint.withValues(alpha: 0.45),
      labelTextStyle: const WidgetStatePropertyAll(
        TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
      ),
    ),
  );
}

class AppShell extends StatefulWidget {
  const AppShell({super.key, required this.controller});

  final AppController controller;

  @override
  State<AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<AppShell> {
  int _index = 0;

  @override
  void initState() {
    super.initState();
    widget.controller.refresh();
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: widget.controller,
      builder: (context, _) {
        final pages = <Widget>[
          OverviewPage(
            controller: widget.controller,
            onPair: () => setState(() => _index = 1),
            onDevices: () => setState(() => _index = 2),
          ),
          PairingPage(
            controller: widget.controller,
            onDevices: () => setState(() => _index = 2),
          ),
          DevicesPage(
            controller: widget.controller,
            onPair: () => setState(() => _index = 1),
          ),
        ];
        final content = IndexedStack(index: _index, children: pages);
        return LayoutBuilder(
          builder: (context, constraints) {
            if (constraints.maxWidth < 320) {
              return const Scaffold(
                body: Center(
                  child: Padding(
                    padding: EdgeInsets.all(20),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Icon(Icons.open_in_full, size: 36),
                        SizedBox(height: 12),
                        Text(
                          'Fenêtre trop étroite',
                          textAlign: TextAlign.center,
                          style: TextStyle(fontWeight: FontWeight.w700),
                        ),
                        SizedBox(height: 6),
                        Text(
                          'Agrandissez la fenêtre pour afficher l’interface.',
                          textAlign: TextAlign.center,
                        ),
                      ],
                    ),
                  ),
                ),
              );
            }
            if (constraints.maxWidth < 900) {
              return Scaffold(
                body: Column(
                  children: [
                    _CompactHeader(controller: widget.controller),
                    Expanded(child: content),
                  ],
                ),
                bottomNavigationBar: NavigationBar(
                  selectedIndex: _index,
                  onDestinationSelected: (index) =>
                      setState(() => _index = index),
                  destinations: const [
                    NavigationDestination(
                      icon: Icon(Icons.space_dashboard_outlined),
                      selectedIcon: Icon(Icons.space_dashboard),
                      label: 'Accueil',
                    ),
                    NavigationDestination(
                      icon: Icon(Icons.qr_code_2_outlined),
                      selectedIcon: Icon(Icons.qr_code_2),
                      label: 'Associer',
                    ),
                    NavigationDestination(
                      icon: Icon(Icons.smartphone_outlined),
                      selectedIcon: Icon(Icons.smartphone),
                      label: 'Appareils',
                    ),
                  ],
                ),
              );
            }
            return Scaffold(
              body: Row(
                children: [
                  _Sidebar(
                    index: _index,
                    onSelect: (index) => setState(() => _index = index),
                    controller: widget.controller,
                  ),
                  Expanded(child: content),
                ],
              ),
            );
          },
        );
      },
    );
  }
}

class _Sidebar extends StatelessWidget {
  const _Sidebar({
    required this.index,
    required this.onSelect,
    required this.controller,
  });

  final int index;
  final ValueChanged<int> onSelect;
  final AppController controller;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 252,
      color: kInk,
      child: SafeArea(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(24, 28, 24, 24),
              child: Row(
                children: [
                  Container(
                    width: 42,
                    height: 42,
                    decoration: BoxDecoration(
                      color: kMint,
                      borderRadius: BorderRadius.circular(13),
                    ),
                    child: const Icon(Icons.lock_open_rounded, color: kInk),
                  ),
                  const SizedBox(width: 12),
                  const Expanded(
                    child: Text(
                      'Linux Mobile\nUnlock',
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 15,
                        height: 1.15,
                        fontWeight: FontWeight.w700,
                        letterSpacing: -0.2,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            _NavItem(
              icon: Icons.space_dashboard_outlined,
              label: 'Vue d’ensemble',
              selected: index == 0,
              onTap: () => onSelect(0),
            ),
            _NavItem(
              icon: Icons.qr_code_2_rounded,
              label: 'Associer un téléphone',
              selected: index == 1,
              onTap: () => onSelect(1),
            ),
            _NavItem(
              icon: Icons.smartphone_rounded,
              label: 'Appareils',
              selected: index == 2,
              onTap: () => onSelect(2),
            ),
            const Spacer(),
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
              child: Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: Colors.white.withValues(alpha: 0.06),
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Row(
                  children: [
                    Icon(
                      controller.serviceUp
                          ? Icons.check_circle
                          : Icons.cancel_outlined,
                      size: 18,
                      color: controller.serviceUp
                          ? kMint
                          : const Color(0xffffb4a7),
                    ),
                    const SizedBox(width: 9),
                    Expanded(
                      child: Text(
                        controller.serviceUp
                            ? 'Service actif'
                            : 'Service arrêté',
                        style: const TextStyle(
                          color: Colors.white70,
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            const Padding(
              padding: EdgeInsets.fromLTRB(24, 0, 24, 22),
              child: Text(
                'Jalon 4 · v0.1',
                style: TextStyle(
                  color: Colors.white38,
                  fontSize: 11,
                  letterSpacing: 0.3,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _CompactHeader extends StatelessWidget {
  const _CompactHeader({required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    return Container(
      color: kInk,
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
      child: SafeArea(
        bottom: false,
        child: Row(
          children: [
            Container(
              width: 34,
              height: 34,
              decoration: BoxDecoration(
                color: kMint,
                borderRadius: BorderRadius.circular(10),
              ),
              child: const Icon(Icons.lock_open_rounded, color: kInk, size: 20),
            ),
            const SizedBox(width: 10),
            const Expanded(
              child: Text(
                'Linux Mobile Unlock',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 14,
                  fontWeight: FontWeight.w700,
                  letterSpacing: -0.2,
                ),
              ),
            ),
            const SizedBox(width: 8),
            StatusPill(
              label: controller.serviceUp ? 'Actif' : 'Arrêté',
              color: controller.serviceUp ? kMint : const Color(0xffffb4a7),
              icon: controller.serviceUp
                  ? Icons.check_circle
                  : Icons.cancel_outlined,
            ),
          ],
        ),
      ),
    );
  }
}

class _NavItem extends StatelessWidget {
  const _NavItem({
    required this.icon,
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final IconData icon;
  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 2),
      child: Material(
        color: selected
            ? Colors.white.withValues(alpha: 0.09)
            : Colors.transparent,
        borderRadius: BorderRadius.circular(12),
        child: InkWell(
          borderRadius: BorderRadius.circular(12),
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 12),
            child: Row(
              children: [
                Icon(icon, size: 20, color: selected ? kMint : Colors.white60),
                const SizedBox(width: 12),
                Expanded(
                  child: Text(
                    label,
                    style: TextStyle(
                      color: selected ? Colors.white : Colors.white70,
                      fontSize: 13.5,
                      fontWeight: selected ? FontWeight.w600 : FontWeight.w400,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
