import 'package:flutter/material.dart';

import 'src/home_page.dart';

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
      home: const HomePage(),
    );
  }
}
