import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:lmu_mobile/src/manual_page.dart';

void main() {
  testWidgets('manual diagnostic screen stays available', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: ManualTestPage()));
    await tester.pump();

    expect(find.text('Test manuel (jalon 2)'), findsOneWidget);
    expect(find.text('1. Identité du téléphone'), findsOneWidget);
  });
}
