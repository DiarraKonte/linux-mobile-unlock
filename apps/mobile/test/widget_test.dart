import 'package:flutter_test/flutter_test.dart';
import 'package:lmu_mobile/main.dart';

void main() {
  testWidgets('approval screen shows the test-only warning', (tester) async {
    await tester.pumpWidget(const LmuApp());
    await tester.pump();

    expect(find.text('Linux Mobile Unlock — test'), findsOneWidget);
    expect(find.text('1. Identité du téléphone'), findsOneWidget);
  });
}
