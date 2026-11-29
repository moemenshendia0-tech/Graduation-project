import 'package:material_ui/material_ui.dart' show Brightness;
import 'package:flutter_test/flutter_test.dart';

import 'package:network_traffic_dashboard/theme/soc_theme.dart';

void main() {
  test('Premium Enterprise SOC palette is applied to shared surfaces', () {
    final theme = SocTheme.dark;

    expect(SocColors.background.toARGB32(), 0xFF07080C);
    expect(SocColors.secondary.toARGB32(), 0xFF0D0F16);
    expect(SocColors.card.toARGB32(), 0xFF0D0F16);
    expect(SocColors.elevated.toARGB32(), 0xFF12141C);
    expect(SocColors.primary.toARGB32(), 0xFFC6FF3D);
    expect(SocColors.radialGlow.toARGB32(), 0xFF2A0A1A);
    expect(SocColors.brandForeground, SocColors.background);
    expect(SocColors.cyan.toARGB32(), 0xFF22D3B6);
    expect(SocColors.textPrimary.toARGB32(), 0xFFEEF0F6);
    expect(SocColors.textSecondary.toARGB32(), 0xFF9AA0B4);
    expect(SocColors.border.toARGB32(), 0xFF1C1F2B);
    expect(SocColors.severity('high').toARGB32(), 0xFFFF5C85);
    expect(SocColors.severity('medium').toARGB32(), 0xFFFFB020);
    expect(SocColors.severity('low').toARGB32(), 0xFF22D3B6);
    expect(SocColors.suricata.toARGB32(), 0xFF6C8CFF);

    expect(theme.brightness, Brightness.dark);
    expect(theme.scaffoldBackgroundColor, SocColors.background);
    expect(theme.colorScheme.surface, SocColors.card);
    expect(theme.colorScheme.primary, SocColors.primary);
    expect(theme.colorScheme.onPrimary, SocColors.brandForeground);
    expect(theme.textTheme.bodyMedium?.fontFamily, 'Space Grotesk');
    expect(theme.colorScheme.secondary, SocColors.cyan);
    expect(theme.colorScheme.tertiary, SocColors.primary);
    expect(theme.cardTheme.color, SocColors.card);
    expect(theme.drawerTheme.backgroundColor, SocColors.secondary);
    expect(theme.inputDecorationTheme.fillColor, SocColors.secondary);
    expect(theme.dialogTheme.backgroundColor, SocColors.card);
  });
}
