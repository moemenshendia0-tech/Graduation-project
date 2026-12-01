import 'package:material_ui/material_ui.dart';

abstract final class SocColors {
  static const background = Color(0xFF07080C);
  static const secondary = Color(0xFF0D0F16);
  static const card = Color(0xFF0D0F16);
  static const surface2 = Color(0xFF12141C);
  static const elevated = Color(0xFF12141C);
  static const primary = Color(0xFFC6FF3D);
  static const brandBackground = Color(0xFF1A2208);
  static const brandForeground = background;
  static const radialGlow = Color(0xFF2A0A1A);
  static const borderSecondary = Color(0xFF2A2E3D);
  static const highBackground = Color(0xFF3A0A1C);
  static const mediumBackground = Color(0xFF3D2E0A);
  static const lowBorder = Color(0xFF0E3A33);
  static const highText = Color(0xFFFF5C85);
  static const cyan = Color(0xFF22D3B6);
  static const suricata = Color(0xFF6C8CFF);
  static const textPrimary = Color(0xFFEEF0F6);
  static const textSecondary = Color(0xFF9AA0B4);
  static const textMuted = textSecondary;
  static const border = Color(0xFF1C1F2B);

  static const critical = Color(0xFFFF2E63);
  static const high = Color(0xFFFF2E63);
  static const medium = Color(0xFFFFB020);
  static const low = Color(0xFF22D3B6);
  static const informational = textSecondary;

  // Source colors stay independent from severity colors so source attribution
  // remains readable and consistent across charts, filters, and details.
  static const native = suricata;
  static const zeek = cyan;
  static const project = medium;

  static Color severity(String value) => switch (value.toLowerCase()) {
    'critical' => critical,
    'high' => highText,
    'medium' => medium,
    'low' => low,
    'informational' || 'info' => informational,
    _ => textSecondary,
  };
}

class SocPageBackground extends StatelessWidget {
  const SocPageBackground({super.key, required this.child});
  final Widget child;
  @override
  Widget build(BuildContext context) => DecoratedBox(
    decoration: BoxDecoration(
      color: SocColors.background,
      gradient: RadialGradient(
        center: Alignment.topRight,
        radius: 1.25,
        colors: [
          SocColors.radialGlow.withValues(alpha: .62),
          SocColors.background,
        ],
        stops: const [0, 1],
      ),
    ),
    child: child,
  );
}

abstract final class SocTheme {
  static ThemeData get dark {
    final colors =
        ColorScheme.fromSeed(
          seedColor: SocColors.primary,
          brightness: Brightness.dark,
          surface: SocColors.card,
          primary: SocColors.primary,
          secondary: SocColors.cyan,
          error: SocColors.critical,
        ).copyWith(
          primary: SocColors.primary,
          onPrimary: SocColors.brandForeground,
          secondary: SocColors.cyan,
          onSecondary: SocColors.background,
          tertiary: SocColors.primary,
          error: SocColors.critical,
          onError: SocColors.textPrimary,
          surface: SocColors.card,
          surfaceContainerLowest: SocColors.background,
          surfaceContainerLow: SocColors.secondary,
          surfaceContainer: SocColors.card,
          surfaceContainerHigh: SocColors.elevated,
          surfaceContainerHighest: SocColors.elevated,
          onSurface: SocColors.textPrimary,
          onSurfaceVariant: SocColors.textSecondary,
          outline: SocColors.border,
          outlineVariant: SocColors.border,
        );
    final outline = OutlineInputBorder(
      borderRadius: BorderRadius.circular(10),
      borderSide: const BorderSide(color: SocColors.border),
    );

    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: colors,
      scaffoldBackgroundColor: SocColors.background,
      canvasColor: SocColors.background,
      cardTheme: CardThemeData(
        color: SocColors.card,
        elevation: 0,
        shadowColor: Colors.transparent,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(18),
          side: const BorderSide(color: SocColors.border),
        ),
        margin: EdgeInsets.zero,
      ),
      appBarTheme: const AppBarTheme(
        backgroundColor: SocColors.background,
        foregroundColor: SocColors.textPrimary,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        centerTitle: false,
      ),
      drawerTheme: const DrawerThemeData(
        backgroundColor: SocColors.secondary,
        surfaceTintColor: Colors.transparent,
      ),
      dividerTheme: const DividerThemeData(
        color: SocColors.border,
        thickness: 1,
        space: 24,
      ),
      textTheme: const TextTheme(
        displaySmall: TextStyle(
          color: SocColors.textPrimary,
          fontFamily: 'Space Grotesk',
          fontFamilyFallback: ['Segoe UI', 'Arial'],
          fontSize: 32,
          fontWeight: FontWeight.w700,
          letterSpacing: -0.8,
        ),
        headlineSmall: TextStyle(
          color: SocColors.textPrimary,
          fontFamily: 'Space Grotesk',
          fontFamilyFallback: ['Segoe UI', 'Arial'],
          fontSize: 22,
          fontWeight: FontWeight.w700,
          letterSpacing: -0.35,
        ),
        titleLarge: TextStyle(
          color: SocColors.textPrimary,
          fontFamily: 'Space Grotesk',
          fontFamilyFallback: ['Segoe UI', 'Arial'],
          fontSize: 18,
          fontWeight: FontWeight.w700,
        ),
        titleMedium: TextStyle(
          color: SocColors.textPrimary,
          fontFamily: 'Space Grotesk',
          fontFamilyFallback: ['Segoe UI', 'Arial'],
          fontWeight: FontWeight.w600,
        ),
        bodyLarge: TextStyle(
          color: SocColors.textPrimary,
          height: 1.45,
          fontFamily: 'Space Grotesk',
          fontFamilyFallback: ['Segoe UI', 'Arial'],
        ),
        bodyMedium: TextStyle(
          color: SocColors.textPrimary,
          height: 1.4,
          fontFamily: 'Space Grotesk',
          fontFamilyFallback: ['Segoe UI', 'Arial'],
        ),
        bodySmall: TextStyle(
          color: SocColors.textSecondary,
          height: 1.4,
          fontFamily: 'Space Grotesk',
          fontFamilyFallback: ['Segoe UI', 'Arial'],
        ),
        labelLarge: TextStyle(
          fontFamily: 'Space Grotesk',
          fontFamilyFallback: ['Segoe UI', 'Arial'],
          fontWeight: FontWeight.w600,
          letterSpacing: .1,
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: SocColors.secondary,
        border: outline,
        enabledBorder: outline,
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: SocColors.primary, width: 1.4),
        ),
        errorBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: SocColors.critical),
        ),
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 13,
          vertical: 12,
        ),
        hintStyle: const TextStyle(color: SocColors.textMuted, fontSize: 13),
        labelStyle: const TextStyle(color: SocColors.textSecondary),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: SocColors.primary,
          foregroundColor: SocColors.brandForeground,
          disabledBackgroundColor: SocColors.elevated,
          disabledForegroundColor: SocColors.textMuted,
          minimumSize: const Size(40, 40),
          padding: const EdgeInsets.symmetric(horizontal: 15, vertical: 11),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(9)),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: SocColors.textPrimary,
          side: const BorderSide(color: SocColors.border),
          minimumSize: const Size(40, 40),
          padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 10),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(9)),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(
          foregroundColor: SocColors.cyan,
          minimumSize: const Size(40, 40),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        ),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: SocColors.elevated,
        selectedColor: SocColors.primary.withValues(alpha: .18),
        disabledColor: SocColors.secondary,
        side: const BorderSide(color: SocColors.border),
        labelStyle: const TextStyle(color: SocColors.textPrimary, fontSize: 12),
        secondaryLabelStyle: const TextStyle(color: SocColors.cyan),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(9)),
        padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 2),
      ),
      dataTableTheme: const DataTableThemeData(
        headingRowColor: WidgetStatePropertyAll(SocColors.secondary),
        dataRowColor: WidgetStatePropertyAll(Colors.transparent),
        headingTextStyle: TextStyle(
          color: SocColors.textSecondary,
          fontWeight: FontWeight.w700,
          fontSize: 11,
        ),
        dataTextStyle: TextStyle(color: SocColors.textPrimary, fontSize: 12),
        dividerThickness: 1,
        horizontalMargin: 14,
      ),
      snackBarTheme: SnackBarThemeData(
        backgroundColor: SocColors.elevated,
        contentTextStyle: const TextStyle(color: SocColors.textPrimary),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        behavior: SnackBarBehavior.floating,
      ),
      tooltipTheme: const TooltipThemeData(
        decoration: BoxDecoration(
          color: SocColors.elevated,
          borderRadius: BorderRadius.all(Radius.circular(7)),
        ),
        textStyle: TextStyle(color: SocColors.textPrimary, fontSize: 11),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: SocColors.card,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: const BorderSide(color: SocColors.border),
        ),
      ),
    );
  }
}
