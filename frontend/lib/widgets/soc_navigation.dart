import 'package:material_ui/material_ui.dart';

import '../theme/soc_theme.dart';

class SocNavigation extends StatelessWidget {
  const SocNavigation({
    super.key,
    required this.selected,
    required this.onDashboard,
    required this.onAlerts,
    required this.onThreatIntelligence,
    this.onNetworkAnalysis,
    this.compact = false,
  });

  final String selected;
  final VoidCallback onDashboard;
  final VoidCallback onAlerts;
  final VoidCallback onThreatIntelligence;
  final VoidCallback? onNetworkAnalysis;
  final bool compact;

  @override
  Widget build(BuildContext context) => Container(
    width: compact ? null : 76,
    decoration: BoxDecoration(
      color: SocColors.secondary,
      border: compact
          ? null
          : const Border(right: BorderSide(color: SocColors.border)),
    ),
    child: SafeArea(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: EdgeInsets.fromLTRB(
              compact ? 18 : 12,
              20,
              compact ? 16 : 12,
              24,
            ),
            child: compact
                ? Row(
                    children: [
                      _logo(),
                      const SizedBox(width: 12),
                      const Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'SOC COMMAND',
                              style: TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w800,
                                letterSpacing: .8,
                              ),
                            ),
                            SizedBox(height: 3),
                            Text(
                              'NETWORK ANALYSIS',
                              style: TextStyle(
                                color: SocColors.textSecondary,
                                fontSize: 9,
                                letterSpacing: 1.1,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  )
                : Center(
                    child: Tooltip(
                      message: 'SOC Command Center',
                      child: _logo(),
                    ),
                  ),
          ),
          if (compact)
            const Padding(
              padding: EdgeInsets.fromLTRB(20, 0, 20, 8),
              child: Text(
                'WORKSPACE',
                style: TextStyle(
                  color: SocColors.textSecondary,
                  fontSize: 10,
                  fontWeight: FontWeight.w700,
                  letterSpacing: 1.2,
                ),
              ),
            ),
          _NavigationItem(
            label: 'Dashboard',
            icon: Icons.space_dashboard_outlined,
            selected: selected == 'dashboard',
            onPressed: onDashboard,
            compact: compact,
          ),
          if (onNetworkAnalysis != null)
            _NavigationItem(
              label: 'Network analysis',
              icon: Icons.hub_outlined,
              selected: selected == 'network',
              onPressed: onNetworkAnalysis!,
              compact: compact,
            ),
          _NavigationItem(
            label: 'Alert queue',
            icon: Icons.rule_folder_outlined,
            selected: selected == 'alerts',
            onPressed: onAlerts,
            compact: compact,
          ),
          _NavigationItem(
            label: 'Threat intelligence',
            icon: Icons.travel_explore_outlined,
            selected: selected == 'intelligence',
            onPressed: onThreatIntelligence,
            compact: compact,
          ),
          const Spacer(),
          if (compact)
            Padding(
              padding: const EdgeInsets.all(16),
              child: Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: SocColors.card,
                  border: Border.all(color: SocColors.border),
                  borderRadius: BorderRadius.circular(14),
                ),
                child: const Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(Icons.history, color: SocColors.cyan, size: 17),
                        SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            'Historical analysis',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                        ),
                      ],
                    ),
                    SizedBox(height: 8),
                    Text(
                      'Imported PCAP detections. This workspace is not live monitoring.',
                      style: TextStyle(
                        color: SocColors.textSecondary,
                        fontSize: 11,
                        height: 1.45,
                      ),
                    ),
                  ],
                ),
              ),
            ),
        ],
      ),
    ),
  );

  Widget _logo() => Container(
    width: 44,
    height: 44,
    decoration: BoxDecoration(
      color: SocColors.brandBackground,
      borderRadius: BorderRadius.circular(13),
      border: Border.all(color: SocColors.primary.withValues(alpha: .55)),
    ),
    child: Stack(
      alignment: Alignment.center,
      children: [
        const Icon(Icons.shield_outlined, color: SocColors.primary, size: 27),
        Text(
          'S',
          style: TextStyle(
            color: SocColors.primary,
            fontWeight: FontWeight.w900,
            fontSize: 13,
          ),
        ),
      ],
    ),
  );
}

class _NavigationItem extends StatelessWidget {
  const _NavigationItem({
    required this.label,
    required this.icon,
    required this.selected,
    required this.onPressed,
    this.compact = false,
  });

  final String label;
  final IconData icon;
  final bool selected;
  final VoidCallback onPressed;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final button = Padding(
      padding: EdgeInsets.symmetric(horizontal: compact ? 12 : 10, vertical: 4),
      child: Material(
        color: selected ? SocColors.brandBackground : Colors.transparent,
        borderRadius: BorderRadius.circular(12),
        child: InkWell(
          key: ValueKey('nav-${label.toLowerCase().replaceAll(' ', '-')}'),
          onTap: onPressed,
          borderRadius: BorderRadius.circular(12),
          child: Container(
            constraints: const BoxConstraints(minHeight: 48, minWidth: 48),
            padding: EdgeInsets.symmetric(
              horizontal: compact ? 12 : 0,
              vertical: 8,
            ),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(12),
              border: Border.all(
                color: selected ? SocColors.primary : Colors.transparent,
              ),
            ),
            child: compact
                ? Row(
                    children: [
                      Icon(
                        icon,
                        size: 19,
                        color: selected
                            ? SocColors.primary
                            : SocColors.textSecondary,
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Text(
                          label,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            color: selected
                                ? SocColors.textPrimary
                                : SocColors.textSecondary,
                            fontSize: 12,
                            fontWeight: selected
                                ? FontWeight.w700
                                : FontWeight.w500,
                          ),
                        ),
                      ),
                      if (selected)
                        Container(
                          width: 4,
                          height: 18,
                          decoration: BoxDecoration(
                            color: SocColors.primary,
                            borderRadius: BorderRadius.circular(3),
                          ),
                        ),
                    ],
                  )
                : Center(
                    child: Icon(
                      icon,
                      size: 21,
                      color: selected
                          ? SocColors.primary
                          : SocColors.textSecondary,
                    ),
                  ),
          ),
        ),
      ),
    );
    return compact
        ? button
        : Tooltip(
            message: label,
            child: Semantics(label: label, button: true, child: button),
          );
  }
}
