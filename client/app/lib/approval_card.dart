import 'package:flutter/material.dart';

import 'core.dart';

/// A login to a relay's /admin page: shown until it is answered or expires.
class AdminLoginCard extends StatelessWidget {
  final Approval approval;
  final ValueChanged<bool> onDecide;

  const AdminLoginCard({super.key, required this.approval, required this.onDecide});

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Card(
      color: cs.tertiaryContainer,
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('Admin login waiting', style: Theme.of(context).textTheme.titleMedium),
          const SizedBox(height: 6),
          Text('Relay: ${approval.relay}'),
          Text('From: ${approval.ip}'),
          if (approval.agent.isNotEmpty) Text(approval.agent, style: Theme.of(context).textTheme.bodySmall),
          Text('Asked ${approval.age} s ago'),
          const SizedBox(height: 6),
          const Text('Approve only if you are logging in right now.'),
          const SizedBox(height: 8),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            OutlinedButton(onPressed: () => onDecide(false), child: const Text('Refuse')),
            const SizedBox(width: 8),
            FilledButton(onPressed: () => onDecide(true), child: const Text('Approve')),
          ]),
        ]),
      ),
    );
  }
}
