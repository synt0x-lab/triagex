import { Link } from '@tanstack/react-router';
import type { ReactNode } from 'react';

import type { Notification } from '@/features/notifications/api';

/** A link to the subject of a notification (the same targets as the e-mails). */
export function NotificationLink({
  notification: n,
  className,
  onClick,
  children,
}: {
  notification: Notification;
  className?: string;
  onClick?: () => void;
  children: ReactNode;
}) {
  const common = { className, onClick };
  if (n.kind === 'account_security') {
    return (
      <Link to="/account" {...common}>
        {children}
      </Link>
    );
  }
  if (n.kind === 'accounts_disabled_inactive') {
    return (
      <Link to="/users" search={{ disabled: 'sso_inactive' }} {...common}>
        {children}
      </Link>
    );
  }
  if (n.kind === 'intel_problem') {
    return (
      <Link to="/vulnerability-intelligence" {...common}>
        {children}
      </Link>
    );
  }
  if (n.kind === 'archived' && n.params.asset_id) {
    return (
      <Link to="/assets/$assetId" params={{ assetId: String(n.params.asset_id) }} {...common}>
        {children}
      </Link>
    );
  }
  if (n.kind === 'archived' && n.params.team_id) {
    return (
      <Link to="/teams/$teamId" params={{ teamId: String(n.params.team_id) }} {...common}>
        {children}
      </Link>
    );
  }
  if (n.kind === 'proposal_waiting' && n.count > 1) {
    return (
      <Link to="/proposals" {...common}>
        {children}
      </Link>
    );
  }
  if (n.kind === 'assigned' && n.count > 1) {
    return (
      <Link to="/findings" search={{ assignee: 'me' }} {...common}>
        {children}
      </Link>
    );
  }
  if (n.kind === 'held_waiting' && n.params.scan_id) {
    return (
      <Link to="/scans/$scanId" params={{ scanId: String(n.params.scan_id) }} {...common}>
        {children}
      </Link>
    );
  }
  if (n.finding_id && n.kind !== 'digest') {
    return (
      <Link to="/findings/$findingId" params={{ findingId: String(n.finding_id) }} {...common}>
        {children}
      </Link>
    );
  }
  if (n.product_id) {
    return (
      <Link to="/products/$productId" params={{ productId: String(n.product_id) }} {...common}>
        {children}
      </Link>
    );
  }
  return (
    <Link to="/" {...common}>
      {children}
    </Link>
  );
}
