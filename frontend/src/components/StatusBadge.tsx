import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert, XCircle } from 'lucide-react';

interface StatusBadgeProps {
  value: string | null | undefined;
}

export function StatusBadge({ value }: StatusBadgeProps) {
  const raw = (value || 'UNKNOWN').toUpperCase();

  if (raw === 'COMPLETED' || raw === 'VERIFIED' || raw === 'VERIFIED_UK' || raw === 'GRANTED' || raw === 'OBSERVED') {
    return (
      <span className="badge badge-ok">
        <CheckCircle2 size={13} aria-hidden="true" />
        {raw}
      </span>
    );
  }
  if (
    raw === 'INCONCLUSIVE' ||
    raw === 'PARTIALLY_VERIFIED' ||
    raw === 'UNVERIFIED' ||
    raw === 'UK_LOCATION_UNVERIFIED' ||
    raw === 'PARTIAL_OR_INFERRED' ||
    raw === 'CANCELLED'
  ) {
    return (
      <span className="badge badge-warn">
        <AlertTriangle size={13} aria-hidden="true" />
        {raw}
      </span>
    );
  }
  if (raw === 'FAILED' || raw === 'CONTRADICTORY' || raw === 'DENIED') {
    return (
      <span className="badge badge-err">
        {raw === 'CONTRADICTORY' ? (
          <ShieldAlert size={13} aria-hidden="true" />
        ) : (
          <XCircle size={13} aria-hidden="true" />
        )}
        {raw}
      </span>
    );
  }
  if (raw === 'RUNNING' || raw === 'PENDING') {
    return <span className="badge badge-info">{raw}</span>;
  }
  return (
    <span className="badge">
      <HelpCircle size={13} aria-hidden="true" />
      {raw}
    </span>
  );
}
