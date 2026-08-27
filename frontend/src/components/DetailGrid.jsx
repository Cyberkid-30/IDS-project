/**
 * Label/value list used for read-only detail panels (alert connection info,
 * signature metadata, system/network config). Shared so every page renders
 * these rows identically instead of each keeping its own copy.
 */
export default function DetailGrid({ rows }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {rows.map(([label, value]) => (
        <div key={label} style={{ display: 'flex', justifyContent: 'space-between', gap: 12 }}>
          <span className="cell-muted" style={{ fontSize: 12 }}>{label}</span>
          <span className="mono" style={{ fontSize: 12.5, textAlign: 'right' }}>{value ?? '—'}</span>
        </div>
      ))}
    </div>
  );
}
