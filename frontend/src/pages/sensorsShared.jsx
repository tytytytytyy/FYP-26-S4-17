// Small pieces shared by the three Sensors pages (O-01, O-02, O-03).

export const TRIAL_SENSOR_LIMIT = 1

export function timeAgo(iso) {
  if (!iso) return 'never'
  const secs = Math.round((Date.now() - new Date(iso)) / 1000)
  if (secs < 60) return `${secs}s ago`
  if (secs < 3600) return `${Math.round(secs / 60)} min ago`
  return new Date(iso).toLocaleString()
}

export function connectedOn(iso) {
  return new Date(iso).toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' })
}

export function StatusBadge({ status }) {
  return <span className={`status-pill ${status === 'Online' ? 'status-online' : 'status-offline'}`}>{status}</span>
}
