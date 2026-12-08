import { STATUS_LABEL } from '../admin.js'

// Account status chip on the admin pages: Active (green), Unverified (grey), Suspended (red).
export default function StatusPill({ status }) {
  return <span className={`status-pill acct-${status}`}>{STATUS_LABEL[status] || status}</span>
}
