// Coloured severity label (Critical / High / Medium / Low), the same on every page.
export default function SeverityChip({ severity }) {
  const level = (severity || '').toLowerCase()
  return <span className={`chip sev sev-${level}`}>{severity}</span>
}
