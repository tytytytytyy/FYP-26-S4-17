// Fields and operators for detection rule conditions (UC-SU-40 S-1). Must match backend/app/rules.py.

export const FIELDS = {
  src_ip: { label: 'Source IP', kind: 'ip' },
  dst_ip: { label: 'Destination IP', kind: 'ip' },
  src_port: { label: 'Source port', kind: 'number', min: 0, max: 65535, whole: true },
  dst_port: { label: 'Destination port', kind: 'number', min: 0, max: 65535, whole: true },
  protocol: { label: 'Protocol number', kind: 'number', min: 0, max: 255, whole: true, hint: '6 TCP, 17 UDP, 1 ICMP' },
  total_bytes: { label: 'Bytes', kind: 'number', min: 0, whole: true },
  duration_ms: { label: 'Duration (ms)', kind: 'number', min: 0, whole: false },
}

export const OPERATORS = {
  equals: 'equals',
  not_equals: 'not equals',
  greater_than: 'greater than',
  less_than: 'less than',
  in_range: 'in range',
  in_subnet: 'in subnet',
}

const IP_OPERATORS = ['equals', 'not_equals', 'in_subnet']
const NUMBER_OPERATORS = ['equals', 'not_equals', 'greater_than', 'less_than', 'in_range']

export function operatorsFor(field) {
  return FIELDS[field].kind === 'ip' ? IP_OPERATORS : NUMBER_OPERATORS
}

export const SEVERITIES = ['Low', 'Medium', 'High', 'Critical']

// Attack categories that have a MITRE mapping (backend/app/mitre.py). Others are allowed too.
export const CATEGORIES = [
  'Bot', 'DDoS', 'DoS GoldenEye', 'DoS Hulk', 'DoS Slowhttptest', 'DoS slowloris', 'FTP-Patator',
  'Heartbleed', 'Infiltration', 'PortScan', 'SSH-Patator', 'Web Attack Brute Force',
  'Web Attack Sql Injection', 'Web Attack XSS',
]

export function blankCondition() {
  return { field: 'dst_port', operator: 'equals', value: '', value_to: '' }
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/

function checkIp(text, subnet) {
  if (text.includes(':')) return true // IPv6: the backend checks it
  if (!subnet) return IPV4.test(text)
  const [ip, bits, extra] = text.split('/')
  return extra === undefined && IPV4.test(ip) && /^\d{1,2}$/.test(bits || '') && Number(bits) <= 32
}

// The message shown next to a condition (UC-SU-40 8a), or null when it is fine.
export function conditionError(c) {
  const f = FIELDS[c.field]
  const value = c.value.trim()
  if (f.kind === 'ip') {
    if (!value) return `Enter a ${f.label.toLowerCase()}`
    if (c.operator === 'in_subnet') return checkIp(value, true) ? null : 'Enter an IP range like 10.0.0.0/24'
    return checkIp(value, false) ? null : 'Enter an IP like 10.0.0.5'
  }
  const check = (text) => {
    if (text.trim() === '') return 'Enter a value'
    const n = Number(text)
    if (!Number.isFinite(n) || (f.whole && !Number.isInteger(n))) return `Enter a ${f.whole ? 'whole ' : ''}number`
    if (n < f.min || (f.max !== undefined && n > f.max)) {
      return f.max !== undefined ? `Must be between ${f.min} and ${f.max}` : `Must be ${f.min} or more`
    }
    return null
  }
  const first = check(value)
  if (first || c.operator !== 'in_range') return first
  const second = check(c.value_to || '')
  if (second) return `Second value: ${second.toLowerCase()}`
  return Number(c.value_to) < Number(value) ? 'The second value must not be below the first' : null
}

export function describeCondition(c) {
  const text = `${FIELDS[c.field].label} ${OPERATORS[c.operator]} ${c.value}`
  return c.operator === 'in_range' ? `${text} to ${c.value_to}` : text
}

export function describeConditions(rule) {
  return rule.conditions.map(describeCondition).join(rule.match === 'all' ? ' AND ' : ' OR ')
}

export function RuleStatus({ active }) {
  return <span className={`status-pill ${active ? 'status-online' : 'status-inactive'}`}>{active ? 'Active' : 'Inactive'}</span>
}
