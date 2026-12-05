import { Link } from 'react-router-dom'

// Vigil "Node V" logo from the Figma wireframes: three nodes joined in a V, then the "vigil" wordmark.
// tone="light" is for dark backgrounds (the navy log in panel), tone="dark" for light backgrounds.
const COLOURS = {
  light: { line: '#F1F5F9', ringFill: '#0B1220', accent: '#60A5FA', word: '#F1F5F9' },
  dark: { line: '#0F172A', ringFill: '#FFFFFF', accent: '#2563EB', word: '#0F172A' },
}

const WORDMARK =
  'M51.3739 28.1229H55.3273L60.1155 15.1612H56.4635L54.3071 21.8855C53.9477 23.0565 53.6694 24.2159 53.4028 25.4216C53.1245 24.2159 52.8347 23.0449 52.4753 21.8855L50.2957 15.1612H46.5973L51.3739 28.1229ZM61.484 28.1229H64.9621V15.1612H61.484V28.1229ZM63.223 13.4685C64.2665 13.4685 65.136 12.6802 65.136 11.6831C65.136 10.6977 64.2665 9.89771 63.223 9.89771C62.168 9.89771 61.3101 10.6977 61.3101 11.6831C61.3101 12.6802 62.168 13.4685 63.223 13.4685ZM73.2056 33.2473C76.8576 33.2473 79.4778 31.5315 79.4778 28.0186V15.1612H76.0577V17.3408H75.907C75.4316 16.309 74.365 14.9989 72.1854 14.9989C69.3102 14.9989 66.8987 17.2365 66.8987 21.6189C66.8987 25.9085 69.2522 27.9374 72.1738 27.9374C74.2723 27.9374 75.2925 26.8708 75.7678 25.8274H76.0345V28.2157C76.0345 29.9199 74.9563 30.7199 73.1825 30.7199C71.4898 30.7199 70.6898 29.9663 70.3652 29.2359L67.374 30.0707C67.9421 31.9256 69.9594 33.2473 73.2056 33.2473ZM73.2636 25.2941C71.455 25.2941 70.4695 23.8565 70.4695 21.5957C70.4695 19.3697 71.4318 17.7814 73.2636 17.7814C75.049 17.7814 76.0461 19.3002 76.0461 21.5957C76.0461 23.9144 75.0374 25.2941 73.2636 25.2941ZM81.9709 28.1229H85.449V15.1612H81.9709V28.1229ZM83.7099 13.4685C84.7534 13.4685 85.6229 12.6802 85.6229 11.6831C85.6229 10.6977 84.7534 9.89771 83.7099 9.89771C82.6549 9.89771 81.797 10.6977 81.797 11.6831C81.797 12.6802 82.6549 13.4685 83.7099 13.4685ZM91.4086 10.8484H87.9305V28.1229H91.4086V10.8484Z'

export default function Logo({ tone = 'dark', small = false, to = '/' }) {
  const c = COLOURS[tone === 'light' ? 'light' : 'dark']
  return (
    <Link className={`logo${small ? ' logo-small' : ''}`} to={to} aria-label="Vigil home">
      <svg viewBox="0 0 96 40" fill="none" aria-hidden="true">
        <path d="M8.12 9.38L19.99 31.25L31.87 9.38" stroke={c.line} strokeWidth="3.12" strokeLinecap="round" strokeLinejoin="round" />
        <circle cx="8.12" cy="9.38" r="4.37" fill={c.ringFill} stroke={c.accent} strokeWidth="2.81" />
        <circle cx="31.87" cy="9.38" r="4.69" fill={c.accent} />
        <circle cx="19.99" cy="31.25" r="5.31" fill={c.line} />
        <path d={WORDMARK} fill={c.word} />
      </svg>
    </Link>
  )
}
