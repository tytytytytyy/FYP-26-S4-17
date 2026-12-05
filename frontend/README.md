# Vigil frontend (React + Vite)

## Run it

You need the backend running first (see the main README). Then:

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. Use `localhost`, not `127.0.0.1`, or the backend blocks the requests (CORS).

To test login: sign up, copy the token from the `[email to ...] Verify your account` line in the backend terminal,
open `http://localhost:5173/verify?token=<token>`, then log in.

## Where things are

| File | What it does |
| --- | --- |
| `src/App.jsx` | All the routes. Built pages are listed in `PAGES`. |
| `src/nav.js` | The sidebar menu: every page's path, label, owner and which roles can open it. |
| `src/api.js` | `api()` for calling the backend. Adds the login token and turns errors into messages. |
| `src/auth.js` | Saves the login token and role in the browser. |
| `src/components/AppLayout.jsx` | The sidebar frame every page after login sits in. |
| `src/components/PageHeader.jsx` | The title row at the top of each page (title, subtitle, Live chip, role). |
| `src/pages/` | One file per page. |
| `src/styles.css` | All the styling. Colours match the Figma wireframes. |

## Add your page

1. Make a branch off `main`, e.g. `leika/sensors-page`.
2. Create your page in `src/pages/`, e.g. `Sensors.jsx`:

```jsx
import { useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'

export default function Sensors() {
  const { role } = useOutletContext()
  const [sensors, setSensors] = useState([])
  const [error, setError] = useState('')

  useEffect(() => {
    api('/api/sensors', { auth: true })
      .then((data) => setSensors(data.items))
      .catch((err) => setError(err.message))
  }, [])

  return (
    <>
      <PageHeader title="Sensors" subtitle="A sensor shows Offline after 3 minutes without a heartbeat." role={role} />
      {error && <div className="banner banner-error">{error}</div>}
      {/* your table here */}
    </>
  )
}
```

3. In `src/App.jsx`, import it and add one line to `PAGES`:

```jsx
import Sensors from './pages/Sensors.jsx'

const PAGES = {
  '/dashboard': <Dashboard />,
  '/sensors': <Sensors />,
}
```

4. The menu item already exists in `src/nav.js`. If your page needs a new path or different roles, change it there.
   Pages a role cannot open show a lock in the menu and a "locked" message, so you don't need your own role check.
5. Run `npm run build` before you push. CI runs the same command.

## Calling the backend

```js
api('/api/sensors', { auth: true })                                         // GET
api('/api/sensors', { method: 'POST', body: { name: 'Office' }, auth: true }) // POST with JSON
```

- `auth: true` sends the login token. Leave it out only for sign-up, verify, login and password reset.
- On an error it throws, and `err.message` is the backend's `detail`, ready to show on the page. `err.status` is the HTTP code.
- If the session has expired (401), the user is sent back to the login page automatically.
- Set `VITE_API_URL` in `frontend/.env` if the backend is not on `http://localhost:8000`.

## Live updates, CSV export and severity chips

```jsx
import { useAlertSocket } from '../live.js'
import { downloadAlertsCsv } from '../api.js'
import SeverityChip from '../components/SeverityChip.jsx'

// alert.created / alert.updated arrive here as they happen. Reconnects on its own.
const live = useAlertSocket((msg) => {
  if (msg.type === 'alert.created') setAlerts((list) => [msg.data, ...list])
})
<PageHeader title="Alert Queue" role={role} live={live} />   // green "Live" chip while connected

// Export CSV button (U-09): pass the queue's current filters
<button className="btn" onClick={() => downloadAlertsCsv({ status, severity, q })}>Export CSV</button>

<SeverityChip severity={alert.severity} />                  // Critical / High / Medium / Low colours
```

## Useful CSS classes

`card`, `btn`, `btn btn-primary`, `field` (label + input), `banner banner-error` / `banner-warning` / `banner-success` / `banner-info`, `chip`, `muted`.
