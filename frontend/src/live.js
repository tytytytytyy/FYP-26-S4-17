import { useEffect, useRef, useState } from 'react'
import { API_URL } from './api.js'
import { clearSession, getToken } from './auth.js'

const UNAUTHORIZED = 4401 // the backend closes the socket with this when the token is bad (formats.md section 4)

/**
 * Live messages from ws://<backend>/ws/alerts (alert.created, alert.updated, ...).
 * onMessage gets each parsed message: { type, data }. Reconnects on its own if the connection drops.
 * Returns true while connected, for the "Live" chip.
 *
 *   const live = useAlertSocket((msg) => { if (msg.type === 'alert.created') ... })
 */
export function useAlertSocket(onMessage) {
  const [connected, setConnected] = useState(false)
  const handler = useRef(onMessage)
  handler.current = onMessage

  useEffect(() => {
    let socket = null
    let retry = null
    let wait = 1000
    let stopped = false

    function open() {
      const token = getToken()
      if (!token) return
      const url = `${API_URL.replace(/^http/, 'ws')}/ws/alerts?token=${encodeURIComponent(token)}`
      socket = new WebSocket(url)
      socket.onopen = () => {
        wait = 1000
        setConnected(true)
      }
      socket.onmessage = (event) => {
        try {
          handler.current(JSON.parse(event.data))
        } catch {
          // ignore a message that is not JSON
        }
      }
      socket.onclose = (event) => {
        setConnected(false)
        if (stopped) return
        if (event.code === UNAUTHORIZED) {
          clearSession()
          window.location.assign('/login?expired=1')
          return
        }
        retry = setTimeout(open, wait)
        wait = Math.min(wait * 2, 15000)
      }
    }

    open()
    return () => {
      stopped = true
      clearTimeout(retry)
      if (socket) socket.close()
    }
  }, [])

  return connected
}
