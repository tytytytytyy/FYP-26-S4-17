import { useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'
import { FEEDBACK_CATEGORIES, stars } from '../feedback.js'

const PAGE_SIZE = 50

function sentOn(iso) {
  return new Date(iso).toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' })
}

// S-05 Customer Feedback (UC-AD-18): feedback from every workspace, newest first, 50 a page.
export default function AdminFeedback() {
  const { role } = useOutletContext()
  const [filters, setFilters] = useState({ category: '', rating: '', status: '' })
  const [page, setPage] = useState(1)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [marking, setMarking] = useState(null)

  useEffect(() => {
    const params = new URLSearchParams({ page, page_size: PAGE_SIZE })
    Object.entries(filters).forEach(([k, v]) => v && params.set(k, v))
    let stale = false
    setError('')
    api(`/api/admin/feedback?${params}`, { auth: true })
      .then((d) => !stale && setData(d))
      .catch((err) => !stale && setError(err.message))
    return () => {
      stale = true
    }
  }, [filters, page])

  function setFilter(name, value) {
    setFilters((f) => ({ ...f, [name]: value }))
    setPage(1)
  }

  async function markReviewed(id) {
    setMarking(id)
    try {
      const updated = await api(`/api/admin/feedback/${id}/review`, { method: 'POST', auth: true })
      setData((d) => ({
        ...d,
        // With the New filter on, a reviewed entry leaves the list.
        items:
          filters.status === 'New'
            ? d.items.filter((f) => f.id !== id)
            : d.items.map((f) => (f.id === id ? updated : f)),
        total: filters.status === 'New' ? d.total - 1 : d.total,
      }))
    } catch (err) {
      setError(err.message)
    } finally {
      setMarking(null)
    }
  }

  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1
  const filtered = Object.values(filters).some(Boolean)

  return (
    <>
      <PageHeader title="Customer Feedback" subtitle="Feedback sent from customer workspaces." role={role} />
      {error && <div className="banner banner-error feedback-banner">{error}</div>}

      <section className="card sensors-card">
        <div className="sensors-row">
          <div className="field filter">
            <label htmlFor="f-category">Category</label>
            <select id="f-category" value={filters.category} onChange={(e) => setFilter('category', e.target.value)}>
              <option value="">All</option>
              {FEEDBACK_CATEGORIES.map((c) => (
                <option key={c}>{c}</option>
              ))}
            </select>
          </div>
          <div className="field filter">
            <label htmlFor="f-rating">Rating</label>
            <select id="f-rating" value={filters.rating} onChange={(e) => setFilter('rating', e.target.value)}>
              <option value="">All</option>
              {[5, 4, 3, 2, 1].map((n) => (
                <option key={n} value={n}>
                  {stars(n)} ({n})
                </option>
              ))}
            </select>
          </div>
          <div className="field filter">
            <label htmlFor="f-status">Status</label>
            <select id="f-status" value={filters.status} onChange={(e) => setFilter('status', e.target.value)}>
              <option value="">All</option>
              <option>New</option>
              <option>Reviewed</option>
            </select>
          </div>
        </div>

        {!data ? (
          !error && <p className="muted">Loading feedback…</p>
        ) : data.items.length === 0 ? (
          <p className="empty">{filtered ? 'No feedback matches these filters.' : 'No user feedback found.'}</p>
        ) : (
          <table className="sensors-table feedback-table">
            <thead>
              <tr>
                <th>Sent</th>
                <th>Workspace</th>
                <th>From</th>
                <th>Category</th>
                <th>Rating</th>
                <th>Comments</th>
                <th>Status</th>
                <th>
                  <span className="sr-only">Action</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((f) => (
                <tr key={f.id}>
                  <td className="mono nowrap">{sentOn(f.created_at)}</td>
                  <td>{f.workspace || <span className="muted">Deleted workspace</span>}</td>
                  <td>
                    {f.sender ? (
                      <>
                        {f.sender.name}
                        <div className="small muted">{f.sender.email}</div>
                      </>
                    ) : (
                      <span className="muted">Deleted user</span>
                    )}
                  </td>
                  <td className="nowrap">{f.category}</td>
                  <td className="stars nowrap" aria-label={`${f.rating} out of 5`}>
                    {stars(f.rating)}
                  </td>
                  <td className="feedback-comments">{f.comments}</td>
                  <td>
                    <span className={`status-pill ${f.status === 'New' ? 'status-new' : 'status-reviewed'}`}>
                      {f.status}
                    </span>
                  </td>
                  <td className="nowrap">
                    {f.status === 'New' && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => markReviewed(f.id)}
                        disabled={marking === f.id}
                      >
                        {marking === f.id ? 'Saving…' : 'Mark Reviewed'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {data && data.total > 0 && (
          <div className="sensors-bar small muted">
            <span>
              {data.total} {data.total === 1 ? 'entry' : 'entries'} · {PAGE_SIZE} per page
            </span>
            <span className="pager">
              <button type="button" className="btn btn-sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>
                Previous
              </button>
              <span>
                Page {page} of {pages}
              </span>
              <button type="button" className="btn btn-sm" disabled={page >= pages} onClick={() => setPage(page + 1)}>
                Next
              </button>
            </span>
          </div>
        )}
      </section>
    </>
  )
}
