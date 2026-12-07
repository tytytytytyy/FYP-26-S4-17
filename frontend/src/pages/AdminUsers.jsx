import { useEffect, useState } from 'react'
import { Link, useNavigate, useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import { isStaff, planName, query, roleName, shortDate } from '../admin.js'
import PageHeader from '../components/PageHeader.jsx'
import Pager from '../components/Pager.jsx'
import StatusPill from '../components/StatusPill.jsx'

const PAGE_SIZE = 50

// S-01 User Accounts (UC-AD-08 search users): customer and staff accounts across every workspace.
export default function AdminUsers() {
  const { role } = useOutletContext()
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [q, setQ] = useState('')
  const [type, setType] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')

  // Wait until typing stops before searching.
  useEffect(() => {
    const t = setTimeout(() => {
      setQ(search.trim())
      setPage(1)
    }, 300)
    return () => clearTimeout(t)
  }, [search])

  useEffect(() => {
    let stale = false
    setError('')
    api(`/api/admin/users?${query({ q, role: type, status, page, page_size: PAGE_SIZE })}`, { auth: true })
      .then((d) => !stale && setData(d))
      .catch((err) => !stale && setError(err.message))
    return () => {
      stale = true
    }
  }, [q, type, status, page])

  const filtered = q || type || status

  return (
    <>
      <PageHeader title="User Accounts" subtitle="Customer and staff accounts across every workspace." role={role}>
        <Link to="/admin/staff/new" className="btn btn-primary btn-sm">
          Create Staff Account
        </Link>
      </PageHeader>
      {error && <div className="banner banner-error page-banner">{error}</div>}

      <section className="card sensors-card">
        <div className="sensors-row">
          <div className="field sensors-grow">
            <label htmlFor="u-search">Search</label>
            <input
              id="u-search"
              type="search"
              placeholder="Name, email or workspace"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <div className="field filter">
            <label htmlFor="u-type">Type</label>
            <select id="u-type" value={type} onChange={(e) => { setType(e.target.value); setPage(1) }}>
              <option value="">Customers and staff</option>
              <option value="customer">Customers</option>
              <option value="ml_engineer">ML Engineers</option>
              <option value="admin">Admins</option>
            </select>
          </div>
          <div className="field filter">
            <label htmlFor="u-status">Status</label>
            <select id="u-status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1) }}>
              <option value="">All</option>
              <option value="active">Active</option>
              <option value="unverified">Unverified</option>
              <option value="suspended">Suspended</option>
            </select>
          </div>
        </div>

        {!data ? (
          !error && <p className="muted">Loading accounts…</p>
        ) : data.items.length === 0 ? (
          <p className="empty">{filtered ? 'No accounts match your search.' : 'No accounts yet.'}</p>
        ) : (
          <table className="sensors-table admin-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th>Type</th>
                <th>Workspace / Role</th>
                <th>Status</th>
                <th>Created</th>
                <th>
                  <span className="sr-only">Action</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((u) => (
                <tr key={u.id} onClick={() => navigate(`/admin/users/${u.id}`)}>
                  <td>
                    <Link to={`/admin/users/${u.id}`} onClick={(e) => e.stopPropagation()}>
                      {u.name}
                    </Link>
                  </td>
                  <td>{u.email}</td>
                  <td>{isStaff(u.role) ? 'Staff' : 'Customer'}</td>
                  <td>
                    {isStaff(u.role) ? (
                      roleName(u.role)
                    ) : (
                      <>
                        {u.company || <span className="muted">No workspace</span>}
                        <div className="small muted">
                          {roleName(u.role)}
                          {u.plan ? ` · ${planName(u.plan)}` : ''}
                        </div>
                      </>
                    )}
                  </td>
                  <td>
                    <StatusPill status={u.status} />
                  </td>
                  <td className="mono nowrap">{shortDate(u.created_at)}</td>
                  <td className="nowrap">
                    <Link
                      to={`/admin/users/${u.id}`}
                      className="btn btn-sm"
                      onClick={(e) => e.stopPropagation()}
                    >
                      View
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {data && <Pager total={data.total} page={page} pageSize={PAGE_SIZE} onPage={setPage} noun={['account', 'accounts']} />}
      </section>
    </>
  )
}
