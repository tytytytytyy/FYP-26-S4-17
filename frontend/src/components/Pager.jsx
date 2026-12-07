// "123 entries · 50 per page   Previous  Page 1 of 3  Next" under a table.
export default function Pager({ total, page, pageSize, onPage, noun = ['entry', 'entries'] }) {
  if (!total) return null
  const pages = Math.max(1, Math.ceil(total / pageSize))
  return (
    <div className="sensors-bar small muted">
      <span>
        {total} {total === 1 ? noun[0] : noun[1]} · {pageSize} per page
      </span>
      <span className="pager">
        <button type="button" className="btn btn-sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
          Previous
        </button>
        <span>
          Page {page} of {pages}
        </span>
        <button type="button" className="btn btn-sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>
          Next
        </button>
      </span>
    </div>
  )
}
