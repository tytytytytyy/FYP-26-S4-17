import { useEffect, useRef, useState } from 'react'
import { api } from '../api.js'
import { FEEDBACK_CATEGORIES, FEEDBACK_MAX } from '../feedback.js'

// U-14 Send Feedback (UC-SU-22): category, a 1 to 5 rating and comments, opened from the sidebar.
export default function FeedbackDialog({ onClose }) {
  const [category, setCategory] = useState('')
  const [rating, setRating] = useState(0)
  const [hover, setHover] = useState(0)
  const [comments, setComments] = useState('')
  const [missing, setMissing] = useState({})
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [sent, setSent] = useState(false)
  const firstRef = useRef(null)
  const doneRef = useRef(null)

  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && !busy && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose, busy])

  useEffect(() => {
    ;(sent ? doneRef : firstRef).current?.focus()
  }, [sent])

  const tooLong = comments.trim().length > FEEDBACK_MAX

  async function submit(e) {
    e.preventDefault()
    const gaps = { category: !category, rating: !rating, comments: !comments.trim() }
    setMissing(gaps)
    if (gaps.category || gaps.rating || gaps.comments || tooLong) return
    setBusy(true)
    setError('')
    try {
      await api('/api/feedback', { method: 'POST', auth: true, body: { category, rating, comments } })
      setSent(true)
    } catch (err) {
      // Keep what they typed so they can try again (UC-SU-22 8a).
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="overlay" onClick={() => !busy && onClose()}>
      <div
        className="card dialog dialog-wide"
        role="dialog"
        aria-modal="true"
        aria-labelledby="feedback-title"
        onClick={(e) => e.stopPropagation()}
      >
        {sent ? (
          <>
            <h2 id="feedback-title">Thank you for your feedback</h2>
            <p>The Vigil team reads every message. It helps us fix problems and decide what to build next.</p>
            <div className="dialog-actions">
              <button ref={doneRef} type="button" className="btn btn-primary" onClick={onClose}>
                Close
              </button>
            </div>
          </>
        ) : (
          <form onSubmit={submit} noValidate className="feedback-form">
            <h2 id="feedback-title">Send feedback</h2>
            {error && (
              <div className="banner banner-error" role="alert">
                <strong>Your feedback was not sent.</strong>
                {error} Your text is kept, so you can try again.
              </div>
            )}

            <div className="field">
              <label htmlFor="fb-category">Category</label>
              <select
                id="fb-category"
                ref={firstRef}
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                aria-invalid={missing.category && !category}
              >
                <option value="">Choose a category</option>
                {FEEDBACK_CATEGORIES.map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
              {missing.category && !category && <span className="field-error">Choose a category.</span>}
            </div>

            <div className="field">
              <span className="field-label" id="fb-rating">Rating</span>
              <div className="star-input" role="radiogroup" aria-labelledby="fb-rating" onMouseLeave={() => setHover(0)}>
                {[1, 2, 3, 4, 5].map((n) => (
                  <button
                    key={n}
                    type="button"
                    role="radio"
                    aria-checked={rating === n}
                    aria-label={`${n} out of 5`}
                    className={n <= (hover || rating) ? 'on' : ''}
                    onMouseEnter={() => setHover(n)}
                    onClick={() => setRating(n)}
                  >
                    {n <= (hover || rating) ? '★' : '☆'}
                  </button>
                ))}
              </div>
              {missing.rating && !rating && <span className="field-error">Choose a rating from 1 to 5.</span>}
            </div>

            <div className="field">
              <label htmlFor="fb-comments">Comments</label>
              <textarea
                id="fb-comments"
                rows={4}
                value={comments}
                onChange={(e) => setComments(e.target.value)}
                placeholder="What went wrong, or what would make Vigil better?"
                aria-invalid={(missing.comments && !comments.trim()) || tooLong}
              />
              <div className="field-foot">
                {missing.comments && !comments.trim() ? (
                  <span className="field-error">Enter your comments.</span>
                ) : tooLong ? (
                  <span className="field-error">Comments must be 1,000 characters or less.</span>
                ) : (
                  <span />
                )}
                <span className={`hint${tooLong ? ' over' : ''}`}>
                  {comments.trim().length} / {FEEDBACK_MAX.toLocaleString()}
                </span>
              </div>
            </div>

            <div className="dialog-actions">
              <button type="button" className="btn" onClick={onClose} disabled={busy}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? 'Sending…' : 'Send Feedback'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  )
}
