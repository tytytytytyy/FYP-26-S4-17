// Shared by the Send Feedback dialog (U-14) and the admin Customer Feedback page (S-05).
export const FEEDBACK_CATEGORIES = ['Bug report', 'Feature request', 'General']
export const FEEDBACK_MAX = 1000

// "★★★★☆" for a rating of 4.
export function stars(rating) {
  return '★'.repeat(rating) + '☆'.repeat(5 - rating)
}
