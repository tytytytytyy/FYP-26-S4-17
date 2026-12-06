// Password rule, agreed by the team on 5 Dec. Must match the backend (backend/app/schemas.py):
// 8 to 128 characters, no forced number or symbol (length matters more than complexity, NIST SP 800-63B).
// Change it here and the sign-up, reset password and change password pages all follow.
export const PASSWORD_MIN = 8
export const PASSWORD_MAX = 128
export const PASSWORD_HINT = `${PASSWORD_MIN} to ${PASSWORD_MAX} characters. A few random words works well, spaces are allowed.`
