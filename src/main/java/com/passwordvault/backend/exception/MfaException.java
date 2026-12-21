package com.passwordvault.backend.exception;

import org.springframework.http.HttpStatus;

/**
 * A vault authenticator check that failed. Never 401: the frontends treat 401 as an expired
 * session and refresh it, which would hide the real reason.
 */
public class MfaException extends RuntimeException {

    public enum Reason {
        /** The user has not set up the vault authenticator yet */
        MFA_NOT_ENROLLED(HttpStatus.FORBIDDEN),
        /** No code was sent */
        MFA_REQUIRED(HttpStatus.FORBIDDEN),
        /** The code (or recovery code) was wrong */
        MFA_INVALID(HttpStatus.FORBIDDEN),
        /** Too many wrong codes; try again later */
        MFA_LOCKED(HttpStatus.LOCKED);

        private final HttpStatus status;

        Reason(HttpStatus status) {
            this.status = status;
        }

        public HttpStatus status() {
            return status;
        }
    }

    private final Reason reason;

    public MfaException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public Reason getReason() {
        return reason;
    }
}
