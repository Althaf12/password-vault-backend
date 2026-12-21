package com.passwordvault.backend.dto;

import java.time.LocalDateTime;

/** enabled: the authenticator is set up. recoveryCodesLeft: unused recovery codes. */
public record MfaStatusResponse(boolean enabled, long recoveryCodesLeft, LocalDateTime lockedUntil) {
}
