package com.passwordvault.backend.dto;

/** A new, not yet enabled authenticator secret. Shown once, never stored in plain. */
public record MfaSetupResponse(String secret, String otpauthUri, String qrCode) {
}
