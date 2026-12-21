package com.passwordvault.backend.model;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * The vault's own authenticator, separate from the sign-in MFA in eternivity-auth.
 * Enrolment starts with enabledAt null; the first correct code sets it.
 */
@Data
@NoArgsConstructor
@Entity
@Table(name = "vault_mfa")
public class VaultMfa {

    @Id
    @Column(name = "user_id", nullable = false, length = 100)
    private String userId;

    /** AES-GCM ciphertext of the TOTP secret under vault_mfa_encryption_key: base64(iv || ciphertext) */
    @Column(name = "secret_encrypted", nullable = false, length = 512)
    private String secretEncrypted;

    @Column(name = "enabled_at")
    private LocalDateTime enabledAt;

    @Column(name = "failed_attempts", nullable = false)
    private int failedAttempts;

    @Column(name = "locked_until")
    private LocalDateTime lockedUntil;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    public boolean isEnabled() {
        return enabledAt != null;
    }

    @PrePersist
    public void prePersist() {
        if (createdAt == null) createdAt = LocalDateTime.now();
        updatedAt = LocalDateTime.now();
    }

    @PreUpdate
    public void preUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
