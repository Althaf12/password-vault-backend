package com.passwordvault.backend.model;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/** One version of an entry's security questions: the whole set, encrypted in the browser. */
@Data
@NoArgsConstructor
@Entity
@Table(name = "vault_security_question_sets")
public class VaultSecurityQuestionSet {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "set_id")
    private Long setId;

    @Column(name = "vault_item_id", nullable = false)
    private Long vaultItemId;

    @Column(name = "version_number", nullable = false)
    private int versionNumber;

    @Lob
    @Column(name = "payload_encrypted", nullable = false, columnDefinition = "BLOB")
    private byte[] payloadEncrypted;

    @Column(name = "payload_iv", nullable = false, columnDefinition = "VARBINARY(32)")
    private byte[] payloadIv;

    @Column(name = "encryption_algo", nullable = false, length = 50)
    private String encryptionAlgo;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "created_by", nullable = false, length = 100)
    private String createdBy;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) createdAt = LocalDateTime.now();
    }
}
