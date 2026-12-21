package com.passwordvault.backend.model;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "vault_items")
public class VaultItem {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "vault_item_id")
    private Long vaultItemId;

    @Column(name = "user_id", nullable = false, length = 100)
    private String userId;

    @Column(name = "title", length = 255)
    private String title;

    @Column(name = "website_url", length = 500)
    private String websiteUrl;

    @Column(name = "username", length = 255)
    private String username;

    @Lob
    @Column(name = "notes_encrypted", columnDefinition = "BLOB")
    private byte[] notesEncrypted;

    /** Random ID chosen by the browser; encrypted fields are bound to it (AES-GCM associated data) */
    @Column(name = "item_uid", length = 36, unique = true)
    private String itemUid;

    /** Title, website, username and notes, encrypted in the browser as one JSON document */
    @Lob
    @Column(name = "meta_encrypted", columnDefinition = "BLOB")
    private byte[] metaEncrypted;

    @Column(name = "meta_iv", columnDefinition = "VARBINARY(32)")
    private byte[] metaIv;

    @Column(name = "meta_algo", length = 50)
    private String metaAlgo;

    /** Newest security-question set, or null when the entry has none */
    @Column(name = "current_questions_version")
    private Integer currentQuestionsVersion;

    @Column(name = "status", nullable = false, length = 20)
    private String status; // ACTIVE, DELETED

    @Column(name = "current_version", nullable = false)
    private int currentVersion;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    @PrePersist
    public void prePersist() {
        if (this.createdAt == null) this.createdAt = LocalDateTime.now();
        this.updatedAt = LocalDateTime.now();
        if (this.status == null) this.status = "ACTIVE";
        if (this.currentVersion == 0) this.currentVersion = 1;
    }

    @PreUpdate
    public void preUpdate() {
        this.updatedAt = LocalDateTime.now();
    }
}

