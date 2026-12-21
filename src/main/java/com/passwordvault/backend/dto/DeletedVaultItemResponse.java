package com.passwordvault.backend.dto;

import com.fasterxml.jackson.annotation.JsonFormat;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class DeletedVaultItemResponse {
    private Long deletedId;
    private Long vaultItemId;
    private String userId;
    /** Full vault item details (joined from vault_items) */
    private String title;
    private String websiteUrl;
    private String username;
    /** Browser-chosen UUID the encrypted fields are bound to */
    private String itemUid;
    /** Base64 AES-256-GCM ciphertext of {title, websiteUrl, username, notes} */
    private String metaEncrypted;
    private String metaIv;
    private String metaAlgo;

    @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = "yyyy-MM-dd'T'HH:mm:ss")
    private LocalDateTime deletedAt;

    @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = "yyyy-MM-dd'T'HH:mm:ss")
    private LocalDateTime originalCreatedAt;
}

