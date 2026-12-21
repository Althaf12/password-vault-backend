package com.passwordvault.backend.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Request DTO for updating vault item metadata (title, url, username, notes).
 * Does NOT update the password — use AddVersionRequest for that.
 * notesEncrypted must be Base64-encoded if provided.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class UpdateVaultItemRequest {
    private String title;
    private String websiteUrl;
    private String username;
    /** Browser-chosen UUID the encrypted fields are bound to */
    private String itemUid;
    /** Base64 AES-256-GCM ciphertext of {title, websiteUrl, username, notes} */
    private String metaEncrypted;
    private String metaIv;
    private String metaAlgo;
    /** Optional Base64-encoded AES-256-GCM encrypted notes */
    private String notesEncrypted;
}

