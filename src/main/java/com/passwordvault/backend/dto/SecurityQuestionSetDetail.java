package com.passwordvault.backend.dto;

import com.fasterxml.jackson.annotation.JsonFormat;
import java.time.LocalDateTime;

public record SecurityQuestionSetDetail(
        Long vaultItemId,
        int versionNumber,
        String payloadEncrypted,
        String payloadIv,
        String encryptionAlgo,
        String createdBy,
        @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = "yyyy-MM-dd'T'HH:mm:ss") LocalDateTime createdAt) {
}
