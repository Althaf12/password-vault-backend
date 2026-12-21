package com.passwordvault.backend.dto;

/** The whole set of questions and answers, encrypted in the browser as one payload */
public record SecurityQuestionSetRequest(String payloadEncrypted, String payloadIv, String encryptionAlgo) {
}
