package com.passwordvault.backend.dto;

/** Base64 AES-256-GCM ciphertext of the fixed key-check value, and its IV */
public record KeyCheckRequest(String keyCheckEncrypted, String keyCheckIv) {
}
