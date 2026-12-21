package com.passwordvault.backend.controller;

import com.passwordvault.backend.dto.*;
import com.passwordvault.backend.exception.BadRequestException;
import com.passwordvault.backend.security.AuthenticatedUserService;
import com.passwordvault.backend.service.VaultMfaService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

import static com.passwordvault.backend.controller.VaultController.getAgent;
import static com.passwordvault.backend.controller.VaultController.getIp;

/**
 * The vault authenticator: set up once per user (before the vault opens), then asked for on every
 * password or security-question view through the {@value #MFA_HEADER} header.
 */
@RestController
@RequestMapping("/api/vault/mfa")
public class VaultMfaController {

    public static final String MFA_HEADER = "X-Vault-MFA";

    private final VaultMfaService mfaService;
    private final AuthenticatedUserService authenticatedUserService;

    public VaultMfaController(VaultMfaService mfaService, AuthenticatedUserService authenticatedUserService) {
        this.mfaService = mfaService;
        this.authenticatedUserService = authenticatedUserService;
    }

    @GetMapping("/status")
    public MfaStatusResponse status() {
        return mfaService.status(authenticatedUserService.getCurrentUserId());
    }

    @PostMapping("/setup")
    public MfaSetupResponse setup(@RequestBody(required = false) Map<String, String> body) {
        String accountName = body == null ? null : body.get("accountName");
        return mfaService.beginSetup(authenticatedUserService.getCurrentUserId(), accountName);
    }

    @PostMapping("/enable")
    public RecoveryCodesResponse enable(@RequestBody MfaCodeRequest request, HttpServletRequest http) {
        if (request == null) throw new BadRequestException("Request body is required");
        return new RecoveryCodesResponse(mfaService.enable(authenticatedUserService.getCurrentUserId(),
                request.code(), getIp(http), getAgent(http)));
    }

    @PostMapping("/recovery-codes")
    public RecoveryCodesResponse regenerateRecoveryCodes(
            @RequestHeader(value = MFA_HEADER, required = false) String code, HttpServletRequest http) {
        return new RecoveryCodesResponse(mfaService.regenerateRecoveryCodes(
                authenticatedUserService.getCurrentUserId(), code, getIp(http), getAgent(http)));
    }

    /** Uses a recovery code. The authenticator is removed; the user then sets up a new one. */
    @PostMapping("/recover")
    public ResponseEntity<?> recover(@RequestBody MfaRecoveryRequest request, HttpServletRequest http) {
        if (request == null) throw new BadRequestException("Request body is required");
        mfaService.recover(authenticatedUserService.getCurrentUserId(), request.recoveryCode(), getIp(http), getAgent(http));
        return ResponseEntity.ok(Map.of("status", "success", "message", "Authenticator removed. Set up a new one to continue"));
    }
}
