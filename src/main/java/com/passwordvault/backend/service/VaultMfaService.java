package com.passwordvault.backend.service;

import com.passwordvault.backend.dto.MfaSetupResponse;
import com.passwordvault.backend.dto.MfaStatusResponse;
import com.passwordvault.backend.exception.BadRequestException;
import com.passwordvault.backend.exception.ConflictException;
import com.passwordvault.backend.exception.MfaException;
import com.passwordvault.backend.exception.MfaException.Reason;
import com.passwordvault.backend.model.User;
import com.passwordvault.backend.model.VaultMfa;
import com.passwordvault.backend.model.VaultMfaRecoveryCode;
import com.passwordvault.backend.repository.VaultMfaRecoveryCodeRepository;
import com.passwordvault.backend.repository.VaultMfaRepository;
import dev.samstevens.totp.code.CodeVerifier;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.DefaultCodeVerifier;
import dev.samstevens.totp.code.HashingAlgorithm;
import dev.samstevens.totp.exceptions.QrGenerationException;
import dev.samstevens.totp.qr.QrData;
import dev.samstevens.totp.qr.ZxingPngQrGenerator;
import dev.samstevens.totp.secret.DefaultSecretGenerator;
import dev.samstevens.totp.time.SystemTimeProvider;
import dev.samstevens.totp.time.TimeProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

/**
 * The vault's own authenticator (TOTP, RFC 6238), asked for on every password or
 * security-question view. Separate from the sign-in MFA in eternivity-auth, with its own secret
 * and its own encryption key, so a leak of one does not open the other.
 *
 * <ul>
 *   <li>Codes: 6 digits, 30-second steps, one step of clock drift either way. A code may be used
 *       again while it is current (the owner's choice: one code can reveal several entries).</li>
 *   <li>Five wrong codes lock the check for 15 minutes. The count is in the database, so it
 *       survives restarts.</li>
 *   <li>Ten one-time recovery codes, stored as HMAC-SHA-256 under a key derived from the
 *       encryption key. Using one removes the authenticator, so the user sets up a new one.</li>
 * </ul>
 */
@Service
public class VaultMfaService {

    private static final Logger log = LoggerFactory.getLogger(VaultMfaService.class);

    static final String ISSUER = "Eternivity Password Vault";
    static final int MAX_FAILED_ATTEMPTS = 5;
    static final int LOCK_MINUTES = 15;
    static final int RECOVERY_CODE_COUNT = 10;
    private static final int MIN_KEY_LENGTH = 32;
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    // No 0/O or 1/I/L, so a code copied from paper reads back the same
    private static final char[] RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789".toCharArray();

    private final VaultMfaRepository mfaRepository;
    private final VaultMfaRecoveryCodeRepository recoveryRepository;
    private final UserService userService;
    private final AuditService auditService;
    private final CodeVerifier codeVerifier;
    private final SecretKeySpec secretKey;
    private final byte[] recoveryHmacKey;
    private final SecureRandom random = new SecureRandom();

    @Autowired
    public VaultMfaService(VaultMfaRepository mfaRepository,
                           VaultMfaRecoveryCodeRepository recoveryRepository,
                           UserService userService,
                           AuditService auditService,
                           @Value("${app.mfa.encryption-key:}") String encryptionKey) {
        this(mfaRepository, recoveryRepository, userService, auditService, encryptionKey, new SystemTimeProvider());
    }

    VaultMfaService(VaultMfaRepository mfaRepository,
                    VaultMfaRecoveryCodeRepository recoveryRepository,
                    UserService userService,
                    AuditService auditService,
                    String encryptionKey,
                    TimeProvider timeProvider) {
        if (encryptionKey == null || encryptionKey.length() < MIN_KEY_LENGTH) {
            // Fail at startup rather than store authenticator secrets under a weak or missing key
            throw new IllegalStateException("app.mfa.encryption-key (vault_mfa_encryption_key in HashiCorp Vault) "
                    + "must be set to at least " + MIN_KEY_LENGTH + " characters");
        }
        this.mfaRepository = mfaRepository;
        this.recoveryRepository = recoveryRepository;
        this.userService = userService;
        this.auditService = auditService;
        DefaultCodeVerifier verifier = new DefaultCodeVerifier(new DefaultCodeGenerator(HashingAlgorithm.SHA1, 6), timeProvider);
        verifier.setTimePeriod(30);
        verifier.setAllowedTimePeriodDiscrepancy(1);
        this.codeVerifier = verifier;
        byte[] master = sha256(encryptionKey.getBytes(StandardCharsets.UTF_8));
        this.secretKey = new SecretKeySpec(hmac(master, "vault-mfa-secret-encryption"), "AES");
        this.recoveryHmacKey = hmac(master, "vault-mfa-recovery-codes");
    }

    // ── Status and enrolment ─────────────────────────────────────────────

    public MfaStatusResponse status(String userId) {
        return mfaRepository.findById(userId)
                .filter(VaultMfa::isEnabled)
                .map(m -> new MfaStatusResponse(true, recoveryRepository.countByUserIdAndUsedAtIsNull(userId),
                        isLocked(m) ? m.getLockedUntil() : null))
                .orElse(new MfaStatusResponse(false, 0, null));
    }

    /** Starts (or restarts) enrolment with a new secret. Refused once the authenticator is on. */
    @Transactional
    public MfaSetupResponse beginSetup(String userId, String accountName) {
        VaultMfa mfa = mfaRepository.findById(userId).orElse(null);
        if (mfa != null && mfa.isEnabled()) {
            throw new ConflictException("The vault authenticator is already set up");
        }
        if (mfa == null) {
            ensureUserExists(userId);
            mfa = new VaultMfa();
            mfa.setUserId(userId);
        }
        String secret = new DefaultSecretGenerator(32).generate();
        mfa.setSecretEncrypted(encrypt(secret));
        mfa.setFailedAttempts(0);
        mfa.setLockedUntil(null);
        mfaRepository.save(mfa);

        QrData qr = new QrData.Builder()
                .label(cleanLabel(accountName))
                .secret(secret)
                .issuer(ISSUER)
                .algorithm(HashingAlgorithm.SHA1)
                .digits(6)
                .period(30)
                .build();
        try {
            String image = "data:image/png;base64," + Base64.getEncoder().encodeToString(new ZxingPngQrGenerator().generate(qr));
            return new MfaSetupResponse(secret, qr.getUri(), image);
        } catch (QrGenerationException e) {
            log.error("Could not draw the authenticator QR code", e);
            return new MfaSetupResponse(secret, qr.getUri(), null);
        }
    }

    /** Turns the authenticator on after its first correct code, and returns fresh recovery codes. */
    @Transactional(noRollbackFor = MfaException.class)
    public List<String> enable(String userId, String code, String ip, String userAgent) {
        VaultMfa mfa = mfaRepository.findById(userId)
                .orElseThrow(() -> new BadRequestException("Start the authenticator setup first"));
        if (mfa.isEnabled()) {
            throw new ConflictException("The vault authenticator is already set up");
        }
        checkCode(mfa, code, ip, userAgent);
        mfa.setEnabledAt(LocalDateTime.now());
        mfaRepository.save(mfa);
        auditService.logSuccess(userId, null, "MFA_ENABLED", ip, userAgent);
        return replaceRecoveryCodes(userId);
    }

    // ── The check itself ──────────────────────────────────────────────────

    /**
     * Throws unless {@code code} is the user's current authenticator code. Wrong codes are counted
     * even though this throws (noRollbackFor), so the lockout cannot be dodged.
     */
    @Transactional(noRollbackFor = MfaException.class)
    public void requireCode(String userId, String code, String ip, String userAgent) {
        VaultMfa mfa = mfaRepository.findById(userId)
                .filter(VaultMfa::isEnabled)
                .orElseThrow(() -> new MfaException(Reason.MFA_NOT_ENROLLED, "Set up the vault authenticator first"));
        checkCode(mfa, code, ip, userAgent);
    }

    @Transactional(noRollbackFor = MfaException.class)
    public List<String> regenerateRecoveryCodes(String userId, String code, String ip, String userAgent) {
        requireCode(userId, code, ip, userAgent);
        auditService.logSuccess(userId, null, "MFA_RECOVERY_CODES", ip, userAgent);
        return replaceRecoveryCodes(userId);
    }

    /**
     * Uses a recovery code: the authenticator and every recovery code are removed, and the user
     * must set up a new authenticator before seeing any password again.
     */
    @Transactional(noRollbackFor = MfaException.class)
    public void recover(String userId, String recoveryCode, String ip, String userAgent) {
        VaultMfa mfa = mfaRepository.findById(userId)
                .filter(VaultMfa::isEnabled)
                .orElseThrow(() -> new MfaException(Reason.MFA_NOT_ENROLLED, "The vault authenticator is not set up"));
        assertNotLocked(mfa);
        String normalised = normaliseRecoveryCode(recoveryCode);
        String hash = normalised.isEmpty() ? null : recoveryHash(normalised);
        VaultMfaRecoveryCode match = null;
        for (VaultMfaRecoveryCode c : recoveryRepository.findByUserIdAndUsedAtIsNull(userId)) {
            if (hash != null && MessageDigest.isEqual(c.getCodeHash().getBytes(StandardCharsets.US_ASCII),
                    hash.getBytes(StandardCharsets.US_ASCII))) {
                match = c;
            }
        }
        if (match == null) {
            fail(mfa, ip, userAgent, "That recovery code is not right, or it has been used");
        }
        recoveryRepository.deleteAllForUser(userId);
        mfaRepository.delete(mfa);
        auditService.logSuccess(userId, null, "MFA_RECOVERED", ip, userAgent);
        log.info("Vault authenticator removed with a recovery code for userId={}", userId);
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    private void checkCode(VaultMfa mfa, String code, String ip, String userAgent) {
        assertNotLocked(mfa);
        String digits = code == null ? "" : code.replaceAll("\\s", "");
        if (digits.isEmpty()) {
            throw new MfaException(Reason.MFA_REQUIRED, "Enter the code from your authenticator app");
        }
        if (!digits.matches("\\d{6}") || !codeVerifier.isValidCode(decrypt(mfa.getSecretEncrypted()), digits)) {
            fail(mfa, ip, userAgent, "That code is not right. Check the Eternivity Password Vault entry in your authenticator app");
        }
        if (mfa.getFailedAttempts() != 0 || mfa.getLockedUntil() != null) {
            mfa.setFailedAttempts(0);
            mfa.setLockedUntil(null);
            mfaRepository.save(mfa);
        }
    }

    private void fail(VaultMfa mfa, String ip, String userAgent, String message) {
        int attempts = mfa.getFailedAttempts() + 1;
        auditService.logFailure(mfa.getUserId(), null, "MFA_FAILED", ip, userAgent);
        if (attempts >= MAX_FAILED_ATTEMPTS) {
            mfa.setFailedAttempts(0);
            mfa.setLockedUntil(LocalDateTime.now().plusMinutes(LOCK_MINUTES));
            mfaRepository.save(mfa);
            throw new MfaException(Reason.MFA_LOCKED, "Too many wrong codes. Try again in " + LOCK_MINUTES + " minutes");
        }
        mfa.setFailedAttempts(attempts);
        mfaRepository.save(mfa);
        throw new MfaException(Reason.MFA_INVALID, message);
    }

    private boolean isLocked(VaultMfa mfa) {
        return mfa.getLockedUntil() != null && mfa.getLockedUntil().isAfter(LocalDateTime.now());
    }

    private void assertNotLocked(VaultMfa mfa) {
        if (isLocked(mfa)) {
            throw new MfaException(Reason.MFA_LOCKED, "Too many wrong codes. Try again after "
                    + mfa.getLockedUntil().toLocalTime().withNano(0));
        }
    }

    private List<String> replaceRecoveryCodes(String userId) {
        recoveryRepository.deleteAllForUser(userId);
        List<String> codes = new ArrayList<>(RECOVERY_CODE_COUNT);
        for (int i = 0; i < RECOVERY_CODE_COUNT; i++) {
            StringBuilder raw = new StringBuilder(10);
            for (int j = 0; j < 10; j++) raw.append(RECOVERY_ALPHABET[random.nextInt(RECOVERY_ALPHABET.length)]);
            String code = raw.substring(0, 5) + "-" + raw.substring(5);
            VaultMfaRecoveryCode row = new VaultMfaRecoveryCode();
            row.setUserId(userId);
            row.setCodeHash(recoveryHash(raw.toString()));
            recoveryRepository.save(row);
            codes.add(code);
        }
        return codes;
    }

    static String normaliseRecoveryCode(String code) {
        return code == null ? "" : code.toUpperCase().replaceAll("[^A-Z0-9]", "");
    }

    private String recoveryHash(String normalised) {
        return HexFormat.of().formatHex(hmac(recoveryHmacKey, normalised));
    }

    private static String cleanLabel(String accountName) {
        String name = accountName == null ? "" : accountName.replaceAll("[:\\p{Cntrl}]", "").trim();
        if (name.length() > 64) name = name.substring(0, 64);
        return name.isEmpty() ? "Vault" : name;
    }

    private void ensureUserExists(String userId) {
        User u = new User();
        u.setUserId(userId);
        userService.createOrUpdateUser(u);
    }

    String encrypt(String plain) {
        try {
            byte[] iv = new byte[GCM_IV_BYTES];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ct = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return Base64.getEncoder().encodeToString(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not encrypt the authenticator secret", e);
        }
    }

    String decrypt(String stored) {
        try {
            byte[] in = Base64.getDecoder().decode(stored);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_BITS, in, 0, GCM_IV_BYTES));
            return new String(cipher.doFinal(in, GCM_IV_BYTES, in.length - GCM_IV_BYTES), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("Could not read the authenticator secret; was vault_mfa_encryption_key changed?", e);
        }
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] hmac(byte[] key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
