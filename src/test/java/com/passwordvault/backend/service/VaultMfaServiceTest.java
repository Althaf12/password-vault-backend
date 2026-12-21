package com.passwordvault.backend.service;

import com.passwordvault.backend.exception.ConflictException;
import com.passwordvault.backend.exception.MfaException;
import com.passwordvault.backend.exception.MfaException.Reason;
import com.passwordvault.backend.model.VaultMfa;
import com.passwordvault.backend.model.VaultMfaRecoveryCode;
import com.passwordvault.backend.repository.VaultMfaRecoveryCodeRepository;
import com.passwordvault.backend.repository.VaultMfaRepository;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.HashingAlgorithm;
import dev.samstevens.totp.time.TimeProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/** The vault authenticator, with in-memory repositories and a fixed clock. Never touches a database. */
class VaultMfaServiceTest {

    private static final String ME = "11111111-1111-1111-1111-111111111111";
    private static final String KEY = "test-only-vault-mfa-key-0123456789abcdef";

    private final Map<String, VaultMfa> mfaRows = new HashMap<>();
    private final List<VaultMfaRecoveryCode> codeRows = new ArrayList<>();
    private final VaultMfaRepository mfaRepo = mock(VaultMfaRepository.class);
    private final VaultMfaRecoveryCodeRepository codeRepo = mock(VaultMfaRecoveryCodeRepository.class);
    private final AuditService audit = mock(AuditService.class);
    private long now = 1_800_000_000L;
    private final TimeProvider clock = () -> now;
    private VaultMfaService mfa;

    @BeforeEach
    void setUp() {
        when(mfaRepo.findById(anyString())).thenAnswer(inv -> Optional.ofNullable(mfaRows.get(inv.<String>getArgument(0))));
        when(mfaRepo.save(any())).thenAnswer(inv -> {
            VaultMfa m = inv.getArgument(0);
            mfaRows.put(m.getUserId(), m);
            return m;
        });
        doAnswer(inv -> mfaRows.remove(inv.<VaultMfa>getArgument(0).getUserId())).when(mfaRepo).delete(any());
        when(codeRepo.save(any())).thenAnswer(inv -> {
            codeRows.add(inv.getArgument(0));
            return inv.getArgument(0);
        });
        when(codeRepo.findByUserIdAndUsedAtIsNull(anyString())).thenAnswer(inv -> List.copyOf(codeRows));
        when(codeRepo.countByUserIdAndUsedAtIsNull(anyString())).thenAnswer(inv -> (long) codeRows.size());
        doAnswer(inv -> {
            codeRows.clear();
            return null;
        }).when(codeRepo).deleteAllForUser(anyString());
        mfa = new VaultMfaService(mfaRepo, codeRepo, mock(UserService.class), audit, KEY, clock);
    }

    private String codeFor(String secret) throws Exception {
        return new DefaultCodeGenerator(HashingAlgorithm.SHA1, 6).generate(secret, now / 30);
    }

    private String enrol() throws Exception {
        String secret = mfa.beginSetup(ME, "alex").secret();
        mfa.enable(ME, codeFor(secret), "ip", "ua");
        return secret;
    }

    @Test
    void refusesToStartWithoutAStrongKey() {
        assertThatThrownBy(() -> new VaultMfaService(mfaRepo, codeRepo, mock(UserService.class), audit, "short", clock))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void setupStoresTheSecretEncryptedAndEnableReturnsRecoveryCodes() throws Exception {
        var setup = mfa.beginSetup(ME, "alex");
        assertThat(setup.otpauthUri()).contains("Eternivity%20Password%20Vault");
        assertThat(mfaRows.get(ME).getSecretEncrypted()).doesNotContain(setup.secret());
        assertThat(mfa.status(ME).enabled()).isFalse();

        List<String> codes = mfa.enable(ME, codeFor(setup.secret()), "ip", "ua");

        assertThat(codes).hasSize(10).allMatch(c -> c.matches("[A-Z2-9]{5}-[A-Z2-9]{5}"));
        assertThat(codeRows).noneMatch(r -> codes.contains(r.getCodeHash()));
        assertThat(mfa.status(ME).enabled()).isTrue();
        assertThat(mfa.status(ME).recoveryCodesLeft()).isEqualTo(10);
    }

    @Test
    void theCurrentCodeWorksForSeveralViews() throws Exception {
        String secret = enrol();
        String code = codeFor(secret);
        mfa.requireCode(ME, code, "ip", "ua");
        mfa.requireCode(ME, code, "ip", "ua");
        now += 30; // one step later the previous code is still within the allowed drift
        mfa.requireCode(ME, code, "ip", "ua");
    }

    @Test
    void anOldCodeIsRefused() throws Exception {
        String secret = enrol();
        String code = codeFor(secret);
        now += 120;
        assertThatThrownBy(() -> mfa.requireCode(ME, code, "ip", "ua"))
                .isInstanceOfSatisfying(MfaException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.MFA_INVALID));
    }

    @Test
    void noCodeAndNoEnrolmentAreRefusedWithTheirOwnReason() throws Exception {
        assertThatThrownBy(() -> mfa.requireCode(ME, "123456", "ip", "ua"))
                .isInstanceOfSatisfying(MfaException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.MFA_NOT_ENROLLED));
        enrol();
        assertThatThrownBy(() -> mfa.requireCode(ME, " ", "ip", "ua"))
                .isInstanceOfSatisfying(MfaException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.MFA_REQUIRED));
    }

    @Test
    void fiveWrongCodesLockEvenTheRightOne() throws Exception {
        String secret = enrol();
        for (int i = 0; i < 4; i++) {
            assertThatThrownBy(() -> mfa.requireCode(ME, "000000", "ip", "ua"))
                    .isInstanceOfSatisfying(MfaException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.MFA_INVALID));
        }
        assertThatThrownBy(() -> mfa.requireCode(ME, "000000", "ip", "ua"))
                .isInstanceOfSatisfying(MfaException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.MFA_LOCKED));
        String right = codeFor(secret);
        assertThatThrownBy(() -> mfa.requireCode(ME, right, "ip", "ua"))
                .isInstanceOfSatisfying(MfaException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.MFA_LOCKED));
        verify(audit, times(5)).logFailure(ME, null, "MFA_FAILED", "ip", "ua");
    }

    @Test
    void aRightCodeClearsEarlierMistakes() throws Exception {
        String secret = enrol();
        assertThatThrownBy(() -> mfa.requireCode(ME, "000000", "ip", "ua")).isInstanceOf(MfaException.class);
        mfa.requireCode(ME, codeFor(secret), "ip", "ua");
        assertThat(mfaRows.get(ME).getFailedAttempts()).isZero();
    }

    @Test
    void aRecoveryCodeRemovesTheAuthenticator() throws Exception {
        String secret = mfa.beginSetup(ME, "alex").secret();
        List<String> codes = mfa.enable(ME, codeFor(secret), "ip", "ua");

        assertThatThrownBy(() -> mfa.recover(ME, "AAAAA-AAAAA", "ip", "ua"))
                .isInstanceOfSatisfying(MfaException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.MFA_INVALID));

        mfa.recover(ME, codes.get(3).toLowerCase().replace("-", " "), "ip", "ua");

        assertThat(mfaRows).doesNotContainKey(ME);
        assertThat(codeRows).isEmpty();
        assertThat(mfa.status(ME).enabled()).isFalse();
    }

    @Test
    void setupCannotReplaceAnEnabledAuthenticator() throws Exception {
        enrol();
        assertThatThrownBy(() -> mfa.beginSetup(ME, "alex")).isInstanceOf(ConflictException.class);
    }
}
