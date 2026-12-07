package de.mox1st.passwordmanager;

import de.mox1st.passwordmanager.security.PasswordHasher;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class PasswordHasherTest {

    private static final String MASTER_PASSWORD = TestPasswords.random();

    @Test
    public void createsAndVerifiesPbkdf2Hash() {
        PasswordHasher hasher = new PasswordHasher();
        String hash = hasher.hashPassword(MASTER_PASSWORD);

        assertTrue(hasher.isPbkdf2Hash(hash));
        assertTrue(hasher.matches(MASTER_PASSWORD, hash));
        assertFalse(hasher.matches(TestPasswords.random(), hash));
    }

    @Test
    public void rejectsPbkdf2HashWithTooFewIterations() {
        PasswordHasher hasher = new PasswordHasher();
        String validHash = hasher.hashPassword(MASTER_PASSWORD);
        String weakenedHash = validHash.replace("$600000$", "$599999$");

        assertFalse(hasher.matches(MASTER_PASSWORD, weakenedHash));
    }

    @Test
    public void rejectsPbkdf2HashWithExcessiveIterations() {
        PasswordHasher hasher = new PasswordHasher();
        String validHash = hasher.hashPassword(MASTER_PASSWORD);
        String excessiveHash = validHash.replace("$600000$", "$2000001$");

        assertFalse(hasher.matches(MASTER_PASSWORD, excessiveHash));
    }

    @Test
    public void usesDifferentSaltsForEqualPasswords() {
        PasswordHasher hasher = new PasswordHasher();

        String password = TestPasswords.random();

        assertFalse(hasher.hashPassword(password)
                .equals(hasher.hashPassword(password)));
    }

    @Test
    public void verifiesLegacySha256Hash() throws Exception {
        PasswordHasher hasher = new PasswordHasher();
        String legacyPassword = TestPasswords.random();
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(legacyPassword.getBytes(StandardCharsets.UTF_8));
        StringBuilder legacyHash = new StringBuilder();
        for (byte value : digest) {
            legacyHash.append(String.format("%02x", value));
        }

        assertTrue(hasher.isLegacySha256Hash(legacyHash.toString()));
        assertTrue(hasher.matches(legacyPassword, legacyHash.toString()));
        assertFalse(hasher.matches(TestPasswords.random(), legacyHash.toString()));
    }
}
