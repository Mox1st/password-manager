package de.mox1st.passwordmanager;

import de.mox1st.passwordmanager.database.PasswordEntryRepository;
import de.mox1st.passwordmanager.model.PasswordEntry;
import de.mox1st.passwordmanager.service.EncryptionSession;
import de.mox1st.passwordmanager.service.PasswordEncryptionService;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.ResultSet;
import java.sql.Statement;
import java.security.GeneralSecurityException;
import javax.crypto.SecretKey;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class PasswordEntryRepositoryMigrationTest {

    @Test
    public void migratesOnlyLegacyEntriesForUserAndIsIdempotent()
            throws Exception {
        Path database = Files.createTempFile("password-manager-migration-", ".db");
        try {
            String url = "jdbc:sqlite:" + database;
            setupSchema(url);

            PasswordEncryptionService service = new PasswordEncryptionService();
            EncryptionSession session = createSession(service);
            PasswordEntryRepository repository =
                    new PasswordEntryRepository(session,
                            () -> connectUnchecked(url));

            String legacyValue = TestPasswords.random();
            String otherValue = TestPasswords.random();
            String existingEncrypted = service.encrypt(
                    TestPasswords.random(),
                    session.getKey()
            );
            insert(url, 1, 1, "legacy.example", "user-a", legacyValue);
            insert(url, 2, 1, "encrypted.example", "user-a", existingEncrypted);
            insert(url, 3, 2, "other.example", "user-b", otherValue);

            repository.migrateLegacyEntriesForUser(1, session);

            String migrated = passwordValue(url, 1);
            assertTrue(migrated.startsWith("v1:"));
            assertNotEquals(legacyValue, migrated);
            assertEquals(existingEncrypted, passwordValue(url, 2));
            assertEquals(otherValue, passwordValue(url, 3));
            assertEquals(
                    legacyValue,
                    repository.findEntriesByUserId(1).get(0).getPassword()
            );

            repository.migrateLegacyEntriesForUser(1, session);
            assertEquals(migrated, passwordValue(url, 1));
        } finally {
            Files.deleteIfExists(database);
        }
    }

    @Test
    public void rollsBackAllUpdatesWhenOneUpdateFails() throws Exception {
        Path database = Files.createTempFile("password-manager-rollback-", ".db");
        try {
            String url = "jdbc:sqlite:" + database;
            setupSchema(url);
            try (Connection connection = connect(url);
                 Statement statement = connection.createStatement()) {
                statement.execute("""
                        CREATE TRIGGER fail_second_migration
                        BEFORE UPDATE OF password ON password_entries
                        WHEN OLD.id = 2
                        BEGIN
                            SELECT RAISE(ABORT, 'test rollback');
                        END
                        """);
            }

            PasswordEncryptionService service = new PasswordEncryptionService();
            EncryptionSession session = createSession(service);
            PasswordEntryRepository repository =
                    new PasswordEntryRepository(session,
                            () -> connectUnchecked(url));
            String firstValue = TestPasswords.random();
            String secondValue = TestPasswords.random();
            insert(url, 1, 1, "first.example", "user-a", firstValue);
            insert(url, 2, 1, "second.example", "user-a", secondValue);

            try {
                repository.migrateLegacyEntriesForUser(1, session);
                fail("Die Migration hätte fehlschlagen müssen.");
            } catch (RuntimeException expected) {
                // The repository must roll back and propagate the failure.
            }

            assertEquals(firstValue, passwordValue(url, 1));
            assertEquals(secondValue, passwordValue(url, 2));
        } finally {
            Files.deleteIfExists(database);
        }
    }

    @Test
    public void loadsV1EntriesAndRejectsLegacyValues() throws Exception {
        Path database = Files.createTempFile("password-manager-format-", ".db");
        try {
            String url = "jdbc:sqlite:" + database;
            setupSchema(url);
            PasswordEncryptionService service = new PasswordEncryptionService();
            EncryptionSession session = createSession(service);
            PasswordEntryRepository repository =
                    new PasswordEntryRepository(session,
                            () -> connectUnchecked(url));

            String v1Value = TestPasswords.random();
            String encrypted = service.encrypt(
                    v1Value,
                    session.getKey()
            );
            insert(url, 1, 1, "encrypted.example", "user-a", encrypted);
            assertEquals(
                    v1Value,
                    repository.findEntriesByUserId(1).get(0).getPassword()
            );

            insert(url, 2, 1, "legacy.example", "user-a", TestPasswords.random());
            try {
                repository.findEntriesByUserId(1);
                fail("Ein Legacy-Wert darf nicht geladen werden.");
            } catch (IllegalStateException expected) {
                assertTrue(expected.getMessage().contains("unbekanntes Format"));
            }
        } finally {
            Files.deleteIfExists(database);
        }
    }

    @Test
    public void saveAndUpdateStoreV1Values() throws Exception {
        Path database = Files.createTempFile("password-manager-write-", ".db");
        try {
            String url = "jdbc:sqlite:" + database;
            setupSchema(url);
            PasswordEncryptionService service = new PasswordEncryptionService();
            EncryptionSession session = createSession(service);
            PasswordEntryRepository repository =
                    new PasswordEntryRepository(session,
                            () -> connectUnchecked(url));

            repository.saveEntry(new PasswordEntry(
                    1, "save.example", "user-a", TestPasswords.random()
            ));
            String saved = passwordValue(url, 1);
            assertTrue(saved.startsWith("v1:"));

            String updateValue = TestPasswords.random();
            assertTrue(repository.updateEntry(new PasswordEntry(
                    1, 1, "update.example", "user-a", updateValue
            ), 1));
            String updated = passwordValue(url, 1);
            assertTrue(updated.startsWith("v1:"));
            assertEquals(
                    updateValue,
                    repository.findEntriesByUserId(1).get(0).getPassword()
            );
        } finally {
            Files.deleteIfExists(database);
        }
    }

    @Test
    public void updateAndDeleteRequireMatchingUserId() throws Exception {
        Path database = Files.createTempFile("password-manager-auth-", ".db");
        try {
            String url = "jdbc:sqlite:" + database;
            setupSchema(url);
            PasswordEncryptionService service = new PasswordEncryptionService();
            EncryptionSession session = createSession(service);
            PasswordEntryRepository repository =
                    new PasswordEntryRepository(session,
                            () -> connectUnchecked(url));

            String userBPassword = TestPasswords.random();
            insert(url, 1, 1, "user-a.example", "user-a", service.encrypt(
                    TestPasswords.random(), session.getKey()));
            insert(url, 2, 2, "user-b.example", "user-b", service.encrypt(
                    userBPassword, session.getKey()));

            assertTrue(repository.updateEntry(new PasswordEntry(
                    1, 1, "updated.example", "user-a", TestPasswords.random()
            ), 1));
            assertFalse(repository.updateEntry(new PasswordEntry(
                    2, 2, "not-updated.example", "user-b", TestPasswords.random()
            ), 1));
            assertEquals("user-b.example", entryValue(url, 2, "website"));
            assertEquals(
                    userBPassword,
                    repository.findEntriesByUserId(2).get(0).getPassword()
            );

            assertFalse(repository.deleteEntry(2, 1));
            assertTrue(repository.deleteEntry(1, 1));
            assertEquals("user-b.example", entryValue(url, 2, "website"));
            assertEquals(null, entryValue(url, 1, "website"));
        } finally {
            Files.deleteIfExists(database);
        }
    }

    @Test
    public void rekeysOnlySelectedUsersAndRequiresTransactionRollbackOnFailure()
            throws Exception {
        Path database = Files.createTempFile("password-manager-rekey-", ".db");
        try {
            String url = "jdbc:sqlite:" + database;
            setupSchema(url);
            PasswordEncryptionService service = new PasswordEncryptionService();
            EncryptionSession oldSession = createSession(service);
            EncryptionSession newSession = new EncryptionSession(
                    service.deriveKey(TestPasswords.random(), service.generateSalt())
            );
            PasswordEntryRepository repository =
                    new PasswordEntryRepository(oldSession, () -> connectUnchecked(url));

            String firstPassword = TestPasswords.random();
            String secondPassword = TestPasswords.random();
            String otherPassword = TestPasswords.random();
            insert(url, 1, 1, "first.example", "user-a",
                    service.encrypt(firstPassword, oldSession.getKey()));
            insert(url, 2, 1, "second.example", "user-a",
                    service.encrypt(secondPassword, oldSession.getKey()));
            insert(url, 3, 2, "other.example", "user-b",
                    service.encrypt(otherPassword, oldSession.getKey()));

            try (Connection connection = connect(url)) {
                connection.setAutoCommit(false);
                repository.rekeyEntriesForUser(1, oldSession, newSession, connection);
                connection.commit();
            }

            String firstRekeyed = passwordValue(url, 1);
            String secondRekeyed = passwordValue(url, 2);
            assertEquals(firstPassword, service.decrypt(
                    firstRekeyed, newSession.getKey()));
            assertEquals(secondPassword, service.decrypt(
                    secondRekeyed, newSession.getKey()));
            assertDecryptionFails(service, firstRekeyed, oldSession.getKey());
            assertEquals(
                    otherPassword,
                    service.decrypt(passwordValue(url, 3), oldSession.getKey())
            );

            try (Connection connection = connect(url);
                 Statement statement = connection.createStatement()) {
                statement.execute("""
                        CREATE TRIGGER fail_rekey
                        BEFORE UPDATE OF password ON password_entries
                        WHEN OLD.id = 2
                        BEGIN
                            SELECT RAISE(ABORT, 'test rollback');
                        END
                        """);
                connection.setAutoCommit(false);
                try {
                    repository.rekeyEntriesForUser(1, newSession, oldSession, connection);
                    fail("Das Re-Keying hätte fehlschlagen müssen.");
                } catch (RuntimeException expected) {
                    connection.rollback();
                }
            }

            assertEquals(firstRekeyed, passwordValue(url, 1));
            assertEquals(secondRekeyed, passwordValue(url, 2));
        } finally {
            Files.deleteIfExists(database);
        }
    }

    private void assertDecryptionFails(
            PasswordEncryptionService service,
            String encrypted,
            SecretKey key) throws Exception {
        try {
            service.decrypt(encrypted, key);
            fail("Die Entschlüsselung hätte fehlschlagen müssen.");
        } catch (GeneralSecurityException | IllegalArgumentException expected) {
            // Expected when using the old key.
        }
    }

    private EncryptionSession createSession(PasswordEncryptionService service)
            throws Exception {
        SecretKey key = service.deriveKey(
                TestPasswords.random(),
                service.generateSalt()
        );
        return new EncryptionSession(key);
    }

    private void setupSchema(String url) throws Exception {
        try (Connection connection = connect(url);
             Statement statement = connection.createStatement()) {
            statement.execute("""
                    CREATE TABLE password_entries (
                        id INTEGER PRIMARY KEY,
                        user_id INTEGER NOT NULL,
                        website TEXT NOT NULL,
                        username TEXT NOT NULL,
                        password TEXT NOT NULL
                    )
                    """);
        }
    }

    private void insert(
            String url,
            int id,
            int userId,
            String website,
            String username,
            String password) throws Exception {
        try (Connection connection = connect(url);
             var statement = connection.prepareStatement("""
                     INSERT INTO password_entries
                         (id, user_id, website, username, password)
                     VALUES (?, ?, ?, ?, ?)
                     """)) {
            statement.setInt(1, id);
            statement.setInt(2, userId);
            statement.setString(3, website);
            statement.setString(4, username);
            statement.setString(5, password);
            statement.executeUpdate();
        }
    }

    private String passwordValue(String url, int id) throws Exception {
        try (Connection connection = connect(url);
             var statement = connection.prepareStatement(
                     "SELECT password FROM password_entries WHERE id = ?")) {
            statement.setInt(1, id);
            try (ResultSet resultSet = statement.executeQuery()) {
                assertTrue(resultSet.next());
                return resultSet.getString(1);
            }
        }
    }

    private String entryValue(String url, int id, String column) throws Exception {
        try (Connection connection = connect(url);
             var statement = connection.prepareStatement(
                     "SELECT " + column + " FROM password_entries WHERE id = ?")) {
            statement.setInt(1, id);
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next() ? resultSet.getString(1) : null;
            }
        }
    }

    private Connection connect(String url) throws SQLException {
        return DriverManager.getConnection(url);
    }

    private Connection connectUnchecked(String url) {
        try {
            return connect(url);
        } catch (SQLException exception) {
            throw new IllegalStateException(
                    "Testdatenbank konnte nicht geöffnet werden.",
                    exception
            );
        }
    }
}
