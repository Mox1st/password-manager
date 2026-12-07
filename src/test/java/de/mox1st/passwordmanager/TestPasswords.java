package de.mox1st.passwordmanager;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Erzeugt bei jedem Testlauf neue, zufällige Test-Passwörter.
 * Dadurch stehen keine festen Passwörter im Quellcode.
 */
final class TestPasswords {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
    private static final String UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String DIGITS = "0123456789";
    private static final String SPECIAL = "!#$%&*+-?@";

    private TestPasswords() {
    }

    /**
     * Liefert ein zufälliges Passwort mit 24 Zeichen.
     * Jeder Aufruf liefert einen neuen Wert.
     */
    static String random() {
        return withAllCharacterTypes(24);
    }

    /**
     * Liefert ein zufälliges Passwort mit genau der angegebenen Länge, das
     * Groß- und Kleinbuchstaben, eine Ziffer und ein Sonderzeichen enthält
     * (sofern die Länge dafür ausreicht).
     */
    static String withAllCharacterTypes(int length) {
        if (length < 1) {
            throw new IllegalArgumentException("Die Länge muss mindestens 1 sein.");
        }

        List<Character> characters = new ArrayList<>();
        String[] requiredGroups = {UPPERCASE, LOWERCASE, DIGITS, SPECIAL};
        for (int i = 0; i < requiredGroups.length && i < length; i++) {
            characters.add(randomCharacter(requiredGroups[i]));
        }
        while (characters.size() < length) {
            characters.add(randomCharacter(LOWERCASE + UPPERCASE + DIGITS));
        }
        Collections.shuffle(characters, RANDOM);

        StringBuilder password = new StringBuilder(length);
        characters.forEach(password::append);
        return password.toString();
    }

    private static char randomCharacter(String alphabet) {
        return alphabet.charAt(RANDOM.nextInt(alphabet.length()));
    }
}
