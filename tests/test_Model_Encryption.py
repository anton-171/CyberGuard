import base64
import io
import uuid

from django.test import TestCase
from django.contrib.auth.models import User

from core.services.crypto import (
    make_fingerprint,
    slow_hash,
    derive_fernet_key,
    lock_email,
    unlock_email,
    encrypt_text,
    decrypt_text,
    generate_random_key,
)
from core.models import CyberGuardUser, ChatSession, ChatMessage


# ---------------------------------------------------------------------------
# 1. Core crypto primitives
# ---------------------------------------------------------------------------

class TestMakeFingerprint(TestCase):
    """make_fingerprint() must produce a stable, keyed HMAC of the email."""

    def test_same_email_same_fingerprint(self):
        self.assertEqual(make_fingerprint("alice@example.com"),
                         make_fingerprint("alice@example.com"))

    def test_different_emails_different_fingerprints(self):
        self.assertNotEqual(make_fingerprint("alice@example.com"),
                            make_fingerprint("bob@example.com"))

    def test_fingerprint_is_hex_string(self):
        fp = make_fingerprint("test@example.com")
        # SHA-256 hex digest is 64 characters
        self.assertEqual(len(fp), 64)
        int(fp, 16)  # raises ValueError if not valid hex

    def test_case_sensitive(self):
        # Emails are normalised to lowercase before fingerprinting in views,
        # but the primitive itself is case-sensitive.
        self.assertNotEqual(make_fingerprint("Alice@example.com"),
                            make_fingerprint("alice@example.com"))


class TestSlowHash(TestCase):
    """slow_hash() must be deterministic and produce distinct outputs for distinct inputs."""

    def test_same_input_same_hash(self):
        self.assertEqual(slow_hash("password123"), slow_hash("password123"))

    def test_different_inputs_different_hashes(self):
        self.assertNotEqual(slow_hash("password123"), slow_hash("Password123"))

    def test_output_is_hex_string(self):
        result = slow_hash("secret")
        int(result, 16)  # raises ValueError if not valid hex

    def test_output_length(self):
        # dklen=64 -> 128 hex characters
        self.assertEqual(len(slow_hash("x")), 128)

    def test_same_password_different_salts_different_hashes(self):
        # The same password with two different salts must produce different hashes,
        # reflecting the fix where each user's seed is passed as the salt.
        salt1 = base64.urlsafe_b64encode(b"seed_one").decode()
        salt2 = base64.urlsafe_b64encode(b"seed_two").decode()
        self.assertNotEqual(slow_hash("password123", salt=salt1),
                            slow_hash("password123", salt=salt2))

    def test_same_password_same_salt_same_hash(self):
        # Determinism: identical password + salt must always produce the same hash.
        salt = base64.urlsafe_b64encode(b"fixed_seed").decode()
        self.assertEqual(slow_hash("password123", salt=salt),
                         slow_hash("password123", salt=salt))


class TestDeriveFernetKey(TestCase):
    """derive_fernet_key() must produce a valid, deterministic Fernet key."""

    def test_same_password_and_seed_same_key(self):
        seed = base64.urlsafe_b64encode(b"fixed_seed_value").decode()
        self.assertEqual(derive_fernet_key("mypassword", seed),
                         derive_fernet_key("mypassword", seed))

    def test_different_passwords_different_keys(self):
        seed = base64.urlsafe_b64encode(b"fixed_seed_value").decode()
        self.assertNotEqual(derive_fernet_key("password1", seed),
                            derive_fernet_key("password2", seed))

    def test_different_seeds_different_keys(self):
        seed1 = base64.urlsafe_b64encode(b"seed_one").decode()
        seed2 = base64.urlsafe_b64encode(b"seed_two").decode()
        self.assertNotEqual(derive_fernet_key("password", seed1),
                            derive_fernet_key("password", seed2))

    def test_key_is_valid_fernet_key(self):
        from cryptography.fernet import Fernet
        seed = base64.urlsafe_b64encode(b"test_seed").decode()
        key = derive_fernet_key("password", seed)
        # Fernet() raises ValueError if the key is not 32 url-safe base64 bytes
        f = Fernet(key)
        token = f.encrypt(b"hello")
        self.assertEqual(f.decrypt(token), b"hello")


class TestLockUnlockEmail(TestCase):
    """lock_email / unlock_email must be inverse operations."""

    def _key(self):
        seed = base64.urlsafe_b64encode(b"test_seed_12345").decode()
        return derive_fernet_key("password", seed)

    def test_roundtrip(self):
        key = self._key()
        email = "user@example.com"
        self.assertEqual(unlock_email(lock_email(email, key), key), email)

    def test_wrong_key_returns_none(self):
        key1 = self._key()
        seed2 = base64.urlsafe_b64encode(b"other_seed_9999").decode()
        key2 = derive_fernet_key("different_password", seed2)
        locked = lock_email("user@example.com", key1)
        self.assertIsNone(unlock_email(locked, key2))

    def test_tampered_token_returns_none(self):
        key = self._key()
        locked = lock_email("user@example.com", key)
        tampered = locked[:-4] + "XXXX"
        self.assertIsNone(unlock_email(tampered, key))

    def test_empty_email_roundtrip(self):
        key = self._key()
        self.assertEqual(unlock_email(lock_email("", key), key), "")


class TestEncryptDecryptText(TestCase):
    """encrypt_text / decrypt_text must be inverse operations."""

    def _key(self):
        return generate_random_key()

    def test_roundtrip(self):
        key = self._key()
        plaintext = "Hello, CyberGuard!"
        self.assertEqual(decrypt_text(encrypt_text(plaintext, key), key), plaintext)

    def test_wrong_key_returns_none(self):
        key1 = self._key()
        key2 = self._key()
        token = encrypt_text("secret", key1)
        self.assertIsNone(decrypt_text(token, key2))

    def test_tampered_ciphertext_returns_none(self):
        key = self._key()
        token = encrypt_text("secret", key)
        tampered = token[:-4] + "XXXX"
        self.assertIsNone(decrypt_text(tampered, key))

    def test_unicode_roundtrip(self):
        key = self._key()
        text = "Hi = Привет"
        self.assertEqual(decrypt_text(encrypt_text(text, key), key), text)

    def test_long_text_roundtrip(self):
        key = self._key()
        text = "A" * 10_000
        self.assertEqual(decrypt_text(encrypt_text(text, key), key), text)

    def test_ciphertext_differs_each_call(self):
        # Fernet uses a random IV, so two encryptions of the same plaintext
        # must produce different ciphertexts.
        key = self._key()
        c1 = encrypt_text("same", key)
        c2 = encrypt_text("same", key)
        self.assertNotEqual(c1, c2)

    def test_generate_random_key_produces_valid_fernet_key(self):
        from cryptography.fernet import Fernet
        key = generate_random_key()
        Fernet(key)  # must not raise


# ---------------------------------------------------------------------------
# 2. CyberGuardUser model
# ---------------------------------------------------------------------------

class TestCyberGuardUserModel(TestCase):
    """Tests for CyberGuardUser.create_with_password() and authenticate()."""

    EMAIL = "testuser@example.com"
    PASSWORD = "SuperSecret99!"

    def _create_user(self, email=None, password=None):
        email = email or self.EMAIL
        password = password or self.PASSWORD
        django_user = User.objects.create_user(username=str(uuid.uuid4()))
        django_user.set_unusable_password()
        django_user.save()
        return CyberGuardUser.create_with_password(django_user, email, password)

    # --- create_with_password ---

    def test_creates_record_in_db(self):
        cg = self._create_user()
        self.assertIsNotNone(CyberGuardUser.objects.filter(pk=cg.pk).first())

    def test_email_not_stored_in_plaintext(self):
        cg = self._create_user()
        # locked_email must not contain the raw email string
        self.assertNotIn(self.EMAIL, cg.locked_email)

    def test_password_not_stored_in_plaintext(self):
        cg = self._create_user()
        self.assertNotIn(self.PASSWORD, cg.scrambled_password)

    def test_fingerprint_matches_email(self):
        cg = self._create_user()
        self.assertEqual(cg.fingerprint, make_fingerprint(self.EMAIL))

    def test_seed_is_set(self):
        cg = self._create_user()
        self.assertTrue(len(cg.seed) > 0)

    # --- authenticate ---

    def test_correct_credentials_return_user(self):
        self._create_user()
        result = CyberGuardUser.authenticate(self.EMAIL, self.PASSWORD)
        self.assertIsNotNone(result)

    def test_wrong_password_returns_none(self):
        self._create_user()
        self.assertIsNone(CyberGuardUser.authenticate(self.EMAIL, "WrongPassword!"))

    def test_wrong_email_returns_none(self):
        self._create_user()
        self.assertIsNone(CyberGuardUser.authenticate("nobody@example.com", self.PASSWORD))

    def test_email_can_be_recovered_with_correct_password(self):
        cg = self._create_user()
        key = derive_fernet_key(self.PASSWORD, cg.seed)
        recovered = unlock_email(cg.locked_email, key)
        self.assertEqual(recovered, self.EMAIL)

    def test_email_cannot_be_recovered_with_wrong_password(self):
        cg = self._create_user()
        bad_key = derive_fernet_key("wrong_password", cg.seed)
        recovered = unlock_email(cg.locked_email, bad_key)
        self.assertIsNone(recovered)

    def test_two_users_have_different_seeds(self):
        cg1 = self._create_user("user1@example.com", "Pass1!")
        cg2 = self._create_user("user2@example.com", "Pass2!")
        self.assertNotEqual(cg1.seed, cg2.seed)

    def test_two_users_have_different_fingerprints(self):
        cg1 = self._create_user("user1@example.com", "Pass1!")
        cg2 = self._create_user("user2@example.com", "Pass2!")
        self.assertNotEqual(cg1.fingerprint, cg2.fingerprint)

    def test_same_password_different_users_different_scrambled_passwords(self):
        # With the seed-as-salt fix, two users with the same password must
        # produce different scrambled_password values.
        cg1 = self._create_user("user1@example.com", self.PASSWORD)
        cg2 = self._create_user("user2@example.com", self.PASSWORD)
        self.assertNotEqual(cg1.scrambled_password, cg2.scrambled_password)

    def test_scrambled_password_uses_seed_as_salt(self):
        # Recomputing slow_hash with the stored seed must match scrambled_password.
        cg = self._create_user()
        expected = slow_hash(self.PASSWORD, salt=cg.seed)
        self.assertEqual(cg.scrambled_password, expected)

    def test_get_masked_email(self):
        cg = self._create_user()
        key = derive_fernet_key(self.PASSWORD, cg.seed)
        masked = cg.get_masked_email(key)
        # Must contain the domain but not the full local part
        self.assertIn("@example.com", masked)
        self.assertNotEqual(masked, self.EMAIL)
        self.assertIn("***", masked)


# ---------------------------------------------------------------------------
# 3. ChatSession title encryption
# ---------------------------------------------------------------------------

class TestChatSessionEncryption(TestCase):
    """ChatSession.encrypt_title / decrypt_title roundtrip."""

    def _setup(self):
        django_user = User.objects.create_user(username=str(uuid.uuid4()))
        django_user.set_unusable_password()
        django_user.save()
        cg_user = CyberGuardUser.create_with_password(django_user, "s@example.com", "pass123")
        key = derive_fernet_key("pass123", cg_user.seed)
        session = ChatSession(user=cg_user)
        return session, key

    def test_title_roundtrip(self):
        session, key = self._setup()
        session.encrypt_title("My first chat", key)
        session.save()
        self.assertEqual(session.decrypt_title(key), "My first chat")

    def test_title_not_stored_in_plaintext(self):
        session, key = self._setup()
        session.encrypt_title("Sensitive title", key)
        self.assertNotIn("Sensitive title", session.locked_title)

    def test_wrong_key_returns_default(self):
        session, key = self._setup()
        session.encrypt_title("My chat", key)
        wrong_key = generate_random_key()
        self.assertEqual(session.decrypt_title(wrong_key), "New Chat")

    def test_no_title_returns_default(self):
        session, key = self._setup()
        session.locked_title = None
        self.assertEqual(session.decrypt_title(key), "New Chat")

    def test_unicode_title_roundtrip(self):
        session, key = self._setup()
        title = "Phishing = Фишинг"
        session.encrypt_title(title, key)
        self.assertEqual(session.decrypt_title(key), title)


# ---------------------------------------------------------------------------
# 4. ChatMessage content encryption
# ---------------------------------------------------------------------------

class TestChatMessageContentEncryption(TestCase):
    """ChatMessage.set_content / get_content roundtrip."""

    def _setup(self):
        django_user = User.objects.create_user(username=str(uuid.uuid4()))
        django_user.set_unusable_password()
        django_user.save()
        cg_user = CyberGuardUser.create_with_password(django_user, "m@example.com", "pass456")
        key = derive_fernet_key("pass456", cg_user.seed)
        session = ChatSession.objects.create(user=cg_user)
        return session, key

    def test_content_roundtrip(self):
        session, key = self._setup()
        msg = ChatMessage(session=session, role="user")
        msg.set_content("Is this email a phishing attempt?", key)
        msg.save()
        self.assertEqual(msg.get_content(key), "Is this email a phishing attempt?")

    def test_content_not_stored_in_plaintext(self):
        session, key = self._setup()
        msg = ChatMessage(session=session, role="user")
        msg.set_content("Top secret message", key)
        self.assertNotIn("Top secret message", msg.locked_content)

    def test_wrong_key_returns_empty_string(self):
        session, key = self._setup()
        msg = ChatMessage(session=session, role="user")
        msg.set_content("Hello", key)
        wrong_key = generate_random_key()
        self.assertEqual(msg.get_content(wrong_key), "")

    def test_no_content_returns_empty_string(self):
        session, key = self._setup()
        msg = ChatMessage(session=session, role="assistant")
        msg.locked_content = None
        self.assertEqual(msg.get_content(key), "")

    def test_long_message_roundtrip(self):
        session, key = self._setup()
        msg = ChatMessage(session=session, role="assistant")
        long_text = "word " * 2000
        msg.set_content(long_text, key)
        self.assertEqual(msg.get_content(key), long_text)

    def test_unicode_content_roundtrip(self):
        session, key = self._setup()
        msg = ChatMessage(session=session, role="user")
        text = "How are you? = Как дела?"
        msg.set_content(text, key)
        self.assertEqual(msg.get_content(key), text)


# ---------------------------------------------------------------------------
# 5. ChatMessage document (file) envelope encryption
# ---------------------------------------------------------------------------

class TestChatMessageDocumentEncryption(TestCase):
    """ChatMessage.set_document / get_document envelope encryption roundtrip."""

    def _setup(self):
        django_user = User.objects.create_user(username=str(uuid.uuid4()))
        django_user.set_unusable_password()
        django_user.save()
        cg_user = CyberGuardUser.create_with_password(django_user, "d@example.com", "pass789")
        key = derive_fernet_key("pass789", cg_user.seed)
        session = ChatSession.objects.create(user=cg_user)
        return session, key

    def _make_file(self, content: bytes = b"fake image bytes"):
        f = io.BytesIO(content)
        f.name = "test.png"
        return f

    def test_document_roundtrip(self):
        session, key = self._setup()
        raw = b"PNG\x89 fake image data"
        msg = ChatMessage(session=session, role="user")
        msg.set_document(self._make_file(raw), key)
        msg.save()
        self.assertEqual(msg.get_document(key), raw)

    def test_document_not_stored_in_plaintext(self):
        session, key = self._setup()
        raw = b"sensitive file content"
        msg = ChatMessage(session=session, role="user")
        msg.set_document(self._make_file(raw), key)
        # The raw bytes must not appear verbatim in the stored ciphertext
        self.assertNotIn(raw, msg.document.encode("utf-8", errors="ignore"))

    def test_file_key_is_wrapped(self):
        session, key = self._setup()
        msg = ChatMessage(session=session, role="user")
        msg.set_document(self._make_file(), key)
        # locked_file_key must be present and non-empty
        self.assertTrue(msg.locked_file_key)

    def test_wrong_chat_key_returns_none(self):
        session, key = self._setup()
        msg = ChatMessage(session=session, role="user")
        msg.set_document(self._make_file(b"data"), key)
        wrong_key = generate_random_key()
        self.assertIsNone(msg.get_document(wrong_key))

    def test_missing_locked_file_key_returns_none(self):
        session, key = self._setup()
        msg = ChatMessage(session=session, role="user")
        msg.set_document(self._make_file(), key)
        msg.locked_file_key = None
        self.assertIsNone(msg.get_document(key))

    def test_missing_document_returns_none(self):
        session, key = self._setup()
        msg = ChatMessage(session=session, role="user")
        msg.set_document(self._make_file(), key)
        msg.document = None
        self.assertIsNone(msg.get_document(key))

    def test_large_file_roundtrip(self):
        session, key = self._setup()
        raw = b"X" * 500_000  # 500 KB
        msg = ChatMessage(session=session, role="user")
        msg.set_document(self._make_file(raw), key)
        self.assertEqual(msg.get_document(key), raw)

    def test_each_document_uses_unique_file_key(self):
        session, key = self._setup()
        msg1 = ChatMessage(session=session, role="user")
        msg2 = ChatMessage(session=session, role="user")
        msg1.set_document(self._make_file(b"file one"), key)
        msg2.set_document(self._make_file(b"file two"), key)
        # The wrapped file keys must differ (different per-file random keys)
        self.assertNotEqual(msg1.locked_file_key, msg2.locked_file_key)


# ---------------------------------------------------------------------------
# 6. Password reset — encryption system integrity
# ---------------------------------------------------------------------------

class TestPasswordResetEncryption(TestCase):

    EMAIL = "resetuser@example.com"
    OLD_PASSWORD = "OldPassword99!"
    NEW_PASSWORD = "NewPassword42!"

    def _create_user(self):
        django_user = User.objects.create_user(username=str(uuid.uuid4()))
        django_user.set_unusable_password()
        django_user.save()
        return CyberGuardUser.create_with_password(django_user, self.EMAIL, self.OLD_PASSWORD)

    def _simulate_reset(self, cg_user):
        """Replicate exactly what reset_password_verify() does in views.py."""
        import os as _os
        # 1. Wipe old chat sessions
        ChatSession.objects.filter(user=cg_user).delete()
        # 2. Generate a fresh seed
        new_seed = base64.urlsafe_b64encode(_os.urandom(16)).decode("utf-8")
        cg_user.seed = new_seed
        # 3. Update the scrambled password
        cg_user.scrambled_password = slow_hash(self.NEW_PASSWORD, salt=new_seed)
        # 4. Re-encrypt the email with the new key
        new_key = derive_fernet_key(self.NEW_PASSWORD, new_seed)
        cg_user.locked_email = lock_email(self.EMAIL, new_key)
        cg_user.save()

    # --- Key rotation ---

    def test_new_seed_generated_on_reset(self):
        cg = self._create_user()
        old_seed = cg.seed
        self._simulate_reset(cg)
        self.assertNotEqual(cg.seed, old_seed)

    def test_new_key_differs_from_old_key(self):
        cg = self._create_user()
        old_key = derive_fernet_key(self.OLD_PASSWORD, cg.seed)
        self._simulate_reset(cg)
        new_key = derive_fernet_key(self.NEW_PASSWORD, cg.seed)
        self.assertNotEqual(old_key, new_key)

    # --- Old credentials rejected ---

    def test_old_password_cannot_authenticate_after_reset(self):
        self._create_user()
        cg = CyberGuardUser.objects.get(fingerprint=make_fingerprint(self.EMAIL))
        self._simulate_reset(cg)
        self.assertIsNone(CyberGuardUser.authenticate(self.EMAIL, self.OLD_PASSWORD))

    def test_old_key_cannot_decrypt_email_after_reset(self):
        cg = self._create_user()
        old_key = derive_fernet_key(self.OLD_PASSWORD, cg.seed)
        self._simulate_reset(cg)
        # old_key used the old seed — must fail against the new locked_email
        self.assertIsNone(unlock_email(cg.locked_email, old_key))

    # --- New credentials accepted ---

    def test_new_password_authenticates_after_reset(self):
        self._create_user()
        cg = CyberGuardUser.objects.get(fingerprint=make_fingerprint(self.EMAIL))
        self._simulate_reset(cg)
        self.assertIsNotNone(CyberGuardUser.authenticate(self.EMAIL, self.NEW_PASSWORD))

    def test_new_key_decrypts_email_after_reset(self):
        cg = self._create_user()
        self._simulate_reset(cg)
        new_key = derive_fernet_key(self.NEW_PASSWORD, cg.seed)
        self.assertEqual(unlock_email(cg.locked_email, new_key), self.EMAIL)

    def test_scrambled_password_updated(self):
        cg = self._create_user()
        old_hash = cg.scrambled_password
        self._simulate_reset(cg)
        self.assertNotEqual(cg.scrambled_password, old_hash)
        self.assertEqual(cg.scrambled_password, slow_hash(self.NEW_PASSWORD, salt=cg.seed))

    # --- Fingerprint stability ---

    def test_fingerprint_unchanged_after_reset(self):
        # The fingerprint depends only on the email + SERVER_SECRET, not the password.
        # It must stay the same so the account can still be found by email.
        cg = self._create_user()
        old_fingerprint = cg.fingerprint
        self._simulate_reset(cg)
        self.assertEqual(cg.fingerprint, old_fingerprint)
        self.assertEqual(cg.fingerprint, make_fingerprint(self.EMAIL))

    # --- Chat history wipe ---

    def test_chat_sessions_deleted_on_reset(self):
        cg = self._create_user()
        old_key = derive_fernet_key(self.OLD_PASSWORD, cg.seed)
        # Create some chat sessions before reset
        for i in range(3):
            s = ChatSession(user=cg)
            s.encrypt_title(f"Session {i}", old_key)
            s.save()
        self.assertEqual(ChatSession.objects.filter(user=cg).count(), 3)
        self._simulate_reset(cg)
        self.assertEqual(ChatSession.objects.filter(user=cg).count(), 0)

    def test_old_sessions_unreadable_with_new_key(self):
        """
        If sessions were NOT deleted, the new key must not decrypt old ciphertext.
        This confirms that wiping is necessary — not just a nice-to-have.
        """
        cg = self._create_user()
        old_key = derive_fernet_key(self.OLD_PASSWORD, cg.seed)
        session = ChatSession(user=cg)
        session.encrypt_title("Secret conversation", old_key)
        session.save()

        # Derive the new key WITHOUT deleting sessions (to test the crypto, not the wipe)
        new_seed = base64.urlsafe_b64encode(b"brand_new_seed__").decode("utf-8")
        new_key = derive_fernet_key(self.NEW_PASSWORD, new_seed)

        # The old locked_title must not be readable with the new key
        self.assertEqual(session.decrypt_title(new_key), "New Chat")

    def test_old_messages_unreadable_with_new_key(self):
        cg = self._create_user()
        old_key = derive_fernet_key(self.OLD_PASSWORD, cg.seed)
        session = ChatSession.objects.create(user=cg)
        msg = ChatMessage(session=session, role="user")
        msg.set_content("Confidential message", old_key)
        msg.save()

        new_seed = base64.urlsafe_b64encode(b"another_new_seed").decode("utf-8")
        new_key = derive_fernet_key(self.NEW_PASSWORD, new_seed)

        self.assertEqual(msg.get_content(new_key), "")
