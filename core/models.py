import os
import uuid
import base64
from django.db import models
from django.contrib.auth.models import User

from core.services.crypto import encrypt_text, generate_random_key, decrypt_text
from core.services.crypto import make_fingerprint, slow_hash, derive_fernet_key, lock_email, unlock_email

class CyberGuardUser(models.Model):
    """Represents an encrypted-profile user of the application"""
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    fingerprint = models.CharField(max_length=64, unique=True, db_index=True)
    locked_email = models.TextField()
    scrambled_password = models.CharField(max_length=128)
    seed = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)

    @classmethod
    def create_with_password(cls, user, email, password):

        seed = base64.urlsafe_b64encode(os.urandom(16)).decode('utf-8')
        fingerprint = make_fingerprint(email)
        scrambled_pw = slow_hash(password, salt=seed)
        key = derive_fernet_key(password, seed)
        locked_email = lock_email(email, key)

        return cls.objects.create(
            user=user,
            fingerprint=fingerprint,
            locked_email=locked_email,
            scrambled_password=scrambled_pw,
            seed=seed,
        )

    @classmethod
    def authenticate(cls, email, password):

        fingerprint = make_fingerprint(email)
        try:
            account = cls.objects.get(fingerprint=fingerprint)
        except cls.DoesNotExist:
            return None

        if slow_hash(password, salt=account.seed) != account.scrambled_password:
            return None

        key = derive_fernet_key(password, account.seed)
        unlocked = unlock_email(account.locked_email, key)
        if unlocked != email:
            return None

        return account

    def get_masked_email(self, chat_key: bytes) -> str:
        """
        Decrypts the stored email using chat_key, then masks the local part
        so it is readable but not fully exposed, e.g. jo***@example.com
        """
        email = unlock_email(self.locked_email, chat_key)
        if not email:
            return "***"
        try:
            local, domain = email.split('@', 1)
            if len(local) <= 2:
                masked_local = local[0] + '***'
            else:
                visible = max(2, len(local) // 3)
                masked_local = local[:visible] + '***'
            return f"{masked_local}@{domain}"
        except ValueError:
            return "***"


class ChatSession(models.Model):
    """Represents a single chat tab/conversation"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    locked_title = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    user = models.ForeignKey(CyberGuardUser, on_delete=models.CASCADE)

    def __str__(self):
        return f"ChatSession ({self.created_at.strftime('%Y-%m-%d')})"

    def encrypt_title(self, plaintext_title: str, key: bytes):
        self.locked_title = encrypt_text(plaintext_title, key)

    def decrypt_title(self, key: bytes) -> str:
        if self.locked_title:
            decrypted = decrypt_text(self.locked_title, key)
            if decrypted is not None:
                return decrypted
        return "New Chat"


class ChatMessage(models.Model):
    """Represents an individual message (user or AI) inside a session"""
    session = models.ForeignKey(ChatSession, related_name='messages', on_delete=models.CASCADE)
    role = models.CharField(max_length=50)  # 'user', 'assistant', or 'tool'
    locked_content = models.TextField(blank=True, null=True)  # Fernet-encrypted message text
    document = models.TextField(blank=True, null=True)  # Fernet-encrypted file content (base64)
    locked_file_key = models.TextField(blank=True, null=True)  # file_key encrypted with chat_key
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['created_at'] # Ensures messages always load in chronological order

    def set_content(self, plaintext_content: str, key: bytes):
        self.locked_content = encrypt_text(plaintext_content, key)

    def get_content(self, key: bytes) -> str:
        if self.locked_content:
            decrypted = decrypt_text(self.locked_content, key)
            if decrypted is not None:
                return decrypted
        return ""

    def set_document(self, file_obj, chat_key: bytes):
        """
        Encrypts a file with a unique per-file key, then wraps that key with
        the user's chat_key.  Both ciphertexts are stored on this record:
          - document       → Fernet(file_key).encrypt(raw_bytes_as_base64)
          - locked_file_key → Fernet(chat_key).encrypt(file_key)
        """
        # 1. Generate a unique key for this individual file
        file_key = generate_random_key()  # 32-byte Fernet key (bytes)

        # 2. Encrypt the raw file bytes with the file_key
        file_bytes = file_obj.read()
        encrypted_content = encrypt_text(base64.b64encode(file_bytes).decode('utf-8'), file_key)

        # 3. Store encrypted file in the document field
        self.document = encrypted_content

        # 4. Wrap the file_key with the user's chat_key and store it
        self.locked_file_key = encrypt_text(file_key.decode('utf-8'), chat_key)

    def get_document(self, chat_key: bytes) -> bytes | None:
        """
        Unwraps the file_key using chat_key, then decrypts the document field.
        Returns raw file bytes, or None if anything is missing / decryption fails.
        """
        if not self.locked_file_key or not self.document:
            return None

        # 1. Unwrap the file_key
        file_key_str = decrypt_text(self.locked_file_key, chat_key)
        if not file_key_str:
            return None
        file_key = file_key_str.encode('utf-8')

        # 2. Decrypt the document with the file_key
        decrypted_b64 = decrypt_text(self.document, file_key)
        if not decrypted_b64:
            return None

        return base64.b64decode(decrypted_b64)

    def __str__(self):
        preview = self.locked_content or ""
        return f"{self.role}: {preview[:50]}..."
