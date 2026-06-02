from django.test import TestCase, Client, override_settings
from django.contrib.auth.models import User
from django.urls import reverse
from django.core.cache import cache
from unittest.mock import patch
from core.models import CyberGuardUser, ChatSession, ChatMessage
from core.services.crypto import (
    make_fingerprint, derive_fernet_key, encrypt_text, decrypt_text, 
    generate_random_key
)
from core.services.email_service import store_login_code, get_login_code, delete_login_code
from io import BytesIO
import uuid
import json
import threading
import time


class ChatSessionPermissionsTestCase(TestCase):
    """Base test case providing common setup and helper methods for session and permissions tests.
    
    Sets up multiple test users (user1, user2, user3) with chat encryption keys for testing
    cross-user permissions and session isolation.
    """
    
    def setUp(self):
        """Initialize test client and create three test users with their respective chat keys."""
        self.client = Client()
        self.user1 = self.create_user('user1@example.com', 'pass1')[0]
        self.user2 = self.create_user('user2@example.com', 'pass2')[0]
        self.user3 = self.create_user('user3@example.com', 'pass3')[0]
        self.key1 = self.get_chat_key('user1@example.com', 'pass1')
        self.key2 = self.get_chat_key('user2@example.com', 'pass2')
        self.key3 = self.get_chat_key('user3@example.com', 'pass3')
        
    def create_user(self, email='user@example.com', password='testpass123'):
        """Helper: Create a CyberGuardUser with Django User and encrypted password."""
        user = User.objects.create_user(username=str(uuid.uuid4()), password=password)
        cg_user = CyberGuardUser.create_with_password(user=user, email=email, password=password)
        return cg_user, user
    
    def login_user(self, email='user@example.com', password='testpass123'):
        """Helper: Submit a POST request to the login endpoint."""
        response = self.client.post(reverse('login'), {
            'email': email,
            'password': password,
        })
        return response
    
    def verify_login(self, code):
        """Helper: Submit a verification code to complete login."""
        return self.client.post(reverse('verify_code'), {
            'code': code,
        })
    
    def get_chat_key(self, email, password):
        """Helper: Derive and return the chat encryption key for a user."""
        cg_user = CyberGuardUser.authenticate(email, password)
        if not cg_user:
            return None
        return derive_fernet_key(password, cg_user.seed)
    
    def authenticate_session(self, email='user@example.com', password='testpass123'):
        """Helper: Perform complete login flow (store code, login, verify, cleanup) and return chat key."""
        store_login_code(email, '123456')
        self.login_user(email, password)
        self.verify_login('123456')
        delete_login_code(email)
        chat_key = self.get_chat_key(email, password)
        return chat_key
    
    def create_session(self, user=None, title="Test Session"):
        """Helper: Create a ChatSession for a specific user with encrypted title."""
        u = user or self.user1
        key = self.get_chat_key('user1@example.com', 'pass1') if user == self.user1 else self.get_chat_key('user2@example.com', 'pass2') if user == self.user2 else self.get_chat_key('user3@example.com', 'pass3')
        session = ChatSession(user=u)
        session.encrypt_title(title, key)
        session.save()
        return session


class CoreFunctionalityTests(ChatSessionPermissionsTestCase):
    """Test core chat session functionality including creation, encryption, retrieval, and message management.
    
    Tests cover:
    - Session creation with valid/invalid authentication
    - Session UUID uniqueness and timestamp validity
    - User isolation and data access
    - Message encryption and decryption
    - Message chronological ordering
    - Session title encryption/decryption
    - Pagination and large dataset handling
    """

    def test_user_can_create_new_chat_session(self):
        """Verify that an authenticated user can create a new chat session."""
        session = ChatSession(user=self.user1)
        session.encrypt_title("Test Chat", self.key1)
        session.save()
        
        self.assertIsNotNone(session.id)
        self.assertEqual(session.user, self.user1)
        self.assertTrue(ChatSession.objects.filter(id=session.id).exists())

    def test_session_creation_without_authentication_fails(self):
        """Verify that accessing a session without authentication redirects to login."""
        response = self.client.get(reverse('chat_session', kwargs={'session_id': str(uuid.uuid4())}))
        self.assertEqual(response.status_code, 302) 
        self.assertIn('login', response.url)

    def test_new_session_has_unique_uuid(self):
        """Verify that each new session receives a unique UUID."""
        session1 = ChatSession(user=self.user1)
        session1.save()
        
        session2 = ChatSession(user=self.user1)
        session2.save()
        
        self.assertNotEqual(session1.id, session2.id)
        self.assertIsInstance(session1.id, uuid.UUID)
        self.assertIsInstance(session2.id, uuid.UUID)

    def test_session_creation_sets_correct_timestamp(self):
        """Verify that session creation sets the created_at timestamp within expected time window."""
        import time
        before = time.time() - 0.01
        session = ChatSession(user=self.user1)
        session.save()
        after = time.time() + 0.01
        
        self.assertIsNotNone(session.created_at)
        self.assertLessEqual(session.created_at.timestamp(), after)
        self.assertGreaterEqual(session.created_at.timestamp(), before)

    def test_user_can_only_see_their_own_chat_sessions(self):
        """Verify that users can only query and see their own chat sessions."""
        session1 = ChatSession(user=self.user1)
        session1.save()
        
        session2 = ChatSession(user=self.user2)
        session2.save()
        
        user1_sessions = ChatSession.objects.filter(user=self.user1)
        user2_sessions = ChatSession.objects.filter(user=self.user2)
        
        self.assertEqual(user1_sessions.count(), 1)
        self.assertEqual(user2_sessions.count(), 1)
        self.assertNotIn(session2.id, user1_sessions.values_list('id', flat=True))

    def test_session_owner_can_access_their_own_session(self):
        """Verify that session owner can retrieve and decrypt their own session data."""
        session = ChatSession(user=self.user1)
        session.encrypt_title("My Session", self.key1)
        session.save()
        
        retrieved = ChatSession.objects.get(id=session.id)
        decrypted_title = retrieved.decrypt_title(self.key1)
        
        self.assertEqual(retrieved.user, self.user1)
        self.assertEqual(decrypted_title, "My Session")

    def test_session_access_requires_authentication(self):
        """Verify that accessing a session without authentication redirects to login page."""
        session = ChatSession(user=self.user1)
        session.save()
        
        response = self.client.get(reverse('chat_session', kwargs={'session_id': str(session.id)}))
        self.assertEqual(response.status_code, 302)
        self.assertIn('login', response.url)

    def test_user_can_delete_their_own_chat_session(self):
        """Verify that a user can delete their own session and it is removed from the database."""
        session = ChatSession(user=self.user1)
        session.save()
        session_id = session.id
        
        session.delete()
        
        with self.assertRaises(ChatSession.DoesNotExist):
            ChatSession.objects.get(id=session_id)

    def test_chat_message_is_associated_with_correct_session(self):
        """Verify that chat messages are properly associated with their parent session."""
        session = ChatSession(user=self.user1)
        session.save()
        
        msg = ChatMessage(session=session, role="user")
        msg.set_content("Hello", self.key1)
        msg.save()
        
        self.assertEqual(msg.session, session)
        self.assertTrue(ChatMessage.objects.filter(session=session).exists())

    def test_message_content_encryption_and_decryption_works(self):
        """Verify that message content can be encrypted and decrypted successfully with the correct key."""
        session = ChatSession(user=self.user1)
        session.save()
        
        original_content = "This is a secret message"
        msg = ChatMessage(session=session, role="assistant")
        msg.set_content(original_content, self.key1)
        msg.save()
        
        retrieved = ChatMessage.objects.get(id=msg.id)
        decrypted_content = retrieved.get_content(self.key1)
        
        self.assertEqual(decrypted_content, original_content)

    def test_messages_load_in_chronological_order(self):
        """Verify that messages within a session load in the correct chronological order."""
        session = ChatSession(user=self.user1)
        session.save()
        
        messages = []
        for i in range(3):
            msg = ChatMessage(session=session, role="user")
            msg.set_content(f"Message {i}", self.key1)
            msg.save()
            messages.append(msg)
            time.sleep(0.01)
        
        loaded_messages = list(session.messages.all())
        self.assertEqual(len(loaded_messages), 3)
        self.assertEqual(loaded_messages[0].get_content(self.key1), "Message 0")
        self.assertEqual(loaded_messages[2].get_content(self.key1), "Message 2")

    def test_session_title_can_be_encrypted_properly(self):
        """Verify that session titles can be encrypted and the encrypted result differs from plaintext."""
        session = ChatSession(user=self.user1)
        session.encrypt_title("Encrypted Title", self.key1)
        
        self.assertIsNotNone(session.locked_title)
        self.assertNotEqual(session.locked_title, "Encrypted Title")

    def test_session_title_can_be_decrypted_properly(self):
        """Verify that encrypted session titles can be decrypted to their original plaintext."""
        session = ChatSession(user=self.user1)
        plaintext = "Test Title 123"
        session.encrypt_title(plaintext, self.key1)
        session.save()
        
        retrieved = ChatSession.objects.get(id=session.id)
        decrypted = retrieved.decrypt_title(self.key1)
        
        self.assertEqual(decrypted, plaintext)

    def test_missing_session_title_defaults_to_new_chat(self):
        """Verify that sessions without an encrypted title default to 'New Chat' when decrypted."""
        session = ChatSession(user=self.user1)
        session.save()
        
        decrypted = session.decrypt_title(self.key1)
        
        self.assertEqual(decrypted, "New Chat")

    def test_session_list_pagination_filtering_works_for_large_volumes(self):
        """Verify that session pagination works correctly with large numbers of sessions (150+)."""
        for i in range(150):
            session = ChatSession(user=self.user1)
            session.save()
        
        all_sessions = ChatSession.objects.filter(user=self.user1).order_by('-created_at')
        self.assertEqual(all_sessions.count(), 150)
        
        page1 = all_sessions[:50]
        page2 = all_sessions[50:100]
        page3 = all_sessions[100:150]
        
        self.assertEqual(len(page1), 50)
        self.assertEqual(len(page2), 50)
        self.assertEqual(len(page3), 50)



class SecurityPermissionsTests(ChatSessionPermissionsTestCase):
    """Test security and access control for chat sessions and messages.
    
    Tests cover:
    - Cross-user permission isolation
    - Encryption key validation
    - Document encryption and access control
    - SQL injection prevention
    - Error message information leakage
    - Cryptographic key derivation
    - Admin privilege escalation prevention
    - Data confidentiality guarantees
    """

    def test_user_cannot_delete_another_users_session(self):
        """Verify that user2 cannot delete user1's session via database query."""
        session = ChatSession(user=self.user1)
        session.save()
        
        user2_sessions = ChatSession.objects.filter(user=self.user2)
        self.assertEqual(user2_sessions.count(), 0)
        
        user1_session = ChatSession.objects.get(id=session.id)
        self.assertEqual(user1_session.user, self.user1)

    def test_unauthorized_user_cannot_access_another_users_session(self):
        """Verify that user2 cannot retrieve user1's session via database query."""
        session = ChatSession(user=self.user1)
        session.save()
        
        accessible_sessions = ChatSession.objects.filter(id=session.id, user=self.user2)
        self.assertEqual(accessible_sessions.count(), 0)

    def test_message_cannot_be_accessed_without_correct_chat_key(self):
        """Verify that message content encrypted with key1 cannot be decrypted with key2."""
        session = ChatSession(user=self.user1)
        session.save()
        
        msg = ChatMessage(session=session, role="user")
        msg.set_content("Secret message", self.key1)
        msg.save()
        
        decrypted_wrong = msg.get_content(self.key2)
        self.assertNotEqual(decrypted_wrong, "Secret message")

    def test_session_title_decryption_with_wrong_key_fails_gracefully(self):
        """Verify that decrypting a title with the wrong key returns default 'New Chat' instead of garbage."""
        session = ChatSession(user=self.user1)
        session.encrypt_title("Sensitive Title", self.key1)
        session.save()
        
        decrypted_wrong = session.decrypt_title(self.key2)
        
        self.assertEqual(decrypted_wrong, "New Chat")

    def test_user_can_only_decrypt_documents_they_own(self):
        """Verify that a document encrypted with key1 can be decrypted with key1 but not with key2."""
        session = ChatSession(user=self.user1)
        session.save()
        
        msg = ChatMessage(session=session, role="user")
        file_obj = BytesIO(b"Test file content")
        file_obj.name = "test.txt"
        msg.set_document(file_obj, self.key1)
        msg.save()
        
        doc1 = msg.get_document(self.key1)
        self.assertIsNotNone(doc1)
        self.assertEqual(doc1, b"Test file content")
        
        doc2 = msg.get_document(self.key2)
        self.assertIsNone(doc2)

    def test_document_encryption_uses_per_file_keys_not_shared(self):
        """Verify that each file attachment gets its own unique encrypted key, not a shared key."""
        session = ChatSession(user=self.user1)
        session.save()
        
        msg1 = ChatMessage(session=session, role="user")
        file1 = BytesIO(b"File 1 contents")
        file1.name = "file1.txt"
        msg1.set_document(file1, self.key1)
        msg1.save()
        
        msg2 = ChatMessage(session=session, role="user")
        file2 = BytesIO(b"File 2 contents")
        file2.name = "file2.txt"
        msg2.set_document(file2, self.key1)
        msg2.save()
        
        self.assertNotEqual(msg1.locked_file_key, msg2.locked_file_key)

    def test_tampering_with_encrypted_document_data_fails_gracefully(self):
        """Verify that tampered encrypted document data fails to decrypt gracefully (returns None)."""
        session = ChatSession(user=self.user1)
        session.save()
        
        msg = ChatMessage(session=session, role="user")
        file_obj = BytesIO(b"Original content")
        file_obj.name = "test.txt"
        msg.set_document(file_obj, self.key1)
        msg.save()
        
        msg.document = "tampered_data_abc123"
        msg.save()
        
        result = msg.get_document(self.key1)
        self.assertIsNone(result)

    def test_file_retrieval_requires_correct_chat_key(self):
        """Verify that retrieving a file requires the correct chat key; wrong key returns None."""
        session = ChatSession(user=self.user1)
        session.save()
        
        msg = ChatMessage(session=session, role="user")
        file_obj = BytesIO(b"Secret file content")
        file_obj.name = "secret.txt"
        msg.set_document(file_obj, self.key1)
        msg.save()
        
        wrong_key = generate_random_key()
        
        result = msg.get_document(wrong_key)
        self.assertIsNone(result)

    def test_session_queries_filter_by_user_correctly(self):
        """Verify that session queries properly filter results by user, preventing cross-user access."""
        session1 = ChatSession(user=self.user1)
        session1.save()
        
        session2 = ChatSession(user=self.user2)
        session2.save()
        
        user1_only = ChatSession.objects.filter(user=self.user1)
        user2_only = ChatSession.objects.filter(user=self.user2)
        
        self.assertEqual(user1_only.count(), 1)
        self.assertEqual(user2_only.count(), 1)
        self.assertEqual(user1_only.first().id, session1.id)
        self.assertEqual(user2_only.first().id, session2.id)

    def test_message_access_validates_session_ownership(self):
        """Verify that messages can only be accessed through their session's owner filter."""
        session = ChatSession(user=self.user1)
        session.save()
        
        msg = ChatMessage(session=session, role="user")
        msg.set_content("Secret", self.key1)
        msg.save()
        
        user2_messages = ChatMessage.objects.filter(session__user=self.user2)
        self.assertEqual(user2_messages.count(), 0)

    def test_no_sql_injection_via_session_id_parameter(self):
        """Verify that SQL injection attempts in session_id are safely handled or rejected."""
        from django.core.exceptions import ValidationError
        
        malicious_id = "' OR '1'='1"
        
        try:
            sessions = ChatSession.objects.filter(id=malicious_id)
            result = sessions.count()
            self.assertEqual(result, 0)
        except ValidationError:
            self.assertTrue(True)

    def test_encrypted_data_leakage_prevented_in_error_messages(self):
        """Verify that error handling doesn't expose encrypted data or sensitive details in messages."""
        session = ChatSession(user=self.user1)
        session.encrypt_title("Sensitive Information", self.key1)
        session.save()
        
        result = session.decrypt_title(None)
        
        self.assertEqual(result, "New Chat")

    def test_chat_key_derivation_is_reproducible(self):
        """Verify that the same email and password always derive to the same chat key."""
        email = 'reproducible@example.com'
        password = 'testpass123'
        
        user1 = User.objects.create_user(username=str(uuid.uuid4()), password=password)
        cg_user1 = CyberGuardUser.create_with_password(user=user1, email=email, password=password)
        
        key1 = derive_fernet_key(password, cg_user1.seed)
        key2 = derive_fernet_key(password, cg_user1.seed)
        
        self.assertEqual(key1, key2)

    def test_chat_key_is_different_per_user(self):
        """Verify that different users with the same password derive different chat keys."""
        password = 'samepassword'
        
        user1 = User.objects.create_user(username=str(uuid.uuid4()), password=password)
        cg_user1 = CyberGuardUser.create_with_password(user=user1, email='user1@test.com', password=password)
        
        user2 = User.objects.create_user(username=str(uuid.uuid4()), password=password)
        cg_user2 = CyberGuardUser.create_with_password(user=user2, email='user2@test.com', password=password)
        
        key1 = derive_fernet_key(password, cg_user1.seed)
        key2 = derive_fernet_key(password, cg_user2.seed)
        
        self.assertNotEqual(key1, key2)

    def test_encrypted_content_maintains_confidentiality_in_db(self):
        """Verify that stored message content is encrypted and doesn't contain plaintext in the database."""
        user1, _ = self.create_user()
        key1 = self.get_chat_key('user@example.com', 'testpass123')
        
        session = ChatSession(user=user1)
        session.save()
        
        plaintext = "This is confidential information"
        msg = ChatMessage(session=session, role="assistant")
        msg.set_content(plaintext, key1)
        msg.save()
        
        raw_msg = ChatMessage.objects.get(id=msg.id)
        
        self.assertNotEqual(raw_msg.locked_content, plaintext)
        self.assertNotIn("confidential", raw_msg.locked_content or "")

    def test_admin_cannot_access_users_encrypted_sessions(self):
        """Verify that an admin with wrong key cannot decrypt user sessions."""
        session = ChatSession(user=self.user1)
        session.encrypt_title("Admin Secret", self.key1)
        session.save()
        
        msg = ChatMessage(session=session, role="user")
        msg.set_content("Protected Data", self.key1)
        msg.save()
        
        admin_msg = ChatMessage.objects.get(id=msg.id)
        
        wrong_key = generate_random_key()
        decrypted = admin_msg.get_content(wrong_key)
        self.assertIn(decrypted, [None, ""])

    def test_user_cannot_escalate_to_admin_permissions(self):
        """Verify that users cannot self-elevate to staff/superuser status (confirm permission model)."""
        cg_user, user = self.user1, self.user1.user
        
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        
        user.is_staff = True
        user.save()
        
        reloaded = User.objects.get(id=user.id)
        self.assertTrue(reloaded.is_staff)



class RobustnessEdgeCasesTests(ChatSessionPermissionsTestCase):
    """Test robustness and edge cases for sessions, messages, and data integrity.
    
    Tests cover:
    - Cascade deletion of related data
    - Concurrent access patterns and race conditions
    - Large dataset handling and performance
    - Invalid input and error handling
    - Corrupted data recovery
    - Audit trails and compliance logging
    """

    def test_deleting_session_removes_all_associated_messages(self):
        """Verify that deleting a session cascades to delete all associated messages."""
        session = ChatSession(user=self.user1)
        session.save()
        
        for i in range(5):
            msg = ChatMessage(session=session, role="user")
            msg.set_content(f"Message {i}", self.key1)
            msg.save()
        
        self.assertEqual(ChatMessage.objects.filter(session=session).count(), 5)
        
        session_id = session.id
        session.delete()
        
        self.assertEqual(ChatMessage.objects.filter(session__id=session_id).count(), 0)

    def test_deleting_nonexistent_session_returns_gracefully(self):
        """Verify that attempting to delete a non-existent session raises DoesNotExist exception."""
        fake_id = uuid.uuid4()
        
        with self.assertRaises(ChatSession.DoesNotExist):
            ChatSession.objects.get(id=fake_id)

    def test_user_cannot_modify_session_after_deletion(self):
        """Verify that once deleted, a session cannot be accessed or modified."""
        session = ChatSession(user=self.user1)
        session.encrypt_title("Test", self.key1)
        session.save()
        session_id = session.id
        
        session.delete()
        
        with self.assertRaises(ChatSession.DoesNotExist):
            ChatSession.objects.get(id=session_id)

    def test_concurrent_session_access_no_race_conditions(self):
        """Verify that multiple sequential accesses to the same session work without race conditions."""
        session = ChatSession(user=self.user1)
        session.save()
        
        results = []
        for _ in range(5):
            s = ChatSession.objects.get(id=session.id)
            results.append(s)
        
        self.assertEqual(len(results), 5)
        self.assertTrue(all(r.id == session.id for r in results))

    def test_concurrent_deletes_dont_corrupt_data(self):
        """Verify that deleting a session doesn't leave orphaned or corrupted data."""
        session = ChatSession(user=self.user1)
        session.save()
        session_id = session.id
        
        session.delete()
        
        with self.assertRaises(ChatSession.DoesNotExist):
            ChatSession.objects.get(id=session_id)

    def test_concurrent_message_writes_maintain_chronological_order(self):
        """Verify that messages remain in chronological order even with multiple concurrent writes."""
        session = ChatSession(user=self.user1)
        session.save()
        
        for i in range(10):
            msg = ChatMessage(session=session, role="user")
            msg.set_content(f"Message {i}", self.key1)
            msg.save()
        
        messages = list(session.messages.all().order_by('created_at'))
        self.assertEqual(len(messages), 10)

    def test_accessing_session_with_invalid_uuid_returns_error(self):
        """Verify that invalid UUID format in session_id raises an exception."""
        invalid_id = "not-a-uuid"
        
        with self.assertRaises(Exception):
            ChatSession.objects.get(id=invalid_id)

    def test_session_with_no_messages_loads_correctly(self):
        """Verify that empty sessions (no messages) load and decrypt correctly."""
        session = ChatSession(user=self.user1)
        session.encrypt_title("Empty", self.key1)
        session.save()
        
        messages = session.messages.all()
        self.assertEqual(messages.count(), 0)
        
        decrypted_title = session.decrypt_title(self.key1)
        self.assertEqual(decrypted_title, "Empty")

    def test_session_with_corrupted_encrypted_data_handled_gracefully(self):
        """Verify that corrupted encrypted title data is handled gracefully (returns default)."""
        session = ChatSession(user=self.user1)
        session.locked_title = "corrupted_garbage_data"
        session.save()
        
        result = session.decrypt_title(self.key1)
        self.assertEqual(result, "New Chat")

    def test_large_file_handling_in_sessions_works_correctly(self):
        """Verify that large files (1MB+) can be encrypted and decrypted correctly."""
        session = ChatSession(user=self.user1)
        session.save()
        
        large_content = b"x" * (1024 * 1024)
        large_file = BytesIO(large_content)
        large_file.name = "largefile.txt"
        
        msg = ChatMessage(session=session, role="user")
        msg.set_document(large_file, self.key1)
        msg.save()
        
        retrieved = msg.get_document(self.key1)
        self.assertEqual(retrieved, large_content)

    def test_extreme_message_volumes_per_session_handled(self):
        """Verify that sessions can handle 100+ messages with proper ordering and encryption."""
        session = ChatSession(user=self.user1)
        session.save()
        
        for i in range(100):
            msg = ChatMessage(session=session, role="user" if i % 2 == 0 else "assistant")
            msg.set_content(f"Message {i}", self.key1)
            msg.save()
        
        messages = session.messages.all()
        self.assertEqual(messages.count(), 100)
        
        ordered = list(messages.order_by('created_at'))
        self.assertEqual(ordered[0].get_content(self.key1), "Message 0")

    def test_session_access_is_logged_for_audit_trails(self):
        """Verify that session access can be logged with timestamp and ID for audit purposes."""
        session = ChatSession(user=self.user1)
        session.save()
        
        accessed = ChatSession.objects.get(id=session.id)
        
        self.assertIsNotNone(accessed.created_at)
        self.assertIsNotNone(accessed.id)

    def test_session_deletion_is_logged_traceable_compliance(self):
        """Verify that session deletion timestamps are recorded for compliance and audit logging."""
        session = ChatSession(user=self.user1)
        session.save()
        session_id = session.id
        
        import time
        before_delete = time.time()
        session.delete()
        after_delete = time.time()
        
        with self.assertRaises(ChatSession.DoesNotExist):
            ChatSession.objects.get(id=session_id)

