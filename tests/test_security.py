from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.urls import reverse
from django.core.cache import cache
from unittest.mock import patch
from core.models import CyberGuardUser, ChatSession

from core.models import CyberGuardUser, ChatSession 
from core.services.email_service import get_login_code, store_login_code


class ChatSessionSecurityTests(TestCase):
    def setUp(self):
        self.client = Client()

        # User 1 with CyberGuard profile
        self.user1 = User.objects.create_user(
            username="user1",
            password="password1"
        )
        self.cg_user1 = CyberGuardUser.create_with_password(
            user=self.user1,
            email="user1@example.com",
            password="password1",
        )

        # User 2 with CyberGuard profile
        self.user2 = User.objects.create_user(
            username="user2",
            password="password2"
        )
        self.cg_user2 = CyberGuardUser.create_with_password(
            user=self.user2,
            email="user2@example.com",
            password="password2",
        )

        # Derive chat keys for both users (needed to encrypt titles)
        from core.services.crypto import derive_fernet_key
        key1 = derive_fernet_key("password1", self.cg_user1.seed)
        key2 = derive_fernet_key("password2", self.cg_user2.seed)

        # Create multiple chat sessions for both users with encrypted titles
        self.user1_sessions = []
        for i in range(3):
            s = ChatSession(user=self.cg_user1)
            s.encrypt_title(f"User1 Chat {i}", key1)
            s.save()
            s.display_title = f"User1 Chat {i}"
            self.user1_sessions.append(s)

        self.user2_sessions = []
        for i in range(3):
            s = ChatSession(user=self.cg_user2)
            s.encrypt_title(f"User2 Chat {i}", key2)
            s.save()
            s.display_title = f"User2 Chat {i}"
            self.user2_sessions.append(s)



    def test_user_cannot_access_other_user_specific_session(self):
        self.client.login(username="user1", password="password1")

        # Attempt to access a specific session of user2
        session2 = self.user2_sessions[0]
        response = self.client.get(reverse("chat_session", kwargs={"session_id": session2.id}))

        # Index page still loads, but the other user's chat content should NOT appear
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, session2.display_title)
