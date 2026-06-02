from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.urls import reverse
from django.core.cache import cache
from unittest.mock import patch
from core.models import CyberGuardUser, ChatSession

from core.models import CyberGuardUser, ChatSession 
from core.services.email_service import get_login_code, store_login_code

class PasswordResetSecurityTests(TestCase):
    def setUp(self):
        """Initialize test client and fresh data for each test."""
        self.client = Client()
        cache.clear()
        
        # 1. Create a base user for testing
        self.email = "reset_target@example.com"
        self.password = "old_password123"
        self.user = User.objects.create_user(username='resetuser', password=self.password)
        self.cg_user = CyberGuardUser.create_with_password(
            user=self.user, 
            email=self.email, 
            password=self.password
        )
        
        # 2. Create dummy chat data to verify the Zero-Knowledge wipe works
        # Ensure 'locked_title' matches your actual model field name
        ChatSession.objects.create(user=self.cg_user, locked_title="Secret Chat")

    @patch('core.views.send_verification_email')
    def test_request_reset_generates_code_and_rate_limits(self, mock_send_email):
        """
        Tests that a valid request:
        1. Generates a 6-digit code in the cache.
        2. Sends that code via send_verification_email.
        3. Locks the email from further requests for 60s.
        """
        # --- First Request: Should Generate Code ---
        response = self.client.post(reverse('request_password_reset'), {'email': self.email})
        
        # 1. UI Check: Should redirect to verify page
        self.assertRedirects(response, reverse('reset_password_verify'))
        self.assertEqual(self.client.session.get("reset_email"), self.email)

        # 2. Cache Check: Verify the code was actually stored
        stored_code = get_login_code(self.email)
        self.assertIsNotNone(stored_code)
        self.assertEqual(len(stored_code), 6) 
        
        # 3. Email Check: Verify the correct function was called with the correct code
        mock_send_email.assert_called_once_with(self.email, stored_code)

        # 4. Rate Limit Check: Verify the lock is set in the cache
        self.assertTrue(cache.get(f"resend_lock:{self.email}"))

        # --- Second Request: Should be Blocked ---
        response_2 = self.client.post(reverse('request_password_reset'), {'email': self.email}, follow=True)
        
        # Verify the rate limit message appears and no second email was sent
        self.assertContains(response_2, "wait 60 seconds")
        self.assertEqual(mock_send_email.call_count, 1)

    @patch('core.views.send_verification_email')
    def test_request_reset_anti_enumeration(self, mock_send_email):
        """Tests that an invalid email behaves exactly like a valid one to attackers."""
        fake_email = "nobody@example.com"
        
        response = self.client.post(reverse('request_password_reset'), {'email': fake_email}, follow=True)
        
        # UI Check: Should still redirect and show the success message
        self.assertRedirects(response, reverse('reset_password_verify'))
        self.assertContains(response, "If an account exists, a reset code has been sent")
        
        # Session MUST be set so the user doesn't get a "Session expired" error immediately
        self.assertEqual(self.client.session.get("reset_email"), fake_email)
        
        # Safety Check: No email should actually be sent for non-existent users
        mock_send_email.assert_not_called()

    def test_verify_reset_missing_session(self):
        """Tests that directly navigating to verify without a session kicks the user out."""
        response = self.client.post(reverse('reset_password_verify'), {'code': '123456'})
        
        # Should redirect back to the request page
        self.assertRedirects(response, reverse('request_password_reset'))
        
        response_followed = self.client.post(reverse('reset_password_verify'), {'code': '123456'}, follow=True)
        self.assertContains(response_followed, "Session expired")

    def test_verify_reset_brute_force_lockout(self):
        """Tests that 5 failed code guesses locks the flow and burns the code."""
        # Manually setup session state
        session = self.client.session
        session["reset_email"] = self.email
        session.save()
        
        store_login_code(self.email, "999999") # The real valid code
        
        # 1. Fail 5 times
        for _ in range(5):
            response = self.client.post(reverse('reset_password_verify'), {
                'code': '000000', # Incorrect code
                'new_password': 'newpassword123',
                'confirm_password': 'newpassword123'
            })
            self.assertEqual(response.status_code, 200)
            self.assertContains(response, "Invalid code")
            
        # 2. Check the strike count
        self.assertEqual(cache.get(f"failed_attempts:{self.email}"), 5)
        
        # 3. The 6th attempt triggers the lockout redirect and burns the code
        response_lockout = self.client.post(reverse('reset_password_verify'), {
            'code': '000000',
            'new_password': 'newpassword123',
            'confirm_password': 'newpassword123'
        })
        self.assertRedirects(response_lockout, reverse('request_password_reset'))
        self.assertIsNone(get_login_code(self.email)) 

    def test_verify_reset_mismatched_passwords(self):
        """Tests that mismatched passwords show an error and don't count as a brute-force strike."""
        session = self.client.session
        session["reset_email"] = self.email
        session.save()
        
        response = self.client.post(reverse('reset_password_verify'), {
            'code': '123456',
            'new_password': 'newpassword123',
            'confirm_password': 'mismatch_password'
        })
        
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Passwords do not match")
        
        # Strike counter should still be 0 because the code wasn't even checked yet
        self.assertEqual(cache.get(f"failed_attempts:{self.email}", 0), 0)

    def test_verify_reset_success_and_zero_knowledge_wipe(self):
        """Tests the full success flow: updates keys, wipes old chats, and clears cache."""
        session = self.client.session
        session["reset_email"] = self.email
        session.save()
        
        real_code = "123456"
        store_login_code(self.email, real_code)
        
        old_seed = self.cg_user.seed
        old_hash = self.cg_user.scrambled_password
        
        # Confirm chat history exists before we wipe it
        self.assertEqual(ChatSession.objects.filter(user=self.cg_user).count(), 1)
        
        response = self.client.post(reverse('reset_password_verify'), {
            'code': real_code,
            'new_password': 'Secure_New_Password_2026!',
            'confirm_password': 'Secure_New_Password_2026!'
        })
        
        self.assertRedirects(response, reverse('login'))
        
        # Refresh from database to check changes
        self.cg_user.refresh_from_db()
        
        # 1. Verification of Data Wipe
        self.assertEqual(ChatSession.objects.filter(user=self.cg_user).count(), 0)
        
        # 2. Verification of Cryptographic Rotation
        self.assertNotEqual(self.cg_user.seed, old_seed)
        self.assertNotEqual(self.cg_user.scrambled_password, old_hash)
        
        # 3. Verification of Cleanup
        self.assertIsNone(self.client.session.get("reset_email"))
        self.assertIsNone(get_login_code(self.email))
        self.assertIsNone(cache.get(f"failed_attempts:{self.email}"))

    # def test_user1_cannot_see_user2_sessions(self):
    #     self.client.login(username="user1", password="password1")

    #     # Access index with no specific session
    #     response = self.client.get(reverse("index"))
    #     self.assertEqual(response.status_code, 200)

    #     # All User2 session titles should NOT appear
    #     for session in self.user2_sessions:
    #         self.assertNotContains(response, session.display_title)

    #     # User1 session titles SHOULD appear
    #     for session in self.user1_sessions:
    #         self.assertContains(response, session.display_title)

    # def test_user2_cannot_see_user1_sessions(self):
    #     self.client.login(username="user2", password="password2")

    #     response = self.client.get(reverse("index"))
    #     self.assertEqual(response.status_code, 200)

    #     # All User1 session titles should NOT appear
    #     for session in self.user1_sessions:
    #         self.assertNotContains(response, session.display_title)

    #     # User2 session titles SHOULD appear
    #     for session in self.user2_sessions:
    #         self.assertContains(response, session.display_title)