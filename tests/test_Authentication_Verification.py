from django.test import TestCase, Client, override_settings
from django.contrib.auth.models import User
from django.urls import reverse
from django.core.cache import cache
from unittest.mock import patch
from core.models import CyberGuardUser
from core.services.crypto import make_fingerprint
from core.services.email_service import get_login_code, delete_login_code, store_login_code

class AuthenticationSignupVerificationTests(TestCase):
    """Test suite for user authentication, signup, and email verification flows.
    
    Tests cover:
    - User registration (signup) with validation
    - Email verification code generation and validation
    - User login with password authentication
    - Session management and chat key generation
    - Error handling for invalid/expired codes and credentials
    - Logout and session cleanup
    """

    def setUp(self):
        """Initialize test client."""
        super().setUp()
        self.client = Client()
        cache.clear()

    def signup_user(self, email='testuser@example.com', password='testpassword', consent=True):
        """Helper: Submit a POST request to the sign-up endpoint with given credentials."""
        return self.client.post(reverse('sign-up'), {
            'email': email,
            'password': password,
            'confirm_password': password,
            'cookie_consent': 'on' if consent else ''
        })

    def login_user(self, email, password):
        """Helper: Submit a POST request to the login endpoint with email and password."""
        return self.client.post(reverse('login'), {
            'email': email,
            'password': password,
        })

    def submit_verification_code(self, code):
        """Helper: Submit a verification code to complete signup or login."""
        return self.client.post(reverse('verify_code'), {
            'code': code,
        })

    def create_cyberguard_user(self, email='testuser@example.com', password='testpassword'):
        """Helper: Create a CyberGuardUser with Django User and encrypted password."""
        user = User.objects.create_user(username='testuser', password=password)
        return CyberGuardUser.create_with_password(user=user, email=email, password=password)



    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_signup_redirects_to_verify_code(self):
        """Verify that signup redirects to verify_code page and stores pending info in session."""
        response = self.signup_user()

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('verify_code'))
        self.assertEqual(self.client.session.get('pending_signup_email'), 'testuser@example.com')
        self.assertEqual(self.client.session.get('pending_signup_password'), 'testpassword')
        self.assertIsNotNone(get_login_code('testuser@example.com'))

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_signup_requires_cookie_consent(self):
        """Verify that signup without cookie consent shows error and doesn't proceed."""
        response = self.signup_user(consent=False)

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'You must agree to the Cookie Policy to create an account.')
        self.assertIsNone(self.client.session.get('pending_signup_email'))

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_verify_code_completes_signup(self):
        """Verify that submitting the correct verification code completes signup and creates user."""
        email = 'verifyuser@example.com'
        password = 'verifytest'

        response = self.signup_user(email=email, password=password)
        self.assertEqual(response.status_code, 302)

        code = get_login_code(email)
        self.assertIsNotNone(code)

        verify_response = self.submit_verification_code(code)
        self.assertEqual(verify_response.status_code, 302)
        self.assertEqual(verify_response.url, reverse('index'))
        self.assertIsNotNone(self.client.session.get('chat_key'))
        self.assertTrue(CyberGuardUser.objects.filter(fingerprint=make_fingerprint(email)).exists())

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_login_redirects_to_verify_code(self):
        """Verify that login redirects to verify_code and stores pending login info in session."""
        email = 'loginuser@example.com'
        password = 'loginpassword'
        self.create_cyberguard_user(email=email, password=password)

        response = self.login_user(email, password)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('verify_code'))
        self.assertEqual(self.client.session.get('pending_login_email'), email)
        self.assertEqual(self.client.session.get('pending_login_password'), password)
        self.assertIsNotNone(self.client.session.get('cg_user_id'))
        self.assertIsNotNone(get_login_code(email))

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_login_with_invalid_password_shows_error(self):
        """Verify that login with wrong password shows 'Invalid email or password' error."""
        email = 'loginuser@example.com'
        password = 'loginpassword'
        self.create_cyberguard_user(email=email, password=password)

        response = self.login_user(email, 'very bad wrongpassword')

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Invalid email or password')

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_signup_with_mismatched_passwords(self):
        """Verify that signup with non-matching passwords shows error."""
        response = self.client.post(reverse('sign-up'), {
            'email': 'mismatch@example.com',
            'password': 'password123',
            'confirm_password': 'differentpassword',
            'cookie_consent': 'on'
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Passwords do not match.')

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_signup_with_already_registered_email(self):
        """Verify that signup with an already-registered email shows 'Email already registered' error."""
        email = 'existing@example.com'
        password = 'password123'
        self.create_cyberguard_user(email=email, password=password)

        response = self.client.post(reverse('sign-up'), {
            'email': email,
            'password': 'newpassword',
            'confirm_password': 'newpassword',
            'cookie_consent': 'on'
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Email already registered')

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_verify_code_signup_invalid_code(self):
        """Verify that submitting an incorrect verification code during signup shows error."""
        email = 'invalidcode@example.com'
        password = 'password123'

        response = self.signup_user(email=email, password=password)
        self.assertEqual(response.status_code, 302)

        verify_response = self.submit_verification_code('wrongcode')
        self.assertEqual(verify_response.status_code, 200)
        self.assertContains(verify_response, 'Invalid code')

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_verify_code_signup_expired_code(self):
        """Verify that an expired or deleted verification code is rejected during signup."""
        email = 'expired@example.com'
        password = 'password123'

        response = self.signup_user(email=email, password=password)
        self.assertEqual(response.status_code, 302)

        delete_login_code(email)

        code = get_login_code(email)
        self.assertIsNone(code)

        verify_response = self.submit_verification_code('123456') 
        self.assertEqual(verify_response.status_code, 200)
        self.assertContains(verify_response, 'Invalid code')

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_verify_code_login_valid_code(self):
        """Verify that submitting the correct verification code completes login and generates chat key."""
        email = 'verifylogin@example.com'
        password = 'password123'
        self.create_cyberguard_user(email=email, password=password)

        response = self.login_user(email, password)
        self.assertEqual(response.status_code, 302)

        code = get_login_code(email)
        self.assertIsNotNone(code)

        verify_response = self.submit_verification_code(code)
        self.assertEqual(verify_response.status_code, 302)
        self.assertEqual(verify_response.url, reverse('index'))
        self.assertIsNotNone(self.client.session.get('chat_key'))

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_verify_code_login_invalid_code(self):
        """Verify that submitting an incorrect verification code during login shows error."""
        email = 'invalidlogin@example.com'
        password = 'password123'
        self.create_cyberguard_user(email=email, password=password)

        response = self.login_user(email, password)
        self.assertEqual(response.status_code, 302)

        verify_response = self.submit_verification_code('wrongcode')
        self.assertEqual(verify_response.status_code, 200)
        self.assertContains(verify_response, 'Invalid code') 

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_verify_code_login_expired_code(self):
        """Verify that an expired or deleted verification code is rejected during login."""
        email = 'expiredlogin@example.com'
        password = 'password123'
        self.create_cyberguard_user(email=email, password=password)

        response = self.login_user(email, password)
        self.assertEqual(response.status_code, 302)

        delete_login_code(email)

        code = get_login_code(email)
        self.assertIsNone(code) 

        verify_response = self.submit_verification_code('123456')  
        self.assertEqual(verify_response.status_code, 200)
        self.assertContains(verify_response, 'Invalid code')

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_verify_code_login_missing_session(self):
        """Verify that attempting verification without required session data shows appropriate error."""
        email = 'missingsession@example.com'
        password = 'password123'
        self.create_cyberguard_user(email=email, password=password)

        response = self.login_user(email, password)
        self.assertEqual(response.status_code, 302)

        self.client.session.pop('pending_login_email', None)
        self.client.session.pop('cg_user_id', None)
        self.client.session.pop('pending_login_password', None)
        self.client.session.flush()

        verify_response = self.submit_verification_code('anycode')
        # Expect a redirect to login, NOT a 200 OK with an error message
        self.assertRedirects(verify_response, reverse('login'))

    def test_logout_clears_chat_key_and_redirects(self):
        """Verify that logout clears the chat_key from session and redirects to login page."""
        email = 'logout@example.com'
        password = 'password123'
        self.create_cyberguard_user(email=email, password=password)

        response = self.login_user(email, password)
        self.assertEqual(response.status_code, 302)

        code = get_login_code(email)
        verify_response = self.submit_verification_code(code)
        self.assertEqual(verify_response.status_code, 302)
        self.assertIsNotNone(self.client.session.get('chat_key'))

        logout_response = self.client.get(reverse('logout'))
        self.assertEqual(logout_response.status_code, 302)
        self.assertEqual(logout_response.url, reverse('login'))
        self.assertIsNone(self.client.session.get('chat_key'))

    @patch('core.views.send_verification_email')
    def test_brute_force_lockout_server_and_client(self, mock_send_email):
        email = 'target@example.com'
        self.signup_user(email=email)
        
        # 1. Fail 5 times (these all return 200 OK while incrementing the counter)
        for _ in range(5):
            response = self.submit_verification_code('000000')
            self.assertEqual(response.status_code, 200) 
            self.assertIn('Invalid code', response.content.decode())

        # Check Server State: Cache should now show 5 attempts
        self.assertEqual(cache.get(f'failed_attempts:{email}'), 5)

        # 2. The 6th attempt (or any refresh) triggers the lockout redirect
        response = self.submit_verification_code('000000')
        self.assertRedirects(response, reverse('login'))
        
        # Server check: Code burned, counter REMAINS at 5 to lock them out
        self.assertIsNone(get_login_code(email))
        self.assertEqual(cache.get(f'failed_attempts:{email}'), 5)

    @patch('core.views.send_verification_email')
    def test_brute_force_lockout_login_flow(self, mock_send_email):
        """
        SERVER/CLIENT: Tests that 5 failed attempts during LOGIN locks the user out,
        burns the code, and preserves the 5-strike cache block.
        """
        email = 'login_target@example.com'
        password = 'strongpassword123'
        
        # 1. Create an existing user in the database
        self.create_cyberguard_user(email=email, password=password)
        
        # 2. Initiate the login process (this puts them in the verification state)
        self.login_user(email, password)
        
        # 3. Fail 5 times (these all return 200 OK while incrementing the counter)
        for _ in range(5):
            response = self.submit_verification_code('000000')
            self.assertEqual(response.status_code, 200) 
            self.assertIn('Invalid code', response.content.decode())

        # Check Server State: Cache should now show 5 attempts
        self.assertEqual(cache.get(f'failed_attempts:{email}'), 5)

        # 4. The 6th attempt (or any refresh) triggers the lockout redirect
        response = self.submit_verification_code('000000')
        self.assertRedirects(response, reverse('login'))
        
        # Server check: Code burned, counter REMAINS at 5 to lock them out
        self.assertIsNone(get_login_code(email))
        self.assertEqual(cache.get(f'failed_attempts:{email}'), 5)

    @patch('core.views.send_verification_email')
    def test_successful_verify_clears_server_state(self, mock_send_email):
        """
        SERVER: Tests that successfully logging in resets the failed attempts counter.
        """
        email = 'gooduser@example.com'
        self.signup_user(email=email)
        
        # Fail 3 times
        for _ in range(3):
            self.submit_verification_code('000000')
            
        self.assertEqual(cache.get(f'failed_attempts:{email}'), 3)

        # Get the actual code from the cache directly to simulate a correct guess
        real_code = get_login_code(email)
        response = self.submit_verification_code(real_code)

        # Client check: successful login redirects to index
        self.assertRedirects(response, reverse('index'))
        
        # Server check: strike counter should be cleared
        self.assertIsNone(cache.get(f'failed_attempts:{email}'))

    @patch('core.views.send_verification_email')
    def test_resend_code_rate_limit(self, mock_send_email):
        """
        SERVER/CLIENT: Tests the AJAX endpoint for 60s rate limiting.
        """
        email = 'spam@example.com'
        self.signup_user(email=email)

        # First AJAX request should succeed
        response = self.client.post(
            reverse('resend_code'), 
            HTTP_X_REQUESTED_WITH='XMLHttpRequest'
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['status'], 'success')
        
        # Server check: Lock should be in cache
        self.assertTrue(cache.get(f'resend_lock:{email}'))

        # Second AJAX request immediately after should fail (429 Too Many Requests)
        response_rate_limited = self.client.post(
            reverse('resend_code'), 
            HTTP_X_REQUESTED_WITH='XMLHttpRequest'
        )
        self.assertEqual(response_rate_limited.status_code, 429)
        self.assertIn('Please wait 60s', response_rate_limited.json()['message'])

    def test_resend_code_no_session(self):
        """
        CLIENT: Tests that hitting the endpoint without a session fails securely (400).
        """
        # Sending request without logging in or signing up first
        response = self.client.post(
            reverse('resend_code'), 
            HTTP_X_REQUESTED_WITH='XMLHttpRequest'
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['status'], 'error')

    def test_resend_code_invalid_method(self):
        """
        CLIENT: Tests that GET requests are blocked (405 Method Not Allowed).
        """
        response = self.client.get(
            reverse('resend_code'), 
            HTTP_X_REQUESTED_WITH='XMLHttpRequest'
        )
        self.assertEqual(response.status_code, 405)

