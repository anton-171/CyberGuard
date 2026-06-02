from django.test import TestCase, Client, override_settings
from django.contrib.auth.models import User
from django.urls import reverse
from core.models import CyberGuardUser, ChatSession
from core.services.crypto import make_fingerprint
from core.services.email_service import get_login_code, delete_login_code

class PageRoutingBehaviourTests(TestCase):
    """Test suite for page routing and authentication flow.
    
    Tests cover:
    - Authentication guards (redirect unauthenticated users to login)
    - Protected routes requiring CyberGuardUser profile
    - Public pages (about, support, knowledge hub, etc.) accessible to all
    - Session management and session parameter handling
    - Logout behavior and session cleanup
    - Error handling (404s, malformed parameters, deleted resources)
    - GET/POST method restrictions
    """

    def setUp(self):
        """Initialize test client."""
        self.client = Client()

    def create_cyberguard_user(self, email='testuser@example.com', password='testpassword'):
        """Helper: Create a CyberGuardUser with Django User and encrypted password."""
        user = User.objects.create_user(username='testuser', password=password)
        return CyberGuardUser.create_with_password(user=user, email=email, password=password)

    def test_unauthenticated_access_to_protected_route(self):
        response = self.client.get(reverse('index'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('login'))

    def test_authenticated_user_accesses_login_page(self):
        user = User.objects.create_user(username='testuser', password='testpass')
        self.client.force_login(user)
        response = self.client.get(reverse('login'))
        self.assertEqual(response.status_code, 200)

    def test_authenticated_user_accesses_signup_page(self):
        user = User.objects.create_user(username='testuser', password='testpass')
        self.client.force_login(user)
        response = self.client.get(reverse('sign-up'))
        self.assertEqual(response.status_code, 200)

    def test_index_with_authenticated_user_but_no_cyberguard_user(self):
        user = User.objects.create_user(username='testuser', password='testpass')
        self.client.force_login(user)
        response = self.client.get(reverse('index'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('sign-up'))

    def test_index_with_authenticated_user_and_valid_profile(self):
        cg_user = self.create_cyberguard_user()
        self.client.force_login(cg_user.user)
        response = self.client.get(reverse('index'))
        self.assertEqual(response.status_code, 200)

    def test_index_with_valid_session_id_for_logged_in_user(self):
        cg_user = self.create_cyberguard_user()
        self.client.force_login(cg_user.user)
        session = ChatSession.objects.create(user=cg_user)
        response = self.client.get(reverse('index') + f'?session_id={session.id}')
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'New Chat')

    def test_index_with_invalid_or_other_user_session_id(self):
        cg_user = self.create_cyberguard_user()
        self.client.force_login(cg_user.user)
        # Create session for another user
        other_user = User.objects.create_user(username='other', password='pass')
        other_cg = CyberGuardUser.create_with_password(user=other_user, email='other@example.com', password='pass')
        other_session = ChatSession.objects.create(user=other_cg)
        response = self.client.get(reverse('index') + f'?session_id={other_session.id}')
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, 'Other Session')

    def test_verify_code_accessed_without_pending_verification_session(self):
        response = self.client.get(reverse('verify_code'))
        self.assertEqual(response.status_code, 302)

    def test_knowledge_hub_page_accessed_public(self):
        response = self.client.get(reverse('knowledge_hub'))
        self.assertEqual(response.status_code, 200)

    def test_quizzes_page_accessed(self):
        response = self.client.get(reverse('quizzes'))
        self.assertEqual(response.status_code, 200) 

    def test_about_page_accessed_public(self):
        response = self.client.get(reverse('about'))
        self.assertEqual(response.status_code, 200)

    def test_support_page_accessed_public(self):
        response = self.client.get(reverse('support'))
        self.assertEqual(response.status_code, 200)

    def test_cookie_policy_page_accessed_public(self):
        response = self.client.get(reverse('cookie_policy'))
        self.assertEqual(response.status_code, 200)

    def test_post_request_to_get_only_route(self):
        response = self.client.post(reverse('index'))
        self.assertEqual(response.status_code, 302)

    def test_access_to_non_existent_url(self):
        response = self.client.get('/nonexistent/')
        self.assertEqual(response.status_code, 404)

    def test_logout_when_authenticated(self):
        cg_user = self.create_cyberguard_user()
        self.client.force_login(cg_user.user)
        self.client.session['chat_key'] = 'dummy_key' 
        self.client.session.save()
        response = self.client.get(reverse('logout'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('login'))
        self.assertNotIn('chat_key', self.client.session)

    def test_logout_when_unauthenticated(self):
        response = self.client.get(reverse('logout'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('login'))

    def test_index_access_after_logout(self):
        cg_user = self.create_cyberguard_user()
        self.client.force_login(cg_user.user)
        self.client.get(reverse('logout'))
        response = self.client.get(reverse('index'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('login'))

    def test_index_with_malformed_session_id(self):
        cg_user = self.create_cyberguard_user()
        self.client.force_login(cg_user.user)
        response = self.client.get(reverse('index') + '?session_id=invalid')
        self.assertEqual(response.status_code, 200) 

    def test_index_with_deleted_session_id(self):
        cg_user = self.create_cyberguard_user()
        self.client.force_login(cg_user.user)
        session = ChatSession.objects.create(user=cg_user)
        session_id = session.id
        session.delete() 
        response = self.client.get(reverse('index') + f'?session_id={session_id}')
        self.assertEqual(response.status_code, 200)

    def test_verify_code_redirects_without_session_data(self):
        self.client.session['pending_signup_email'] = 'test@example.com'
        self.client.session.save()
        self.client.session.pop('pending_signup_email', None)
        self.client.session.save()
        response = self.client.get(reverse('verify_code'))
        self.assertEqual(response.status_code, 302)

    def test_public_pages_when_authenticated(self):
        cg_user = self.create_cyberguard_user()
        self.client.force_login(cg_user.user)
        response = self.client.get(reverse('knowledge_hub'))
        self.assertEqual(response.status_code, 200)

    def test_post_to_other_get_routes(self):
        response = self.client.post(reverse('about'))
        self.assertEqual(response.status_code, 200)
